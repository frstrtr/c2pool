// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// BTC Header Chain
///
/// Validated header-only chain for Bitcoin, implementing headers-first
/// sync from bitcoind P2P peers. Tracks chain tip, height, and cumulative
/// work. Persistence via LevelDB for fast restarts.
///
/// Adapted from src/impl/ltc/coin/header_chain.hpp — same retarget algorithm
/// (Bitcoin's classic 2016-block window), different constants (1209600s/600s
/// vs LTC's 302400s/150s) and PoW (SHA256d vs scrypt).

#include "block.hpp"
#include <impl/bip110/pow.hpp>   // BLAKE2b block-identity + PoW pipeline (fork >= 961640)
#include <core/coin/utxo.hpp>  // DEFAULT_MAX_TIP_AGE

#include <core/coin/header_work_floor.hpp>
#include <core/uint256.hpp>
#include <core/leveldb_store.hpp>
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>

// (LTC's btclibs/crypto/scrypt.h removed — BTC PoW is SHA256d via core/hash.hpp)

#include <algorithm>
#include <atomic>
#include <chrono>
#include <list>
#include <mutex>
#include <optional>
#include <thread>
#include <functional>
#include <iomanip>
#include <limits>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace bip110 {
namespace coin {

// uint256 hasher for unordered containers (low-64 bits is already a uniform
// distribution over a cryptographic hash, no further mixing needed).
struct Uint256Hasher {
    size_t operator()(const uint256& h) const { return h.GetLow64(); }
};

// ─── Index Entry ────────────────────────────────────────────────────────────

/// Status flags for header validation state
enum HeaderStatus : uint32_t {
    HEADER_VALID_UNKNOWN  = 0,
    HEADER_VALID_HEADER   = 1,  // Header parsed and PoW valid
    HEADER_VALID_TREE     = 2,  // Connected to genesis via prev_hash chain
    HEADER_VALID_CHAIN    = 3,  // Difficulty validated
};

/// A validated header with chain metadata (in-memory representation).
///
/// On BTC, two fields that the on-disk layout carries are computable from
/// the rest and are not stored in RAM:
///   - "PoW hash" is identical to block_hash (both SHA256d(header)).
///   - "prev_hash" is always header.m_previous_block.
/// Dropping them saves 64 B/entry × ~1M headers = ~60 MB peak heap.
///
/// On-disk format is unchanged — see IndexEntryDiskV1 below.
struct IndexEntry {
    BlockHeaderType header;
    uint256         block_hash;     // SHA256d(header) — the block hash used for getdata/inv
    uint32_t        height{0};
    uint256         chain_work;     // cumulative work up to this header
    HeaderStatus    status{HEADER_VALID_UNKNOWN};
};

/// Legacy 6-field on-disk layout. Kept verbatim for backward read compat AND
/// forward write compat (so a roll-back to a pre-Phase-1B binary can still
/// parse what we wrote). The duplicate `hash` and `prev_hash` fields are
/// derived from the slim IndexEntry at write time.
struct IndexEntryDiskV1 {
    BlockHeaderType header;
    uint256         hash;           // SHA256d(header) — same as block_hash on BTC
    uint256         block_hash;     // SHA256d(header) — the block hash used for getdata/inv
    uint32_t        height{0};
    uint256         chain_work;     // cumulative work up to this header
    uint256         prev_hash;      // == header.m_previous_block on BTC
    HeaderStatus    status{HEADER_VALID_UNKNOWN};

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, header);
        ::Serialize(s, hash);
        ::Serialize(s, block_hash);
        ::Serialize(s, height);
        ::Serialize(s, chain_work);
        ::Serialize(s, prev_hash);
        ::Serialize(s, static_cast<uint32_t>(status));
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        ::Unserialize(s, header);
        ::Unserialize(s, hash);
        ::Unserialize(s, block_hash);
        ::Unserialize(s, height);
        ::Unserialize(s, chain_work);
        ::Unserialize(s, prev_hash);
        uint32_t st;
        ::Unserialize(s, st);
        status = static_cast<HeaderStatus>(st);
    }

    /// Materialize the slim in-memory form (drops the duplicate fields).
    IndexEntry to_entry() const {
        IndexEntry e;
        e.header     = header;
        e.block_hash = block_hash;
        e.height     = height;
        e.chain_work = chain_work;
        e.status     = status;
        return e;
    }

    /// Build the legacy on-disk form from a slim entry (computes duplicates).
    static IndexEntryDiskV1 from_entry(const IndexEntry& e) {
        IndexEntryDiskV1 d;
        d.header     = e.header;
        d.hash       = e.block_hash;
        d.block_hash = e.block_hash;
        d.height     = e.height;
        d.chain_work = e.chain_work;
        d.prev_hash  = e.header.m_previous_block;
        d.status     = e.status;
        return d;
    }
};

// ─── BTC Chain Parameters ───────────────────────────────────────────────────

struct BTCChainParams {
    // Mainnet — BTC retarget per ref/bitcoin/src/kernel/chainparams.cpp
    static constexpr int64_t MAINNET_TARGET_TIMESPAN = 1209600;    // 2 weeks (BTC retarget window)
    static constexpr int64_t MAINNET_TARGET_SPACING  = 600;        // 10 minutes (BTC block target)
    static constexpr bool    MAINNET_ALLOW_MIN_DIFF  = false;

    // Testnet — BTC testnet3+testnet4 use mainnet retarget window with min-diff override
    static constexpr int64_t TESTNET_TARGET_TIMESPAN = 1209600;    // 2 weeks
    static constexpr int64_t TESTNET_TARGET_SPACING  = 600;        // 10 minutes
    static constexpr bool    TESTNET_ALLOW_MIN_DIFF  = true;

    // Computed: difficulty adjustment interval = timespan / spacing
    static constexpr int64_t difficulty_adjustment_interval(int64_t timespan, int64_t spacing) {
        return timespan / spacing;
    }

    int64_t target_timespan;
    int64_t target_spacing;
    bool    allow_min_difficulty;
    bool    no_retargeting{false};
    uint256 pow_limit;
    uint256 genesis_hash;      // SHA256d genesis block hash (for identification)

    // Subsidy halving interval (Bitcoin Core consensus.nSubsidyHalvingInterval).
    // Mainnet/testnet = 210,000; regtest = 150 (CRegTestParams). The embedded
    // TemplateBuilder MUST emit coinbasevalue using THIS per-network interval,
    // else a won block past a regtest halving is rejected bad-cb-amount
    // (c2pool claims the genesis 50 BTC subsidy the network no longer allows).
    uint32_t subsidy_halving_interval{210'000u};

    // ── BIP-110 fork parameters ──────────────────────────────────────────────
    // At/after blake2b_height the chain switches from SHA256d to the BLAKE2b v2
    // header PoW (Knots kernel/chainparams.cpp:120-125). A one-off difficulty
    // reset shifts the target left by blake2b_target_shift at exactly that
    // height. Set to a sentinel (UINT32_MAX) on nets without the fork so the
    // shared SHA256d validation path is preserved unchanged.
    uint32_t blake2b_height{UINT32_MAX};       // first BLAKE2b (v2) block height
    uint32_t blake2b_target_shift{22};         // one-off target<<shift at the fork

    // Fast-start checkpoint: skip syncing from genesis, start from a recent height.
    // The header chain seeds this checkpoint as if it were the genesis block.
    // All headers before this height are implicitly trusted.
    struct Checkpoint {
        uint32_t height{0};
        uint256 hash;
        // The block's own header, when known. init() seeds the root with it,
        // after checking that it hashes to `hash` (no trust beyond the pinned
        // hash), so the nBits rule reads real fields at the root. Without it
        // the root is a placeholder (no parent, no nBits) whose readers
        // validate_difficulty accepts.
        std::optional<BlockHeaderType> header;
    };
    std::optional<Checkpoint> fast_start_checkpoint;

    // Blocks the chain must hold at these heights: a header at one of them
    // with another hash is refused.
    std::vector<std::pair<uint32_t, uint256>> checkpoints;

    // The header-rules version a store is kept under (0: not checked). On
    // open, a store without it is cleared and the chain syncs again.
    uint32_t store_rules_version{0};

    /// --fork-checkpoint: follow the fork without a full genesis IBD. The
    /// chain is rooted at 961640, the first BLAKE2b block (Knots
    /// chainparams.cpp:227, checkpointData). The root is a placeholder, its
    /// hash only, so the nBits rule cannot read it or the blocks below it: the
    /// chain must hold the fork's own blocks at 961641 (the first header on
    /// the root) and 963648 (its retarget reads block 961632). Pre-root
    /// history is implicitly trusted.
    static void use_fork_checkpoint(BTCChainParams& p) {
        Checkpoint cp;
        cp.height = 961640;
        cp.hash.SetHex("0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb");
        p.fast_start_checkpoint = cp;
        uint256 first, first_retarget;
        first.SetHex("0000000000000010ef13157db08c138ea82aa1ac0ec360bdb9f101ce3ed7f7b6");
        first_retarget.SetHex("000000000000004033e654c51d046a440d29f32129f6f909c0075b15991b66a9");
        p.checkpoints = {{961641u, first}, {963648u, first_retarget}};
    }

    // Total work a synced chain from genesis has (chainparams nMinimumChainWork,
    // Knots); zero: none known. add_headers (core/coin/header_work_floor.hpp).
    uint256 minimum_chain_work;

    /// A genesis header (version 1, no parent).
    static BlockHeaderType genesis_header(const char* merkle_root_hex, uint32_t time, uint32_t bits, uint32_t nonce) {
        BlockHeaderType g;
        g.m_version = 1;
        g.m_previous_block.SetNull();
        g.m_merkle_root.SetHex(merkle_root_hex);
        g.m_timestamp = time;
        g.m_bits = bits;
        g.m_nonce = nonce;
        return g;
    }
    static constexpr const char* GENESIS_MERKLE_ROOT =
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

    /// Standard BTC mainnet params (port 8333).
    /// Genesis + powLimit per ref/bitcoin/src/kernel/chainparams.cpp.
    static BTCChainParams mainnet() {
        BTCChainParams p;
        p.target_timespan = MAINNET_TARGET_TIMESPAN;
        p.target_spacing  = MAINNET_TARGET_SPACING;
        p.allow_min_difficulty = MAINNET_ALLOW_MIN_DIFF;
        p.no_retargeting = false;
        // BTC mainnet powLimit (Bitcoin Core CMainParams). Unchanged by BIP-110
        // (CheckProofOfWorkImpl target decode is untouched).
        p.pow_limit.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
        // BIP-110: BLAKE2b hard fork at height 961640 with a one-off <<22 target
        // reset (Knots kernel/chainparams.cpp:120-125). Below this height the
        // chain is byte-identical to canonical Bitcoin (shared SHA256d prefix).
        p.blake2b_height = 961640;
        p.blake2b_target_shift = 22;
        // Genesis: ref/bitcoin/src/kernel/chainparams.cpp line 128.
        p.genesis_hash.SetHex("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
        // Seed genesis as the chain root (height=0). Without this, HeaderChain
        // rejects the first headers batch because no prev_block resolves to
        // anything in the index. fast_start_checkpoint normally points at a
        // recent height to skip early IBD; using {0, genesis} just makes
        // genesis itself the anchor.
        p.fast_start_checkpoint = Checkpoint{0, p.genesis_hash, genesis_header(GENESIS_MERKLE_ROOT, 1231006505, 0x1d00ffff, 2083236893)};
        p.minimum_chain_work.SetHex("0000000000000000000000000000000000000000dee8e2a309ad8a9820433c68");
        return p;
    }

    /// Standard BTC testnet3 params (port 18333).
    /// Genesis: ref/bitcoin/src/kernel/chainparams.cpp line 246.
    /// (For testnet4 use the testnet4() factory below — different genesis.)
    static BTCChainParams testnet() {
        BTCChainParams p;
        p.target_timespan = TESTNET_TARGET_TIMESPAN;
        p.target_spacing  = TESTNET_TARGET_SPACING;
        p.allow_min_difficulty = TESTNET_ALLOW_MIN_DIFF;
        p.no_retargeting = false;
        p.pow_limit.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
        p.genesis_hash.SetHex("000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943");
        p.fast_start_checkpoint = Checkpoint{0, p.genesis_hash, genesis_header(GENESIS_MERKLE_ROOT, 1296688602, 0x1d00ffff, 414098458)};
        return p;
    }

    /// BTC testnet4 params (port 48333) — preferred B2 integration target.
    /// Genesis: ref/bitcoin/src/kernel/chainparams.cpp line 354.
    static BTCChainParams testnet4() {
        BTCChainParams p;
        p.target_timespan = TESTNET_TARGET_TIMESPAN;
        p.target_spacing  = TESTNET_TARGET_SPACING;
        p.allow_min_difficulty = TESTNET_ALLOW_MIN_DIFF;
        p.no_retargeting = false;
        p.pow_limit.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
        p.genesis_hash.SetHex("00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043");
        p.fast_start_checkpoint = Checkpoint{0, p.genesis_hash, genesis_header("7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e", 1714777860, 0x1d00ffff, 393743547)};
        return p;
    }

    /// BTC regtest params (p2p port 18444) — local block-production / bitaxe
    /// testbed. powLimit + genesis + fPowNoRetargeting per Bitcoin Core
    /// CRegTestParams (ref/bitcoin/src/kernel/chainparams.cpp). Min-diff +
    /// no-retarget so a single rig (or generatetoaddress) produces blocks now.
    static BTCChainParams regtest() {
        BTCChainParams p;
        p.target_timespan = MAINNET_TARGET_TIMESPAN;
        p.target_spacing  = MAINNET_TARGET_SPACING;
        p.allow_min_difficulty = true;
        p.no_retargeting = true;
        // Regtest powLimit (CRegTestParams): nBits 0x207fffff.
        p.pow_limit.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
        // Regtest genesis (Bitcoin Core CRegTestParams).
        p.genesis_hash.SetHex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
        p.fast_start_checkpoint = Checkpoint{0, p.genesis_hash, genesis_header(GENESIS_MERKLE_ROOT, 1296688602, 0x207fffff, 2)};
        // CRegTestParams nSubsidyHalvingInterval = 150 (Bitcoin Core consensus).
        // Without this the field inherits the 210,000 mainnet default, so the
        // embedded TemplateBuilder emits the un-halved 50 BTC at h>=150 and a
        // won block is rejected bad-cb-amount on ConnectBlock (G3b leg-b).
        p.subsidy_halving_interval = 150u;
        return p;
    }

    int64_t difficulty_adjustment_interval() const {
        return target_timespan / target_spacing;
    }
};

// ─── PoW Functions ──────────────────────────────────────────────────────────

/// Compute the BIP-110 block-identity / PoW hash of a header.
/// Pre-fork (v1, bit31 clear, 80 bytes): SHA256d, shared with canonical Bitcoin.
/// At/after the fork (v2, bit31 set, 164 bytes): the BLAKE2b commitment pipeline
/// (bip110::pow::blake2b_block_hash_v2). The block identity == PoW value (like
/// DASH's X11). Function name `scrypt_hash` retained for cross-coin callsite
/// symmetry. Throws from pow.hpp on unsupported flags/xor_key layouts — callers
/// in add_header_internal catch-and-reject so one hostile header can't crash us.
// Shared dispatch: pack the header (80 bytes v1 / 164 bytes v2) and hash it
// through the BIP-110 pipeline. get_span() yields std::span<std::byte>; the pow
// entrypoint wants std::span<const unsigned char>, so re-view the same bytes.
inline uint256 bip110_identity_hash(const BlockHeaderType& header) {
    auto packed = pack(header);
    auto sp = packed.get_span();
    std::span<const unsigned char> bytes(
        reinterpret_cast<const unsigned char*>(sp.data()), sp.size());
    try {
        return bip110::pow::blake2b_block_hash(bytes);
    } catch (const std::exception& e) {
        LOG_WARNING << "[EMB-BIP110] blake2b hash threw (unsupported header layout): " << e.what();
        return uint256::ZERO;  // sentinel: caller rejects a null hash
    }
}

inline uint256 scrypt_hash(const BlockHeaderType& header) {
    return bip110_identity_hash(header);
}

/// Compute the BIP-110 block-identity hash (getdata/inv/index/locator key).
/// Same dispatch as scrypt_hash: SHA256d below the fork, BLAKE2b at/after.
/// Returns uint256::ZERO on an unsupported v2 layout (never a real hash), so a
/// hostile/future header is rejected rather than crashing the node.
inline uint256 block_hash(const BlockHeaderType& header) {
    return bip110_identity_hash(header);
}

/// Compute the target from compact nBits representation.
inline uint256 target_from_bits(uint32_t bits) {
    uint256 target;
    target.SetCompact(bits);
    return target;
}

/// Check that a scrypt hash meets the target specified by nBits.
inline bool check_pow(const uint256& scrypt_hash_val, uint32_t bits, const uint256& pow_limit) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(bits, &negative, &overflow);

    if (negative || target.IsNull() || overflow || target > pow_limit)
        return false;

    return scrypt_hash_val <= target;
}

/// Compute work represented by a compact target.
/// Work = 2^256 / (target + 1)
inline uint256 get_block_proof(uint32_t bits) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(bits, &negative, &overflow);

    if (negative || target.IsNull() || overflow)
        return uint256::ZERO;

    // work = ~target / (target + 1) + 1
    return (~target / (target + uint256::ONE)) + uint256::ONE;
}

// ─── BTC Difficulty Retarget ────────────────────────────────────────────────
// Adapted from Bitcoin Core pow.cpp (MIT license). Identical algorithm to
// LTC — only the constants differ:
//   nPowTargetTimespan = 2 weeks (1209600 s)
//   nPowTargetSpacing  = 10 min  (600 s)
//   DifficultyAdjustmentInterval = 1209600 / 600 = 2016

/// Core retarget calculation: adjust difficulty based on actual vs target timespan.
inline uint32_t calculate_next_work_required(
    uint32_t tip_bits,
    int64_t tip_time,
    int64_t first_block_time,
    const BTCChainParams& params)
{
    if (params.no_retargeting)
        return tip_bits;

    int64_t actual_timespan = tip_time - first_block_time;

    // Clamp to [timespan/4, timespan*4]
    if (actual_timespan < params.target_timespan / 4)
        actual_timespan = params.target_timespan / 4;
    if (actual_timespan > params.target_timespan * 4)
        actual_timespan = params.target_timespan * 4;

    // Retarget
    uint256 bn_new;
    bn_new.SetCompact(tip_bits);
    const uint256 bn_pow_limit = params.pow_limit;

    // Litecoin: intermediate uint256 can overflow by 1 bit
    bool shift = bn_new.bits() > bn_pow_limit.bits() - 1;
    if (shift)
        bn_new >>= 1;
    bn_new *= static_cast<uint32_t>(actual_timespan);
    bn_new /= uint256(static_cast<uint64_t>(params.target_timespan));
    if (shift)
        bn_new <<= 1;

    if (bn_new > bn_pow_limit)
        bn_new = bn_pow_limit;

    return bn_new.GetCompact();
}

/// Calculate next work required at a given height.
/// @param get_ancestor  Function to look up ancestor header by height.
/// @param tip_height    Height of the current tip (the block we're building on).
/// @param tip_bits      nBits of the current tip.
/// @param tip_time      Timestamp of the current tip.
/// @param new_time      Timestamp of the new block being validated.
/// @param params        Chain parameters.
/// BIP-110 one-off difficulty reset (Knots pow.cpp:19-31 ApplyBlake2bTargetShift).
/// Applied at exactly blake2b_height: shift the target LEFT by target_shift
/// (easier difficulty), clamped to powLimit. If the pre-shift target already
/// exceeds powLimit>>shift, the shifted value would overflow powLimit, so it is
/// clamped to powLimit.
inline uint32_t apply_blake2b_target_shift(uint32_t base_bits, const BTCChainParams& params) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(base_bits, &negative, &overflow);
    if (negative || target.IsNull() || overflow)
        return base_bits;
    uint256 limit_shifted = params.pow_limit >> params.blake2b_target_shift;
    if (target > limit_shifted)
        target = params.pow_limit;
    else
        target <<= params.blake2b_target_shift;
    return target.GetCompact();
}

inline uint32_t get_next_work_required_base(
    std::function<std::optional<IndexEntry>(uint32_t)> get_ancestor,
    uint32_t tip_height,
    uint32_t tip_bits,
    uint32_t tip_time,
    uint32_t new_time,
    const BTCChainParams& params)
{
    uint256 pow_limit_compact;
    pow_limit_compact = params.pow_limit;
    uint32_t pow_limit_bits = pow_limit_compact.GetCompact();

    // Next block height
    uint32_t new_height = tip_height + 1;
    int64_t interval = params.difficulty_adjustment_interval();

    // Only change once per difficulty adjustment interval
    if (new_height % interval != 0) {
        if (params.allow_min_difficulty) {
            // Testnet special rule: if >2x target spacing since last block,
            // allow min-difficulty block.
            if (static_cast<int64_t>(new_time) > static_cast<int64_t>(tip_time) + params.target_spacing * 2)
                return pow_limit_bits;
            
            // Return the last non-special-min-difficulty-rules-block
            uint32_t h = tip_height;
            uint32_t last_bits = tip_bits;
            while (h > 0 && (h % interval) != 0 && last_bits == pow_limit_bits) {
                auto ancestor = get_ancestor(h - 1);
                if (!ancestor) break;
                last_bits = ancestor->header.m_bits;
                h--;
            }
            return last_bits;
        }
        return tip_bits;
    }

    if (params.no_retargeting)
        return tip_bits;

    // Bitcoin Core always goes back `interval - 1` blocks (= 2015 for the
    // 2016-block retarget window). The "Art Forz fix" that goes back
    // `interval` blocks for non-first retargets is LITECOIN-SPECIFIC: LTC
    // shipped with the off-by-one bug, then patched it via height gating
    // because the chain had locked the buggy behavior in. BTC has no such
    // history; always use interval - 1.
    // Reference: ref/bitcoin/src/pow.cpp GetNextWorkRequired() →
    //   nHeightFirst = pindexLast->nHeight - (DifficultyAdjustmentInterval()-1)
    int64_t blocks_to_go_back = interval - 1;

    // Get the first block of the retarget period
    uint32_t first_height = static_cast<uint32_t>(tip_height - blocks_to_go_back);
    auto first_entry = get_ancestor(first_height);
    if (!first_entry)
        return tip_bits; // shouldn't happen for a connected chain

    int64_t first_time = block_time(first_entry->header);

    return calculate_next_work_required(tip_bits, tip_time, first_time, params);
}

/// Difficulty for the block at tip_height+1. Identical to Bitcoin's retarget
/// EXCEPT at the BIP-110 fork height, where the one-off <<shift target reset is
/// applied on top of the normally-computed bits (Knots pow.cpp:70-73).
inline uint32_t get_next_work_required(
    std::function<std::optional<IndexEntry>(uint32_t)> get_ancestor,
    uint32_t tip_height,
    uint32_t tip_bits,
    uint32_t tip_time,
    uint32_t new_time,
    const BTCChainParams& params)
{
    uint32_t base = get_next_work_required_base(get_ancestor, tip_height, tip_bits, tip_time, new_time, params);
    uint32_t new_height = tip_height + 1;
    if (new_height == params.blake2b_height)
        return apply_blake2b_target_shift(base, params);
    return base;
}

// ─── HeaderChain ────────────────────────────────────────────────────────────

class HeaderChain {
public:
    HeaderChain(const BTCChainParams& params, const std::string& db_path = "")
        : m_params(params)
        , m_db_path(db_path)
    {
    }

    ~HeaderChain() = default;

    // Disable copy
    HeaderChain(const HeaderChain&) = delete;
    HeaderChain& operator=(const HeaderChain&) = delete;

    /// Initialize: open LevelDB (if path given), load persisted state.
    /// Returns false if LevelDB open fails.
    bool init() {
        LOG_INFO << "[EMB-BTC] HeaderChain::init() db_path=" << (m_db_path.empty() ? "(in-memory)" : m_db_path)
                 << " genesis=" << m_params.genesis_hash.GetHex().substr(0, 16) << "..."
                 << " pow_limit=" << m_params.pow_limit.GetHex().substr(0, 16) << "..."
                 << " timespan=" << m_params.target_timespan << "s spacing=" << m_params.target_spacing << "s"
                 << " allow_min_diff=" << m_params.allow_min_difficulty;
        if (!m_db_path.empty()) {
            core::LevelDBOptions opts;
            opts.write_buffer_size = 2 * 1024 * 1024;  // 2MB
            opts.block_cache_size = 4 * 1024 * 1024;    // 4MB
            m_db = std::make_unique<core::LevelDBStore>(m_db_path, opts);
            if (!m_db->open()) {
                LOG_WARNING << "[EMB-BTC] HeaderChain LevelDB open FAILED at " << m_db_path;
                return false;
            }
            LOG_INFO << "[EMB-BTC] HeaderChain LevelDB opened at " << m_db_path;
            if ((m_params.store_rules_version != 0 && !ensure_store_rules_version())
                || !ensure_store_root()) {
                LOG_ERROR << "[EMB-BIP110] the header store at " << m_db_path
                          << " could not be checked or cleared -- continuing in-memory: headers will"
                          << " not persist, and the node syncs them again on its next start";
                m_db.reset();
            } else {
                load_from_db();
            }
        }
        // Fast-start checkpoint: if chain is empty and a checkpoint is configured,
        // seed it as the starting point.  All headers before this height are
        // implicitly trusted.  The chain will sync forward from this point.
        if (m_tip.IsNull() && m_params.fast_start_checkpoint.has_value()) {
            auto& cp = m_params.fast_start_checkpoint.value();
            IndexEntry entry;
            entry.block_hash = cp.hash;
            entry.height = cp.height;
            entry.chain_work = uint256::ONE;  // minimal non-zero work
            entry.status = HEADER_VALID_CHAIN;
            // The checkpoint's own header when it is pinned and hashes to the
            // pinned hash; else a minimal header -- only the hash. Peers send
            // headers AFTER this point. A null prev_block with no nBits marks
            // a placeholder root: validate_difficulty accepts a header whose
            // nBits rule reads it (is_seeded_root), on this root's branch only.
            entry.header.m_previous_block.SetNull();
            if (pinned_root_header(cp))
                entry.header = *cp.header;

            put_header_internal(cp.hash, entry);
            m_height_index[cp.height] = cp.hash;
            mark_height_dirty_internal(cp.height);
            m_tip = cp.hash;
            m_tip_height = cp.height;
            m_best_work = entry.chain_work;
            persist_tip();
            LOG_INFO << "HeaderChain: fast-start from checkpoint height="
                     << cp.height << " hash=" << cp.hash.GetHex().substr(0, 16) << "..."
                     << (entry.header.m_bits ? " (with its header)" : "");
        } else if (m_params.fast_start_checkpoint.has_value()) {
            // A store seeded before the checkpoint's header was pinned: its
            // root takes the header's fields in place (same block, same hash).
            const auto& cp = m_params.fast_start_checkpoint.value();
            auto stored = lookup_header_internal(cp.hash);
            if (stored && stored->height == cp.height && is_seeded_root(*stored) && pinned_root_header(cp)) {
                stored->header = *cp.header;
                put_header_internal(cp.hash, *stored);
                flush_dirty();
                LOG_INFO << "HeaderChain: the checkpoint root at height=" << cp.height
                         << " takes its header's fields";
            }
        }
        return true;
    }

    /// Current chain tip (best header).
    std::optional<IndexEntry> tip() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return std::nullopt;
        return lookup_header_internal(m_tip);
    }

    /// Current chain tip height. Returns 0 if empty.
    uint32_t height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_tip_height;
    }

    /// Cumulative work of the best chain.
    uint256 cumulative_work() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_best_work;
    }

    /// Number of headers stored on the best chain. Backed by m_height_index
    /// after Phase 1C — m_headers is a bounded cache, not authoritative.
    size_t size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_height_index.size();
    }

    /// Check if we have a header by its SHA256d block hash. Looks in the LRU
    /// cache first, then the LevelDB store.
    bool has_header(const uint256& block_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return has_header_internal(block_hash);
    }

    /// Get header by SHA256d block hash. Lazy-loads from disk on cache miss.
    std::optional<IndexEntry> get_header(const uint256& block_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return lookup_header_internal(block_hash);
    }

    /// Get header by height (only works for headers on the best chain).
    std::optional<IndexEntry> get_header_by_height(uint32_t h) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_height_index.find(h);
        if (it == m_height_index.end()) return std::nullopt;
        return lookup_header_internal(it->second);
    }

    /// Headers a median time past is taken over (Core MEDIAN_TIME_SPAN).
    static constexpr std::size_t MEDIAN_TIME_SPAN = 11;

    /// The median time past of `prev_hash` (Core GetMedianTimePast: the median
    /// block_time of that block and its 10 ancestors). A block on top of it
    /// must carry a later time (ContextualCheckBlockHeader, "time-too-old").
    /// nullopt when `prev_hash` is not a recent parent (recent_parent_internal),
    /// or when one of those 11 headers is not held.
    std::optional<int64_t> median_time_past_of(
        const uint256& prev_hash,
        uint32_t max_depth = std::numeric_limits<uint32_t>::max()) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto e = recent_parent_internal(prev_hash, max_depth);
        if (!e) return std::nullopt;
        std::vector<int64_t> times;
        times.reserve(MEDIAN_TIME_SPAN);
        for (;;) {
            if (is_seeded_root(*e)) return std::nullopt;   // no header fields
            times.push_back(static_cast<int64_t>(block_time(e->header)));
            if (times.size() == MEDIAN_TIME_SPAN || e->height == 0) break;
            e = lookup_header_internal(e->header.m_previous_block);
            if (!e) return std::nullopt;
        }
        std::sort(times.begin(), times.end());
        return times[times.size() / 2];
    }

    /// The nBits a block on top of `prev_hash` must carry at `new_time`: the
    /// rule validate_difficulty applies (get_next_work_required), for any
    /// recent parent (recent_parent_internal). nullopt for any other block, or
    /// when the rule reads a block this chain holds no header for.
    std::optional<uint32_t> expected_bits_after(
        const uint256& prev_hash, int64_t new_time,
        uint32_t max_depth = std::numeric_limits<uint32_t>::max()) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto prev = recent_parent_internal(prev_hash, max_depth);
        if (!prev || is_seeded_root(*prev)) return std::nullopt;
        if (new_time < 0 || new_time > static_cast<int64_t>(std::numeric_limits<uint32_t>::max()))
            return std::nullopt;
        BranchWalker walker(*this, *prev);
        const uint32_t bits = get_next_work_required(
            [&walker](uint32_t h) { return walker.at(h); }, prev->height, prev->header.m_bits,
            block_time(prev->header), static_cast<uint32_t>(new_time), m_params);
        if (walker.reached_root() || walker.missing()) return std::nullopt;
        return bits;
    }

    /// Add a single header. Returns true if accepted (new + valid).
    bool add_header(const BlockHeaderType& header) {
        PendingTipChange ptc;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            const std::vector<BlockHeaderType> one{header};
            const uint256 floor = header_work_floor_internal();
            core::coin::HeaderBatchWork work(one, floor);
            bool ok = enough_work_internal(work, floor, one, 0) && add_header_internal(header);
            if (ok) {
                persist_tip();
                LOG_INFO << "[EMB-BTC] Single header accepted: height=" << m_tip_height
                         << " hash=" << m_tip.GetHex().substr(0, 16) << "..."
                         << " bits=0x" << std::hex << header.m_bits << std::dec
                         << " ts=" << header.m_timestamp;
            }
            ptc = m_pending_tip_change;
            m_pending_tip_change.fired = false;
            if (!ok) return false;
        }
        // Fire tip-changed callback OUTSIDE the mutex to avoid deadlock
        if (ptc.fired && m_on_tip_changed)
            m_on_tip_changed(ptc.old_tip, ptc.old_height, ptc.new_tip, ptc.new_height);
        return true;
    }

    /// Set the estimated network tip height (from peer's version message).
    /// It paces add_headers' sub-batches and feeds the sync-progress log; it
    /// changes no validation.
    void set_peer_tip_height(uint32_t height) { m_peer_tip_height.store(height); }

    /// Estimated network tip height from the peer version handshake; 0 before
    /// the first peer reports. Read-only display accessor for the D-BTC
    /// dashboard sync-progress datum (synced height vs peer tip). Mirrors the
    /// D-BCH peer_tip_height() getter (PR #1055).
    uint32_t peer_tip_height() const { return m_peer_tip_height.load(std::memory_order_relaxed); }

    /// Dynamically seed a checkpoint at runtime (e.g., from RPC getblockhash).
    /// Only applied if the chain is still at or below the hardcoded checkpoint.
    /// This allows an accessible daemon to provide a more recent starting point.
    void set_dynamic_checkpoint(uint32_t height, const uint256& hash) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (height > m_tip_height) {
            IndexEntry entry;
            entry.block_hash = hash;
            entry.height = height;
            entry.chain_work = uint256::ONE;
            entry.status = HEADER_VALID_CHAIN;
            entry.header.m_previous_block.SetNull();
            put_header_internal(hash, entry);
            m_height_index[height] = hash;
            mark_height_dirty_internal(height);
            m_tip = hash;
            m_tip_height = height;
            m_best_work = entry.chain_work;
            persist_tip();
            LOG_INFO << "HeaderChain: dynamic checkpoint at height="
                     << height << " hash=" << hash.GetHex().substr(0, 16) << "...";
        }
    }

    /// Add a batch of headers (from a `headers` P2P message).
    /// Returns the number of new headers accepted.
    /// Headers of a chain with too little work are not stored (the rule of
    /// core/coin/header_work_floor.hpp).
    /// Processes in sub-batches to avoid holding the mutex for the entire batch.
    /// The reported peer tip only paces this (larger sub-batches and shorter
    /// yields far below it); every header is fully validated either way.
    int add_headers(const std::vector<BlockHeaderType>& headers) {
        uint32_t peer_tip = m_peer_tip_height.load(std::memory_order_relaxed);
        size_t BATCH_SIZE = (peer_tip > 0 && m_tip_height + 2100 < peer_tip) ? 500 : 50;
        int accepted = 0;
        PendingTipChange last_ptc;
        uint256 floor;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            floor = header_work_floor_internal();
        }
        core::coin::HeaderBatchWork work(headers, floor);
        for (size_t offset = 0; offset < headers.size(); offset += BATCH_SIZE) {
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                size_t end = std::min(offset + BATCH_SIZE, headers.size());
                for (size_t i = offset; i < end; ++i) {
                    if (enough_work_internal(work, floor, headers, i) && add_header_internal(headers[i]))
                        ++accepted;
                }
                // Capture any pending tip change from this batch
                if (m_pending_tip_change.fired)
                    last_ptc = m_pending_tip_change;
                m_pending_tip_change.fired = false;
            }
            // Yield between batches so ioc-thread callers (get_height,
            // is_synced, get_tip) can acquire the mutex.
            if (offset + BATCH_SIZE < headers.size()) {
                // Short yield far below the peer tip, longer near it.
                auto ms = (BATCH_SIZE >= 500) ? 1 : 10;
                std::this_thread::sleep_for(std::chrono::milliseconds(ms));
            }
        }
        if (work.refused() > 0) {
            std::lock_guard<std::mutex> lock(m_mutex);
            const auto now = std::chrono::steady_clock::now();
            if (m_last_low_work_log == std::chrono::steady_clock::time_point{}
                || now - m_last_low_work_log >= std::chrono::minutes(1)) {
                m_last_low_work_log = now;
                LOG_WARNING << "[EMB-BIP110] ignored headers on a chain with too little proven work ("
                            << headers.size() << " headers in the message); the tip is at height="
                            << m_tip_height;
            }
        }
        if (accepted > 0) {
            std::lock_guard<std::mutex> lock(m_mutex);
            persist_tip();
            // Progress indicator for header sync
            uint32_t peer_tip = m_peer_tip_height.load(std::memory_order_relaxed);
            if (peer_tip > 0 && m_tip_height > 0) {
                double pct = 100.0 * m_tip_height / peer_tip;
                // Log every 1% or every 2000 blocks
                static uint32_t s_last_logged = 0;
                if (m_tip_height - s_last_logged >= 2000 || pct >= 99.9) {
                    s_last_logged = m_tip_height;
                    LOG_INFO << "[BTC] Header sync: " << m_tip_height << "/" << peer_tip
                             << " (" << std::fixed << std::setprecision(1) << pct << "%)";
                }
            }
        }
        // Fire tip-changed callback OUTSIDE the mutex to avoid deadlock
        if (last_ptc.fired && m_on_tip_changed)
            m_on_tip_changed(last_ptc.old_tip, last_ptc.old_height, last_ptc.new_tip, last_ptc.new_height);
        return accepted;
    }

    /// Build a block locator for getheaders (BIP 31-style exponential backoff).
    /// Returns a list of block hashes from tip back to genesis.
    std::vector<uint256> get_locator() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return get_locator_internal();
    }

    /// Check if a prev_hash connects to our chain.
    bool is_connected(const uint256& prev_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return has_header_internal(prev_hash);
    }

    /// MAX_FUTURE_BLOCK_TIME: 7200 s (2 h).
    static constexpr int64_t MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60;

    /// The tip-age part of IsInitialBlockDownload (is_synced has no latch and
    /// no minimum-chain-work check): synced while now - tip_time <=
    /// DEFAULT_MAX_TIP_AGE (24 h), the age signed. A tip more than
    /// MAX_FUTURE_BLOCK_TIME (7200 s) after the local clock is not synced
    /// (Core refuses such a header against its adjusted time).
    static bool tip_age_synced(int64_t now, uint32_t tip_time)
    {
        const int64_t t = static_cast<int64_t>(tip_time);
        return t <= now + MAX_FUTURE_BLOCK_TIME &&
               now - t <= static_cast<int64_t>(core::coin::DEFAULT_MAX_TIP_AGE);
    }

    /// The clock add_header (time-too-new) and is_synced read, in seconds
    /// since the epoch; the system clock unless set.
    void set_clock(std::function<int64_t()> now) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_now = std::move(now);
    }

    /// Whether the chain is synced: tip_age_synced() against the wall clock.
    /// Both litecoind and dogecoind use 24 hours (86400s) as DEFAULT_MAX_TIP_AGE.
    /// Reference: litecoin/src/validation.h  DEFAULT_MAX_TIP_AGE = 24 * 60 * 60
    /// p2pool uses the same gate implicitly: getblocktemplate() fails until
    /// litecoind considers itself synced (tip within nMaxTipAge).
    bool is_synced() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return false;
        auto tip_opt = lookup_header_internal(m_tip);
        if (!tip_opt) return false;
        const int64_t now = now_internal();
        const uint32_t tip_time = block_time(tip_opt->header);
        const int64_t age = now - static_cast<int64_t>(tip_time);
        const bool synced = tip_age_synced(now, tip_time);
        // Log state changes (throttled via static)
        static bool s_last_synced = false;
        if (synced != s_last_synced) {
            LOG_INFO << "[EMB-BTC] Sync state changed: synced=" << synced
                     << " tip_age=" << age << "s height=" << m_tip_height;
            s_last_synced = synced;
        }
        return synced;
    }

    /// Get params (for external difficulty validation tests).
    const BTCChainParams& params() const { return m_params; }

    /// Register a callback fired when the chain tip changes (reorg or equal-work switch).
    /// Signature: void(old_tip_hash, old_height, new_tip_hash, new_height)
    using TipChangedCallback = std::function<void(const uint256&, uint32_t, const uint256&, uint32_t)>;
    void set_on_tip_changed(TipChangedCallback cb) { m_on_tip_changed = std::move(cb); }

private:
    /// The total work a chain of headers needs to be stored (caller holds
    /// mutex). The pinned minimum counts from genesis, so it applies to a chain
    /// rooted there. Minimum-difficulty networks have no floor.
    uint256 header_work_floor_internal() const {
        if (m_params.allow_min_difficulty) return uint256::ZERO;
        const auto tip = lookup_header_internal(m_tip);
        if (!tip) return uint256::ZERO;
        return core::coin::header_work_floor(
            tip->chain_work, get_block_proof(tip->header.m_bits),
            m_height_index.count(0) != 0 ? m_params.minimum_chain_work : uint256::ZERO);
    }

    /// May headers[i] be stored, by the work of its chain? (Caller holds mutex.)
    /// Yes for a header the chain holds or cannot connect: add_header_internal
    /// stores neither.
    bool enough_work_internal(core::coin::HeaderBatchWork<std::vector<BlockHeaderType>>& work, const uint256& floor,
                              const std::vector<BlockHeaderType>& headers, size_t i) const {
        if (floor.IsNull() || has_header_internal(block_hash(headers[i]))) return true;
        const auto parent = lookup_header_internal(headers[i].m_previous_block);
        if (!parent || parent->chain_work >= floor) return true;
        return work.allows(
            i, parent->chain_work, [](const BlockHeaderType& h) { return block_hash(h); },
            [](const BlockHeaderType& h) { return get_block_proof(h.m_bits); },
            [&](size_t k) {
                // The fork's headers are v2 from its first block on, v1 below it.
                const uint32_t height = parent->height + 1 + static_cast<uint32_t>(k - i);
                if (headers[k].is_v2() != (height >= m_params.blake2b_height)) return false;
                const uint256 hash = block_hash(headers[k]);   // null: a layout add_header_internal refuses
                return !hash.IsNull() && check_pow(hash, headers[k].m_bits, m_params.pow_limit);
            });
    }

    /// Add a single header (caller holds mutex).
    bool add_header_internal(const BlockHeaderType& header) {
        // Compute hashes
        uint256 bhash = block_hash(header);

        // A null hash means the BLAKE2b pipeline refused this header's layout
        // (unsupported flags / non-null xor_key). Reject — never index it.
        if (bhash.IsNull()) {
            LOG_WARNING << "[EMB-BIP110] REJECT header: unsupported v2 layout (null hash)";
            return false;
        }

        // Skip if already known
        if (has_header_internal(bhash))
            return false;

        // Genesis block special case: accept if it matches known genesis
        if (header.m_previous_block.IsNull()) {
            if (bhash != m_params.genesis_hash) {
                LOG_WARNING << "[EMB-BTC] REJECT genesis: hash=" << bhash.GetHex().substr(0, 16)
                            << " expected=" << m_params.genesis_hash.GetHex().substr(0, 16);
                return false; // wrong genesis
            }
            // The genesis header is accepted only while the chain has no tip.
            if (!m_tip.IsNull())
                return false;

            IndexEntry entry;
            entry.header = header;
            entry.block_hash = bhash;
            entry.height = 0;
            entry.chain_work = get_block_proof(header.m_bits);
            entry.status = HEADER_VALID_CHAIN;

            put_header_internal(bhash, entry);
            m_height_index[0] = bhash;
            mark_height_dirty_internal(0);
            m_tip = bhash;
            m_tip_height = 0;
            m_best_work = entry.chain_work;
            LOG_INFO << "[EMB-BTC] Genesis accepted: hash=" << bhash.GetHex()
                     << " bits=0x" << std::hex << header.m_bits << std::dec;
            return true;
        }

        // Must connect to an existing header
        auto prev_opt = lookup_header_internal(header.m_previous_block);
        if (!prev_opt) {
            LOG_DEBUG_COIND << "[EMB-BTC] ORPHAN header: hash=" << bhash.GetHex().substr(0, 16)
                      << " prev=" << header.m_previous_block.GetHex().substr(0, 16)
                      << " — not connected to chain";
            return false; // orphan — not connected
        }

        const auto& prev = *prev_opt;
        uint32_t new_height = prev.height + 1;

        // A block the chain must hold at this height (params.checkpoints).
        for (const auto& [cp_height, cp_hash] : m_params.checkpoints) {
            if (cp_height == new_height && cp_hash != bhash) {
                LOG_WARNING << "[EMB-BIP110] REJECT header at checkpoint height=" << new_height
                            << " hash=" << bhash.GetHex().substr(0, 16)
                            << " (the chain holds " << cp_hash.GetHex().substr(0, 16) << " there)";
                return false;
            }
        }

        // ── BIP-110 fork version/height gate (UNCONDITIONAL, before PoW) ─────────
        // This is what makes the node FOLLOW the BLAKE2b chain instead of the
        // higher-work canonical SHA256d chain. It runs on every header, before
        // the proof of work below.
        //   • height >= blake2b_height  ⇒ header MUST be v2 (bit31 set); a SHA256d
        //     header past the fork is foreign PoW → reject (bad-version-blake2b,
        //     Knots validation.cpp:4777-4784).
        //   • height <  blake2b_height  ⇒ header MUST be v1 (bit31 clear)
        //     (bad-version-sha256d, validation.cpp:4411-4416).
        //   • for a v2 header the committed m_height MUST equal new_height — the
        //     height is bound into the PoW h1 preimage (bad-header-height,
        //     validation.cpp:4778-4780), so this also pins PoW to the height.
        {
            const bool is_v2 = header.is_v2();
            const bool fork_active = (new_height >= m_params.blake2b_height);
            if (fork_active && !is_v2) {
                LOG_WARNING << "[EMB-BIP110] REJECT bad-version-blake2b at height=" << new_height
                            << " (SHA256d header past the fork) hash=" << bhash.GetHex().substr(0, 16);
                return false;
            }
            if (!fork_active && is_v2) {
                LOG_WARNING << "[EMB-BIP110] REJECT bad-version-sha256d at height=" << new_height
                            << " (v2 header before the fork) hash=" << bhash.GetHex().substr(0, 16);
                return false;
            }
            if (is_v2 && static_cast<uint32_t>(header.m_height) != new_height) {
                LOG_WARNING << "[EMB-BIP110] REJECT bad-header-height at height=" << new_height
                            << " committed=" << header.m_height << " hash=" << bhash.GetHex().substr(0, 16);
                return false;
            }
        }

        // Proof of work: every header's hash (the block hash: SHA256d before
        // the fork, BLAKE2b from it) meets its own nBits, and that target is
        // in range (not negative, not zero, not above the pow limit). Checked
        // for every header: the hash is already computed, so there is nothing
        // to save by skipping it.
        if (!check_pow(bhash, header.m_bits, m_params.pow_limit)) {
            LOG_WARNING << "[EMB-BIP110] PoW FAIL at height=" << new_height
                        << " hash=" << bhash.GetHex().substr(0, 16)
                        << " bits=0x" << std::hex << header.m_bits << std::dec;
            return false;
        }

        // time-too-new (Bitcoin Core ContextualCheckBlockHeader; Knots
        // validation.cpp:4739 compares the block time, block.hpp block_time):
        // the block time at most MAX_FUTURE_BLOCK_TIME (7200 s) after the
        // clock. The refusal is temporary: nothing is recorded (no index
        // entry, no failed mark) and no peer is charged, so the same header is
        // taken once the clock reaches it. Matches the reference
        // implementation (Knots validation.cpp:4920-4922 returns before
        // AddToBlockIndex at :4968; net_processing.cpp:1857-1858,
        // BLOCK_TIME_FUTURE: no punishment).
        const int64_t now = now_internal();
        const int64_t time = static_cast<int64_t>(block_time(header));
        if (time > now + MAX_FUTURE_BLOCK_TIME) {
            LOG_WARNING << "[EMB-BIP110] time-too-new at height=" << new_height
                        << " hash=" << bhash.GetHex().substr(0, 16)
                        << " time=" << time << " now=" << now;
            return false;
        }

        // Validate difficulty
        if (!validate_difficulty(header, new_height)) {
            LOG_WARNING << "[EMB-BTC] Difficulty FAIL at height=" << new_height
                        << " hash=" << bhash.GetHex().substr(0, 16)
                        << " bits=0x" << std::hex << header.m_bits << std::dec
                        << " prev_bits=0x" << prev.header.m_bits << std::dec;
            return false;
        }

        // Build index entry
        IndexEntry entry;
        entry.header = header;
        entry.block_hash = bhash;
        entry.height = new_height;
        entry.chain_work = prev.chain_work + get_block_proof(header.m_bits);
        entry.status = HEADER_VALID_CHAIN;

        put_header_internal(bhash, entry);

        // Update tip if this chain has more work, OR if a competing block
        // at the same height has equal work (equal-work reorg).
        //
        // On testnet (min-difficulty), ALL blocks have identical per-block work.
        // When our miner and the network both find a block at the same height,
        // the `>` check alone never fires — the chain permanently diverges.
        // The peer sending us this header represents network consensus (litecoind
        // accepted their block), so we switch to it.
        //
        // Flip-flop is impossible: once both headers are stored, re-receiving
        // either is a no-op (line 551 skips known hashes).  After switching,
        // our mining builds on the new tip, so no new blocks appear on the
        // old fork.
        bool dominated    = entry.chain_work > m_best_work;
        bool equal_at_tip = entry.chain_work == m_best_work
                         && new_height == m_tip_height
                         && bhash != m_tip;
        if (dominated || equal_at_tip) {
            uint32_t old_height = m_tip_height;
            uint256  old_tip    = m_tip;
            m_best_work = entry.chain_work;
            m_tip = bhash;
            m_tip_height = new_height;
            // Incremental height index update: if this header extends the
            // previous tip (common case during sync), just add one entry.
            // Only do a full rebuild on reorgs (tip changed branch).
            if (new_height == old_height + 1 && entry.header.m_previous_block == m_height_index[old_height]) {
                m_height_index[new_height] = bhash;
                mark_height_dirty_internal(new_height);
            } else {
                rebuild_height_index(bhash);
                if (equal_at_tip) {
                    LOG_WARNING << "[EMB-BTC] EQUAL-WORK REORG at height " << new_height
                                << ": old_tip=" << old_tip.GetHex().substr(0, 16)
                                << " new_tip=" << bhash.GetHex().substr(0, 16);
                } else if (new_height <= old_height && old_height > 0) {
                    LOG_WARNING << "[EMB-BTC] REORG detected: old_height=" << old_height
                                << " new_height=" << new_height << " hash=" << bhash.GetHex().substr(0, 16);
                }
            }
            // Defer reorg callback — will fire AFTER mutex is released by caller.
            // Firing inside the lock causes deadlock (callback → getwork → get_header → lock).
            m_pending_tip_change.fired = true;
            m_pending_tip_change.old_tip = old_tip;
            m_pending_tip_change.old_height = old_height;
            m_pending_tip_change.new_tip = bhash;
            m_pending_tip_change.new_height = new_height;
        }

        return true;
    }

    /// Validate that the header's nBits matches the expected difficulty.
    /// The ancestors the rule reads (the retarget window's first block, the
    /// last block not at the minimum difficulty) come from the header's own
    /// branch, by parent links, not from the best chain's height index: a
    /// header on a side branch is judged on its own ancestors.
    /// A chain seeded at a checkpoint (init's fast-start checkpoint, or
    /// set_dynamic_checkpoint) stores that root without its header fields: a
    /// header whose rule needs the root's fields, or an ancestor below it, is
    /// accepted when its branch reaches that root (only those roots are
    /// stored without a parent above height 0, or without nBits). Any other
    /// missing ancestor rejects the header.
    bool validate_difficulty(const BlockHeaderType& header, uint32_t new_height) {
        if (new_height < 1) return true;   // genesis

        auto prev_opt = lookup_header_internal(header.m_previous_block);
        if (!prev_opt) return false;
        const auto& tip = *prev_opt;
        if (is_seeded_root(tip))
            return true;    // the first header on a checkpoint: its nBits rule reads the root

        BranchWalker walker(*this, tip);
        uint32_t expected_bits = get_next_work_required(
            [&walker](uint32_t h) { return walker.at(h); }, tip.height, tip.header.m_bits,
            block_time(tip.header), block_time(header), m_params);
        if (walker.reached_root())
            return true;    // the rule reads at or below this branch's checkpoint root
        if (walker.missing())
            return false;   // an ancestor the rule needs is not stored
        return header.m_bits == expected_bits;
    }

    /// `cp` pins a header that hashes to its hash.
    bool pinned_root_header(const BTCChainParams::Checkpoint& cp) const {
        if (!cp.header) return false;
        if (block_hash(*cp.header) == cp.hash) return true;
        LOG_ERROR << "[EMB-BIP110] the checkpoint header at height=" << cp.height
                  << " does not hash to the pinned hash; the root is seeded without its fields";
        return false;
    }

    /// The store's "rules" key holds params.store_rules_version, else every
    /// key is removed and the key written. false when the store cannot be
    /// read, cleared or written. Caller: init(), before any concurrent access.
    bool ensure_store_rules_version() {
        const uint32_t v = m_params.store_rules_version;
        const std::vector<uint8_t> want{static_cast<uint8_t>(v), static_cast<uint8_t>(v >> 8),
                                        static_cast<uint8_t>(v >> 16), static_cast<uint8_t>(v >> 24)};
        std::vector<uint8_t> have;
        if (m_db->get("rules", have) && have == want)
            return true;
        return clear_store("under older header rules") && m_db->put("rules", want);
    }

    /// With a fast-start checkpoint above genesis, the stored chain holds the
    /// checkpoint and the required blocks (params.checkpoints), and its tip is
    /// not below the checkpoint; else every key is removed and the chain syncs
    /// again from the checkpoint. A chain from genesis that has not reached
    /// the checkpoint and a store without a height index (migrated on load)
    /// are kept. false when the store could not be read or cleared. Caller:
    /// init(), before any concurrent access.
    bool ensure_store_root() {
        const auto& cp = m_params.fast_start_checkpoint;
        std::vector<uint8_t> v;
        bool tip = false, genesis = false;
        if (!cp || cp->height == 0)
            return true;
        if (!m_db->lookup("tip", v, tip) || !m_db->lookup(make_height_key(0), v, genesis))
            return false;
        if (!tip || m_db->list_keys("i", 1).empty())
            return true;
        bool root_held = false;
        auto blocks = m_params.checkpoints;
        blocks.emplace_back(cp->height, cp->hash);
        for (const auto& [height, hash] : blocks) {
            bool found = false;
            if (!m_db->lookup(make_height_key(height), v, found))
                return false;
            if (!found && (genesis || height != cp->height))
                continue;   // not reached yet
            if (!found || v.size() != 32 || !std::equal(v.begin(), v.end(), reinterpret_cast<const uint8_t*>(hash.data())))
                return clear_store("under another root");
            root_held |= height == cp->height;
        }
        bool found = false;
        if (root_held && !m_db->lookup("height", v, found))
            return false;
        if (found && v.size() == 4
            && ((uint32_t{v[0]} << 24) | (uint32_t{v[1]} << 16) | (uint32_t{v[2]} << 8) | v[3]) < cp->height)
            return clear_store("under another root");
        return true;
    }

    /// Removes every key (scanned with for_each_prefix, removed in synced
    /// batches). false when the store cannot be read or cleared.
    bool clear_store(const char* why) {
        std::vector<std::string> keys;
        if (!m_db->for_each_prefix("", [&keys](const std::string& k, const std::vector<uint8_t>&) {
                keys.push_back(k);
                return true;
            }))
            return false;
        constexpr size_t kBatch = 10000;
        for (size_t i = 0; i < keys.size(); i += kBatch) {
            auto batch = m_db->create_batch();
            for (size_t j = i; j < keys.size() && j < i + kBatch; ++j)
                batch.remove(keys[j]);
            if (!batch.commit_sync())
                return false;
        }
        if (!keys.empty())
            LOG_WARNING << "[EMB-BIP110] cleared " << keys.size() << " keys stored " << why << ";"
                        << " the chain syncs again";
        return true;
    }

    /// A checkpoint root as init / set_dynamic_checkpoint store it: no parent
    /// and no header fields (a stored header has nBits, the pow check refuses
    /// a zero target).
    static bool is_seeded_root(const IndexEntry& e) {
        return e.header.m_previous_block.IsNull() && e.header.m_bits == 0;
    }

    /// The ancestors of one header by height, walking parent links down from
    /// it (get_next_work_required asks heights that never increase: the
    /// retarget window's first block once, or the min-difficulty run
    /// downward, so a whole validation walks each parent at most once).
    /// Remembers whether a walk stopped at a placeholder checkpoint root (an
    /// entry stored with a null parent above the height asked, or a seeded
    /// root asked for itself) or at a parent that is not stored. A root
    /// stored with its header is read like any header; its parent is not
    /// stored, so a walk below it stops as missing.
    class BranchWalker {
    public:
        BranchWalker(const HeaderChain& chain, IndexEntry from) : m_chain(chain), m_cur(std::move(from)) {}
        std::optional<IndexEntry> at(uint32_t h) {
            if (h > m_cur.height)
                return std::nullopt;   // above the walk (never asked by the rule)
            while (m_cur.height > h) {
                if (m_cur.header.m_previous_block.IsNull()) {
                    // A stored entry with a null parent above height h: only a
                    // placeholder checkpoint root (add_header_internal stores a
                    // header only on a stored parent, and init / set_dynamic_
                    // checkpoint store roots; a root with its header carries
                    // its real parent and is walked past as missing).
                    m_reached_root = true;
                    return std::nullopt;
                }
                auto parent = m_chain.lookup_header_internal(m_cur.header.m_previous_block);
                if (!parent || parent->height + 1 != m_cur.height) {
                    m_missing = true;
                    return std::nullopt;
                }
                m_cur = std::move(*parent);
            }
            if (is_seeded_root(m_cur)) {
                m_reached_root = true;
                return std::nullopt;
            }
            return m_cur;
        }
        bool reached_root() const { return m_reached_root; }
        bool missing() const { return m_missing; }
    private:
        const HeaderChain& m_chain;
        IndexEntry m_cur;
        bool m_reached_root{false};
        bool m_missing{false};
    };

    /// The stored header `hash` when a block on it may still count as recent:
    /// it is on the best chain at most `max_depth` blocks below the tip, or on
    /// a side branch that leaves the best chain at such a block (an equal-work
    /// sibling of the tip is one). Never a block above the tip. Reads at most
    /// max_depth + 2 headers. Caller holds the mutex.
    std::optional<IndexEntry> recent_parent_internal(const uint256& hash, uint32_t max_depth) const {
        const auto e = lookup_header_internal(hash);
        if (!e || e->height > m_tip_height) return std::nullopt;
        uint256 at = hash;
        for (auto cur = e; cur; cur = lookup_header_internal(at)) {
            if (m_tip_height - cur->height > max_depth) return std::nullopt;
            const auto best = m_height_index.find(cur->height);
            if (best != m_height_index.end() && best->second == at) return e;
            at = cur->header.m_previous_block;
        }
        return std::nullopt;
    }

    /// Internal get_header_by_height (caller holds mutex).
    std::optional<IndexEntry> get_header_by_height_internal(uint32_t h) const {
        auto it = m_height_index.find(h);
        if (it == m_height_index.end()) return std::nullopt;
        return lookup_header_internal(it->second);
    }

    /// Rebuild height index from a new tip back to genesis (chain walk).
    /// Marks every changed height dirty so flush_dirty() persists it.
    /// On a one-time legacy migration this walks the full chain — subsequent
    /// reorgs walk only as far as the divergence depth.
    void rebuild_height_index(const uint256& new_tip) {
        // Snapshot old mapping so we only dirty heights that actually change.
        std::unordered_map<uint32_t, uint256> old_index;
        old_index.swap(m_height_index);
        uint256 current = new_tip;
        while (!current.IsNull()) {
            auto cur_opt = lookup_header_internal(current);
            if (!cur_opt) break;
            uint32_t h = cur_opt->height;
            m_height_index[h] = current;
            auto oit = old_index.find(h);
            if (oit == old_index.end() || oit->second != current)
                mark_height_dirty_internal(h);
            current = cur_opt->header.m_previous_block;
        }
        // Any heights that were in the old index but not in the new one are now
        // orphan-chain entries; we don't have a way to delete LevelDB rows yet,
        // so they're left as stale records. Acceptable: reads through
        // m_height_index never see them, and the next reorg through the same
        // height will overwrite.
    }

    /// Block locator: exponential backoff from tip (caller holds mutex).
    std::vector<uint256> get_locator_internal() const {
        std::vector<uint256> locator;
        if (m_tip.IsNull()) return locator;

        int64_t step = 1;
        int64_t h = static_cast<int64_t>(m_tip_height);

        while (h >= 0) {
            auto it = m_height_index.find(static_cast<uint32_t>(h));
            if (it != m_height_index.end())
                locator.push_back(it->second);
            
            if (h == 0) break;
            h -= step;
            if (h < 0) h = 0;
            if (locator.size() > 10)
                step *= 2;
        }
        return locator;
    }

    // ─── LevelDB persistence ──────────────────────────────────────────────
    // Schema:
    //   "h" + block_hash(32 bytes) → IndexEntry (serialized as IndexEntryDiskV1)
    //   "i" + height(4 bytes BE)   → block_hash(32 bytes)  (Phase 1C — m_height_index persistence)
    //   "tip"                      → block_hash(32 bytes)
    //   "height"                   → uint32_t (4-byte BE)

    static std::string make_height_key(uint32_t h) {
        std::string k = "i";
        char buf[4];
        buf[0] = static_cast<char>((h >> 24) & 0xFF);
        buf[1] = static_cast<char>((h >> 16) & 0xFF);
        buf[2] = static_cast<char>((h >> 8) & 0xFF);
        buf[3] = static_cast<char>(h & 0xFF);
        k.append(buf, 4);
        return k;
    }

    static uint32_t parse_height_key(const std::string& k) {
        if (k.size() != 5 || k[0] != 'i') return UINT32_MAX;
        return (static_cast<uint32_t>(static_cast<uint8_t>(k[1])) << 24)
             | (static_cast<uint32_t>(static_cast<uint8_t>(k[2])) << 16)
             | (static_cast<uint32_t>(static_cast<uint8_t>(k[3])) <<  8)
             |  static_cast<uint32_t>(static_cast<uint8_t>(k[4]));
    }

    // ─── Phase 1C: LRU cache helpers ──────────────────────────────────────

    /// Move an existing cache entry to the front of the LRU list (most recent).
    void touch_lru_internal(const uint256& hash) const {
        auto pit = m_lru_iter.find(hash);
        if (pit == m_lru_iter.end()) return;
        if (pit->second == m_lru_order.begin()) return;
        m_lru_order.splice(m_lru_order.begin(), m_lru_order, pit->second);
    }

    /// Evict from the back of the LRU until we're at or below the cap.
    /// Dirty entries are never evicted — they have unwritten changes.
    void evict_lru_if_full_internal() const {
        auto bound = static_cast<size_t>(HEADER_CACHE_CAP);
        size_t guard = 0;
        while (m_headers.size() > bound && !m_lru_order.empty() && guard++ < bound) {
            const uint256 victim = m_lru_order.back();
            // Don't evict if dirty (would lose unflushed write).
            if (m_dirty_headers.count(victim)) {
                // Rotate dirty victim to the front so we try a different one.
                m_lru_order.splice(m_lru_order.begin(), m_lru_order, std::prev(m_lru_order.end()));
                auto it = m_lru_iter.find(victim);
                if (it != m_lru_iter.end()) it->second = m_lru_order.begin();
                continue;
            }
            m_lru_order.pop_back();
            m_lru_iter.erase(victim);
            m_headers.erase(victim);
        }
    }

    /// Insert into cache (or replace existing). Returns pointer into m_headers
    /// for the inserted entry. Triggers eviction if over cap. Pointer is stable
    /// only until the next cache mutation.
    const IndexEntry* insert_into_cache_internal(const uint256& hash, IndexEntry&& entry) const {
        auto pit = m_lru_iter.find(hash);
        if (pit != m_lru_iter.end()) {
            m_lru_order.splice(m_lru_order.begin(), m_lru_order, pit->second);
            auto& slot = m_headers[hash];
            slot = std::move(entry);
            return &slot;
        }
        m_lru_order.push_front(hash);
        m_lru_iter[hash] = m_lru_order.begin();
        auto [it, inserted] = m_headers.emplace(hash, std::move(entry));
        (void)inserted;
        evict_lru_if_full_internal();
        // After eviction, the iterator might still be valid (we don't evict the
        // entry we just inserted — it's at the front, eviction starts at back).
        return &it->second;
    }

    /// Read a single header from LevelDB by block_hash. Returns true if found.
    bool try_load_header_from_db_internal(const uint256& hash, IndexEntry& out) const {
        if (!m_db || !m_db->is_open()) return false;
        std::string key = "h";
        key.append(reinterpret_cast<const char*>(hash.data()), 32);
        std::vector<uint8_t> data;
        if (!m_db->get(key, data)) return false;
        try {
            PackStream ps(data);
            IndexEntryDiskV1 disk;
            ps >> disk;
            out = disk.to_entry();
            return true;
        } catch (const std::exception& e) {
            LOG_WARNING << "[EMB-BTC] try_load_header_from_db: corrupt entry hash="
                        << hash.GetHex().substr(0, 16) << " err=" << e.what();
            return false;
        }
    }

    /// Cache-then-DB lookup. Returns a copy (avoids pointer-stability hazards
    /// when callers do follow-up lookups). nullopt = not present anywhere.
    std::optional<IndexEntry> lookup_header_internal(const uint256& hash) const {
        auto it = m_headers.find(hash);
        if (it != m_headers.end()) {
            touch_lru_internal(hash);
            return it->second;
        }
        IndexEntry tmp;
        if (!try_load_header_from_db_internal(hash, tmp)) return std::nullopt;
        IndexEntry copy = tmp;
        insert_into_cache_internal(hash, std::move(tmp));
        return copy;
    }

    /// Existence check using cache + DB. Avoids loading the full entry into the
    /// cache for transient checks (count() / has_header() pattern).
    bool has_header_internal(const uint256& hash) const {
        if (m_headers.count(hash) > 0) return true;
        if (!m_db || !m_db->is_open()) return false;
        std::string key = "h";
        key.append(reinterpret_cast<const char*>(hash.data()), 32);
        return m_db->exists(key);
    }

    /// Store an entry in the cache and mark it dirty for the next flush.
    /// Use this in place of `m_headers[hash] = entry` to keep LRU + persistence
    /// state in sync.
    void put_header_internal(const uint256& hash, IndexEntry entry) {
        insert_into_cache_internal(hash, std::move(entry));
        m_dirty_headers.insert(hash);
    }

    /// Persist m_height_index entry to LevelDB on next flush.
    void mark_height_dirty_internal(uint32_t h) {
        m_dirty_heights.insert(h);
    }

    void persist_header(const IndexEntry& entry) {
        // Write-back model (matches Litecoin Core's setDirtyBlockIndex):
        // Mark header as dirty — actual DB write happens in flush_dirty().
        m_dirty_headers.insert(entry.block_hash);
    }

    /// Flush all dirty headers + height_index + tip to LevelDB in a single
    /// atomic WriteBatch with sync=true (fsync). Matches Litecoin Core's
    /// FlushStateToDisk() pattern. Caller must hold m_mutex.
    void flush_dirty() {
        if (!m_db || !m_db->is_open()) return;
        if (m_dirty_headers.empty() && m_dirty_heights.empty()) return;

        auto batch = m_db->create_batch();
        int header_count = 0;
        int height_count = 0;

        for (const auto& hash : m_dirty_headers) {
            auto it = m_headers.find(hash);
            if (it == m_headers.end()) continue;  // evicted before flush — should never happen given evict_lru protects dirty

            // Serialize as legacy V1 layout (with hash + prev_hash duplicates)
            // so a pre-Phase-1B binary can still read what we write.
            auto disk = IndexEntryDiskV1::from_entry(it->second);
            auto packed = pack(disk);
            std::vector<uint8_t> data(
                reinterpret_cast<const uint8_t*>(packed.data()),
                reinterpret_cast<const uint8_t*>(packed.data()) + packed.size());

            std::string key = "h";
            key.append(reinterpret_cast<const char*>(hash.data()), 32);
            batch.put(key, data);
            ++header_count;
        }

        // Phase 1C: persist m_height_index dirty entries under "i" + BE_height
        for (uint32_t h : m_dirty_heights) {
            auto it = m_height_index.find(h);
            if (it == m_height_index.end()) continue;
            std::vector<uint8_t> data(it->second.data(), it->second.data() + 32);
            batch.put(make_height_key(h), data);
            ++height_count;
        }

        // Include tip in the same atomic batch
        {
            std::vector<uint8_t> tip_data(m_tip.data(), m_tip.data() + 32);
            batch.put("tip", tip_data);

            uint32_t h = m_tip_height;
            std::vector<uint8_t> height_data(4);
            height_data[0] = (h >> 24) & 0xFF;
            height_data[1] = (h >> 16) & 0xFF;
            height_data[2] = (h >> 8) & 0xFF;
            height_data[3] = h & 0xFF;
            batch.put("height", height_data);
        }

        if (batch.commit_sync()) {
            m_dirty_headers.clear();
            m_dirty_heights.clear();
            LOG_DEBUG_COIND << "[EMB-BTC] flush_dirty: wrote " << header_count
                            << " headers + " << height_count << " height-index entries (synced)";
        } else {
            LOG_ERROR << "[EMB-BTC] flush_dirty: WriteBatch FAILED for " << header_count
                      << " headers + " << height_count << " height-index entries";
        }
    }

    void persist_tip() {
        // Write-back: flush all dirty headers + tip atomically.
        flush_dirty();
    }

    void load_from_db() {
        if (!m_db || !m_db->is_open()) return;

        auto t0 = std::chrono::steady_clock::now();

        // Phase 1C fast path: load m_height_index directly from "i:" entries.
        // This skips the full m_headers RAM residency that pre-Phase-1C used.
        auto i_keys = m_db->list_keys("i", 10000000);
        int hi_loaded = 0;
        if (!i_keys.empty()) {
            m_height_index.reserve(i_keys.size());
            for (auto& k : i_keys) {
                uint32_t h = parse_height_key(k);
                if (h == UINT32_MAX) continue;
                std::vector<uint8_t> data;
                if (!m_db->get(k, data) || data.size() != 32) continue;
                uint256 hash;
                memcpy(hash.data(), data.data(), 32);
                m_height_index[h] = hash;
                ++hi_loaded;
            }
            LOG_INFO << "[EMB-BTC] load_from_db: loaded " << hi_loaded
                     << " height-index entries directly (Phase 1C fast path)";
        }

        // Load tip
        bool need_migration = false;
        std::vector<uint8_t> tip_data;
        if (m_db->get("tip", tip_data) && tip_data.size() == 32) {
            memcpy(m_tip.data(), tip_data.data(), 32);
            // Lazy-load tip header into the cache so subsequent queries (e.g.
            // is_synced()) don't need to hit disk.
            auto tip_opt = lookup_header_internal(m_tip);
            if (tip_opt) {
                m_tip_height = tip_opt->height;
                m_best_work  = tip_opt->chain_work;
                if (hi_loaded == 0) {
                    // Phase 1C migration: older on-disk data has no "i:" entries.
                    // Do the legacy walk ONCE to populate m_height_index, persist,
                    // and let subsequent restarts use the fast path.
                    need_migration = true;
                }
            } else {
                LOG_WARNING << "[EMB-BTC] Tip hash in DB not found — resetting";
                m_tip.SetNull();
            }
        }

        if (need_migration) {
            LOG_INFO << "[EMB-BTC] load_from_db: legacy data detected, running one-time "
                     << "height-index migration (walks back from tip)";
            rebuild_height_index(m_tip);
            for (auto& [h, _] : m_height_index) mark_height_dirty_internal(h);
            // Flush right away so the next restart hits the fast path.
            flush_dirty();
            LOG_INFO << "[EMB-BTC] load_from_db: migration done, " << m_height_index.size()
                     << " height-index entries persisted";
        }

        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        LOG_INFO << "[EMB-BTC] load_from_db: ready in " << elapsed << "ms"
                 << " tip_height=" << m_tip_height
                 << " tip=" << (m_tip.IsNull() ? "(null)" : m_tip.GetHex().substr(0, 16) + "...")
                 << " m_headers_cached=" << m_headers.size()
                 << " m_height_index=" << m_height_index.size();
    }

    // ─── State ────────────────────────────────────────────────────────────

    BTCChainParams m_params;
    std::string    m_db_path;

    mutable std::mutex m_mutex;

    std::function<int64_t()> m_now;   // set_clock; empty: the system clock
    int64_t now_internal() const {
        return m_now ? m_now() : static_cast<int64_t>(std::time(nullptr));
    }

    // Phase 1C: bounded LRU cache for IndexEntry. The full m_height_index is
    // kept in RAM (~46 MB for the BTC mainnet tip), but m_headers is a
    // ~3 MB working-set cache backed by LevelDB. Front of m_lru_order is most
    // recently used; back is the eviction candidate. m_lru_iter gives O(1)
    // moves to front. All three are mutable so that const lookup helpers can
    // refresh LRU position / lazy-load on miss.
    static constexpr size_t HEADER_CACHE_CAP = 16384;
    mutable std::unordered_map<uint256, IndexEntry, Uint256Hasher>  m_headers; // block_hash → entry (LRU-bounded)
    mutable std::list<uint256>                                       m_lru_order;
    mutable std::unordered_map<uint256,
                               std::list<uint256>::iterator,
                               Uint256Hasher>                        m_lru_iter;

    std::unordered_map<uint32_t, uint256>                   m_height_index;  // height → block_hash (best chain only)

    uint256    m_tip;                                // best chain tip hash
    uint32_t   m_tip_height{0};
    uint256    m_best_work;

    // Peer-reported tip height (version message): paces add_headers'
    // sub-batches and the sync-progress log. No validation reads it.
    std::atomic<uint32_t> m_peer_tip_height{0};

    std::unique_ptr<core::LevelDBStore> m_db;

    /// Dirty sets: items modified since last flush (write-back model).
    std::unordered_set<uint256, Uint256Hasher> m_dirty_headers;
    std::unordered_set<uint32_t>               m_dirty_heights;

    /// Callback fired on tip change (reorg / equal-work switch).
    TipChangedCallback m_on_tip_changed;

    /// Deferred tip change — fired OUTSIDE mutex to avoid deadlock.
    struct PendingTipChange {
        bool fired{false};
        uint256 old_tip, new_tip;
        uint32_t old_height{0}, new_height{0};
    };
    PendingTipChange m_pending_tip_change;
    std::chrono::steady_clock::time_point m_last_low_work_log{};   // at most one line a minute
};

} // namespace coin
} // namespace bip110