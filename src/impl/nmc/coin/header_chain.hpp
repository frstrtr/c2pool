// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// NMC (Namecoin) Header Chain — embedded merge-mined Namecoin
///
/// Validated header-only chain skeleton for embedded merge-mined Namecoin.
///
/// Namecoin is a SHA256d Bitcoin fork. Its *plain* block header is byte-
/// identical to Bitcoin's (see block.hpp) and its difficulty retarget is the
/// classic Bitcoin 2016-block window. What makes Namecoin different from a
/// straight Bitcoin clone is MERGE-MINING: from the auxpow-activation height
/// onward, a Namecoin block may carry an AuxPow proof — a parent (BTC)
/// coinbase transaction plus the merkle branches that bind it to the parent
/// block header — instead of doing its own proof-of-work. The Namecoin block
/// hash still has to be < target, but the proof-of-work is *demonstrated on
/// the parent chain* via the AuxPow.
///
/// Mirror of src/impl/btc/coin/header_chain.hpp (class shape, namespace
/// conventions, include style). Re-homed into namespace nmc::coin so the NMC
/// coin tree is self-contained. Only core/* PUBLIC headers and the NMC-local
/// block.hpp are consumed. The btc tree is consumed READ-ONLY and is NOT
/// modified.
///
/// ======================= STATUS (P1d+ / PF-conformance) ==================
/// The AuxPow VERIFICATION GATE is WIRED — this is no longer a P0 stub:
///   * AuxPow::check_proof() walks all four legs — (1) chain-merkle to
///     reconstruct the merged-mining root, (2) the parent-coinbase MM-marker
///     commitment with the (nonce, chain_id) slot binding, (3) the parent-
///     coinbase tx-merkle leg against the parent header's merkle root, and
///     (4) the parent-block SHA256d PoW against the AUX target. add_auxpow_
///     header() REJECTS any header whose proof is not VALID (P1d rejection
///     contract) so an unproven merge-mined header can never be admitted.
///   * Consensus constants are PINNED as compiled values against
///     namecoin-core@6697dba src/kernel/chainparams.cpp, each guarded by a
///     red-able conformance KAT (PF): auxpow activation height (mainnet
///     19200 / testnet 0), aux chain id (0x0001), P2P magic, and the mainnet
///     genesis seed + hash. No TO-CONFIRM sentinel remains on the production
///     (factory) path; the -1 activation-height default is a deliberate
///     fail-closed sentinel for hand-built Params only.
/// STILL DEFERRED (scoped later, NOT a P0 fence):
///   * Live cross-check of the pinned constants vs a running .140 namecoind,
///     deferred to the PE item4 soak.
/// (The header-STORAGE / connect / LevelDB-persist path is WIRED -- see
///  connect_locked() + persist_entry_locked(); the prior "not yet persisted"
///  note was retired once P1e/P1f landed.)
/// ==========================================================================

#include "block.hpp"
#include "transaction.hpp"
#include "aux_id.hpp"        // NMC_AUXPOW_CHAIN_ID SSOT
#include "aux_expected_index.hpp"  // aux_expected_index (CAuxPow::getExpectedIndex)

#include <core/coin/header_work_floor.hpp>
#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/target_utils.hpp>  // chain::bits_to_target (parent-PoW, step 4)
#include <core/leveldb_store.hpp>  // P1f: core::LevelDBStore persistence
#include <core/coin/utxo.hpp>      // P1 PC: core::coin::DEFAULT_MAX_TIP_AGE (is_synced)

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <functional>
#include <mutex>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <span>
#include <stdexcept>
#include <vector>

// PD SSOT wire-in: build_mm_commitment() below delegates the merged-mining
// commitment byte layout to the cross-coin canonical builder rather than
// re-emitting it NMC-locally. Forward-declared here (instead of #include
// <c2pool/merged/merged_mining.hpp>) so this foundational coin header stays
// clear of that header boost/asio + jsonrpccxx include graph. The signature
// MUST track c2pool::merged::build_auxpow_commitment in merged_mining.hpp; the
// drift-guard KAT in test/auxpow_merkle_test.cpp fails closed if the layouts
// ever diverge. Definition lives in c2pool_merged_mining (linked by the test).
namespace c2pool { namespace merged {
std::vector<std::uint8_t> build_auxpow_commitment(const uint256& mm_root,
                                                  std::uint32_t tree_size,
                                                  std::uint32_t nonce);
} }  // namespace c2pool::merged

namespace nmc {
namespace coin {

// uint256 hasher for unordered containers (low-64 bits is already a uniform
// distribution over a cryptographic hash, no further mixing needed).
struct Uint256Hasher {
    size_t operator()(const uint256& h) const { return h.GetLow64(); }
};

// ─── PoW / identity hashes ───────────────────────────────────────────────────

/// Block version bit Namecoin sets on a header that carries an AuxPoW
/// (namecoin-core CPureBlockHeader::VERSION_AUXPOW).
inline constexpr int32_t VERSION_AUXPOW = 1 << 8;

/// The chain id's unit in a block version (namecoin-core
/// CPureBlockHeader::VERSION_CHAIN_START).
inline constexpr int32_t VERSION_CHAIN_START = 1 << 16;

/// Whether `header`'s version carries the AuxPoW flag.
inline bool has_auxpow_flag(const BlockHeaderType& header) {
    return (static_cast<int32_t>(header.m_version) & VERSION_AUXPOW) != 0;
}

/// The chain id in `header`'s version (namecoin-core
/// CPureBlockHeader::GetChainId, nVersion / VERSION_CHAIN_START). It is 1
/// exactly for versions 0x10000 to 0x1ffff; a negative version gives a
/// negative id or 0 (the division truncates toward zero).
inline int32_t version_chain_id(const BlockHeaderType& header) {
    return static_cast<int32_t>(header.m_version) / VERSION_CHAIN_START;
}

/// A legacy header: full version 1 (namecoin-core CPureBlockHeader::IsLegacy).
inline bool is_legacy_version(const BlockHeaderType& header) {
    return static_cast<int32_t>(header.m_version) == 1;
}

/// Compute SHA256d hash of the plain NMC block header (block identification).
/// Namecoin uses SHA256d for both identity and (own-chain) proof-of-work, so
/// — as on BTC — the identity hash and the own-PoW hash are the same value.
inline uint256 block_hash(const BlockHeaderType& header) {
    auto packed = pack(header);
    return Hash(packed.get_span());
}

/// Own-chain proof-of-work hash. Identical to block_hash() on a SHA256d chain;
/// kept as a distinct function for call-site symmetry across coins (LTC splits
/// these: scrypt for PoW, SHA256d for identity).
inline uint256 pow_hash(const BlockHeaderType& header) {
    auto packed = pack(header);
    return Hash(packed.get_span());
}

// ─── Merkle-branch walk (P1: AuxPow merkle-proof primitive) ────────────────

/// Walk a merkle BRANCH up to its root, starting from `leaf`.
///
/// The core primitive of AuxPow verification: BOTH legs of the proof are
/// merkle-branch walks — the chain-merkle leg (aux block hash → merged-mining
/// root, AuxPow::check_proof step 1) and the parent-coinbase leg (coinbase
/// txid → parent block tx-merkle-root, step 3). At level i, bit i of `index`
/// selects the side: if set, branch[i] is the LEFT sibling (running hash on the
/// right); else branch[i] is on the right. Each pair is SHA256d'd (the
/// Bitcoin/Namecoin merkle convention).
///
/// Byte-faithful port of legacy libcoind/data.cpp check_merkle_link() — the
/// same SSOT btc/ltc use — kept NMC-LOCAL per the coin fence (no btc/ltc
/// include; only core/* primitives: Hash, PackStream).
inline uint256 aux_merkle_root(const uint256& leaf,
                               const std::vector<uint256>& branch,
                               uint32_t index) {
    if (!branch.empty() && branch.size() < 32 && index >= (1u << branch.size()))
        throw std::invalid_argument("aux_merkle_root: index too large for branch depth");

    uint256 cur = leaf;
    for (size_t i = 0; i < branch.size(); ++i) {
        PackStream ps;
        if (i < 32 && ((index >> i) & 1u)) {
            ps << branch[i];   // sibling on the left
            ps << cur;
        } else {
            ps << cur;
            ps << branch[i];   // sibling on the right
        }
        auto sp = std::span<const unsigned char>(
            reinterpret_cast<const unsigned char*>(ps.data()), ps.size());
        cur = Hash(sp);        // SHA256d of the 64-byte concatenation
    }
    return cur;
}

// ─── Parent-coinbase txid (P1c: AuxPow step-3 leaf identity) ───────

/// Witness-stripped transaction id of the parent (BTC) coinbase.
///
/// AuxPow step 3 proves the parent coinbase is committed in the parent
/// block's transaction merkle root. That tree commits *txids*, NOT wtxids —
/// so the coinbase id MUST be hashed over the LEGACY (no-witness, no segwit
/// marker/flag) serialization even though a real BTC coinbase carries a
/// witness (the BIP141 segwit-commitment reserved value). Byte-for-byte
/// identical to the btc tree's compute_txid() (mempool.hpp) but kept
/// NMC-LOCAL per the coin fence: consumes only the nmc::coin transaction
/// serializer (TX_NO_WITNESS) + core::Hash, no btc include.
inline uint256 parent_coinbase_txid(const MutableTransaction& tx) {
    auto packed = pack(TX_NO_WITNESS(tx));
    return Hash(packed.get_span());
}

// ─── Merged-mining commitment scan (P1c-step2: AuxPow step-2 binding) ──

/// pchMergedMiningHeader — the 4-byte magic tag that precedes the merged-mining
/// commitment inside the parent coinbase scriptSig. Byte-faithful with
/// Namecoin/Bitcoin auxpow.cpp (the same SSOT btc/doge consume); kept NMC-LOCAL
/// per the coin fence (only std + core types, no btc include).
inline constexpr unsigned char MM_HEADER_MAGIC[4] = {0xfa, 0xbe, 'm', 'm'};

/// Read a little-endian uint32 from 4 bytes WITHOUT a host-endian memcpy: the
/// on-wire MM size/nonce fields are always little-endian.
inline uint32_t read_le32(const unsigned char* p) {
    return  static_cast<uint32_t>(p[0])
         | (static_cast<uint32_t>(p[1]) << 8)
         | (static_cast<uint32_t>(p[2]) << 16)
         | (static_cast<uint32_t>(p[3]) << 24);
}

/// Result of scanning a parent coinbase scriptSig for the merged-mining
/// commitment of a given chain-merkle root.
enum class MMScan {
    ABSENT,    //!< no MM magic in the scriptSig — nothing to assert (staged leg)
    MATCH,     //!< magic found and root/size/nonce/slot all bind correctly
    MISMATCH,  //!< magic found but the commitment is malformed or inconsistent
};

/// Step 2 of AuxPow verification: confirm the reconstructed chain-merkle root is
/// the one committed inside the parent coinbase's merged-mining marker, and that
/// this chain occupies the slot the (nonce, chain_id) binding demands.
///
/// Byte-faithful port of the coinbase scan in Namecoin/Bitcoin auxpow.cpp
/// (CAuxPow::check), kept NMC-LOCAL per the coin fence (only std + core types):
///   * the 4-byte MM magic must appear exactly once;
///   * the chain-merkle root must follow the magic immediately, stored in the
///     REVERSED (big-endian display) byte order auxpow.cpp uses;
///   * the next 4 LE bytes are the tree size and MUST equal 2^height;
///   * the following 4 LE bytes are the nonce, and chain_index MUST equal
///     aux_expected_index(nonce, chain_id, height).
/// Returns ABSENT only when the commitment is entirely absent — no MM magic AND
/// no reversed chain-root anywhere in the script — the staged-leg posture
/// (mirrors the null-parent-header gate in step 3): step 2 cannot be asserted off
/// a fixture carrying no marker, and the proof never upgrades to VALID regardless.
/// D2 (issue #980): the legacy no-magic "root in the first 20 bytes" back-compat
/// branch of the reference is now honoured. 170/787 real Namecoin auxpow blocks in
/// 19200..20000 (first h19414) carry NO 0xfabe6d6d magic and instead place the
/// reversed chain-root within the first 20 bytes of the parent coinbase scriptSig
/// (followed by LE size==2^height and nonce, chain_index==expected slot); without
/// this branch live sync wedges at h19414. The magic-present path is byte-identical
/// to before. Byte-faithful port of Namecoin/Bitcoin auxpow.cpp CAuxPow::check.
/// chain_merkle_root is taken by value (base_uint::begin() is non-const).
inline MMScan scan_mm_commitment(const std::vector<unsigned char>& script,
                                 uint256 chain_merkle_root,
                                 unsigned chain_height,
                                 int32_t expected_chain_id,
                                 uint32_t chain_index) {
    const unsigned char* magic = MM_HEADER_MAGIC;

    // The chain-merkle root is committed reversed (big-endian display order).
    const unsigned char* rb =
        reinterpret_cast<const unsigned char*>(chain_merkle_root.begin());
    std::vector<unsigned char> root_be(rb, rb + uint256::BYTES);
    std::reverse(root_be.begin(), root_be.end());

    // Common tail: read the 4-byte LE tree size + 4-byte LE nonce that follow the
    // reversed root at `root_pos`, and bind size==2^height and slot==expected.
    auto validate_tail =
        [&](std::vector<unsigned char>::const_iterator root_pos) -> MMScan {
        auto pc = root_pos + static_cast<std::ptrdiff_t>(root_be.size());
        if (script.end() - pc < 8)
            return MMScan::MISMATCH;  // missing the 4-byte size + 4-byte nonce
        uint32_t n_size  = read_le32(&*pc);
        uint32_t n_nonce = read_le32(&*(pc + 4));
        if (n_size != (1u << chain_height))
            return MMScan::MISMATCH;  // tree size disagrees with the branch depth
        if (chain_index != aux_expected_index(n_nonce, expected_chain_id, chain_height))
            return MMScan::MISMATCH;  // chain sits in the wrong deterministic slot
        return MMScan::MATCH;
    };

    auto magic_it = std::search(script.begin(), script.end(), magic, magic + 4);
    if (magic_it != script.end()) {
        // ── magic-present path (byte-identical to the pre-D2 behaviour) ──
        // Replay guard: exactly one MM header may appear (the reference rejects a
        // second so one parent block cannot smuggle two commitments for one chain).
        if (std::search(magic_it + 4, script.end(), magic, magic + 4) != script.end())
            return MMScan::MISMATCH;

        auto root_pos = magic_it + 4;
        if (static_cast<size_t>(script.end() - root_pos) < root_be.size())
            return MMScan::MISMATCH;  // truncated before the root
        if (!std::equal(root_be.begin(), root_be.end(), root_pos))
            return MMScan::MISMATCH;  // magic present but commits a different root
        return validate_tail(root_pos);
    }

    // ── D2 legacy no-magic back-compat branch ──
    // No merged-mining magic in the scriptSig. Search for the reversed chain-root
    // directly; the reference requires it to start within the first 20 bytes
    // (8-12 bytes are enough for extraNonce + nBits ahead of it). Absent the root
    // there is nothing to bind — staged posture (preserves the ABSENT contract).
    auto root_pos = std::search(script.begin(), script.end(),
                                root_be.begin(), root_be.end());
    if (root_pos == script.end())
        return MMScan::ABSENT;  // no commitment to bind against yet
    if (root_pos - script.begin() > 20)
        return MMScan::MISMATCH;  // present but not early enough (back-compat rule)
    return validate_tail(root_pos);
}

/// Build side -- the inverse of scan_mm_commitment(). Emit the canonical
/// merged-mining commitment payload a parent (BTC) coinbase scriptSig must carry
/// so this aux chain's work is provable. The byte layout is exactly the sequence
/// scan_mm_commitment() walks:
///     MM_HEADER_MAGIC(4) | chain_merkle_root REVERSED(32) | size_le32 | nonce_le32
/// where size = 2^chain_height is the chain-merkle tree size and the aux chain
/// occupies slot aux_expected_index(nonce, chain_id, chain_height). The root is
/// stored reversed (big-endian display order) to match auxpow.cpp. This emits
/// ONLY the MM marker payload; the caller (PD dual-target build path) prepends
/// any coinbase scriptSig framing (height push, extranonce). Delegates the byte layout to the cross-coin
/// SSOT c2pool::merged::build_auxpow_commitment (see body). chain_merkle_root is taken by value
/// because base_uint::begin() is non-const (same as scan_mm_commitment).
inline std::vector<unsigned char> build_mm_commitment(uint256 chain_merkle_root,
                                                      unsigned chain_height,
                                                      uint32_t nonce) {
    // SSOT adapter (bucket-2: v36-NATIVE SHARED STRUCTURE). The merged-mining
    // commitment byte layout is IDENTICAL across every merge-mined coin, so this
    // emits no parallel NMC-local path: it delegates to the cross-coin canonical
    // builder c2pool::merged::build_auxpow_commitment and contributes ONLY the
    // NMC-typed height->size mapping (chain-merkle tree size = 2^chain_height).
    // A single-NMC-under-BTC slot has chain_height == 0 -> size == 1. The byte
    // output (magic | root BE(32) | size LE32 | nonce LE32) is pinned identical
    // to the SSOT by the drift-guard KAT in test/auxpow_merkle_test.cpp.
    return c2pool::merged::build_auxpow_commitment(chain_merkle_root,
                                                   1u << chain_height,
                                                   nonce);
}

// ─── AuxPow (merge-mining proof) ─────────────────────────────────────────────

/// One aux-chain slot inside a parent coinbase's merged-mining merkle tree.
///
/// Kept NMC-LOCAL on purpose (P0 fence #4): do NOT lift this into
/// bitcoin_family/ or src/core/. A parent block can merge-mine several aux
/// chains at once; each occupies a deterministic slot in the chain-merkle-tree
/// keyed by (chain_id, merkle size, nonce). For NMC under a BTC parent the
/// list is normally length 1, but the type models the general case.
struct AuxChain {
    // chain_id: PINNED from canonical Namecoin Core @ 6697dba480 (branch
    // auxpow), src/kernel/chainparams.cpp:179/345/620/725 -> nAuxpowChainId =
    // 0x0001 across all four nets (main/testnet/testnet4/regtest). Defaults to
    // the aux_id.hpp SSOT so this slot-modeling struct never disagrees with the
    // consensus-bearing NMCChainParams::aux_chain_id. Live cross-check vs .140
    // namecoind deferred to PE item4 soak.
    int32_t  chain_id{static_cast<int32_t>(NMC_AUXPOW_CHAIN_ID)};  // = 0x0001 (pinned)
    uint256  aux_block_hash;      // the aux (NMC) block hash being committed
    uint32_t merkle_index{0};     // slot index within the chain merkle tree
};

/// AuxPow — the merge-mining proof attached to a Namecoin header once
/// merge-mining is active.
///
/// Field layout mirrors Namecoin's CAuxPow / Bitcoin's classic auxpow:
///   * the PARENT (BTC) coinbase transaction, which embeds the merged-mining
///     commitment in its scriptSig / an output script;
///   * the coinbase merkle BRANCH proving that coinbase is in the parent
///     block (parent_coinbase_branch + index);
///   * the CHAIN merkle BRANCH proving this aux chain's hash is in the
///     merged-mining merkle tree committed by the parent coinbase
///     (chain_merkle_branch + chain_index);
///   * the PARENT block header, whose proof-of-work is what actually backs
///     this Namecoin block.
///
/// The parent coinbase is modelled with the NMC-local MutableTransaction type
/// (Bitcoin-format tx; Namecoin's parent is BTC, same serialization). We do
/// NOT pull btc::coin::MutableTransaction here — the nmc tree stays
/// self-contained per the fence.
struct AuxPow {
    /// Parent (BTC) coinbase transaction carrying the MM commitment.
    MutableTransaction parent_coinbase;

    /// Hash of the parent block (redundant with parent_header, kept for the
    /// classic auxpow wire layout / quick checks).
    uint256 parent_block_hash;

    /// Merkle branch + index linking parent_coinbase into the parent block's
    /// transaction merkle root.
    std::vector<uint256> parent_coinbase_branch;
    int32_t              parent_coinbase_index{0};

    /// Merkle branch + index linking this aux chain's blockhash into the
    /// merged-mining merkle root committed inside the parent coinbase.
    std::vector<uint256> chain_merkle_branch;
    int32_t              chain_merkle_index{0};

    /// The parent (BTC) block header. Its SHA256d PoW is the work that backs
    /// the Namecoin block. We reuse the NMC-local BlockHeaderType because a
    /// BTC parent header is byte-identical in layout.
    BlockHeaderType parent_header;

    void SetNull() {
        parent_coinbase = MutableTransaction{};
        parent_block_hash.SetNull();
        parent_coinbase_branch.clear();
        parent_coinbase_index = 0;
        chain_merkle_branch.clear();
        chain_merkle_index = 0;
        parent_header.SetNull();
    }

    /// Whether the proof carries a parent header. A leg-only fixture's parent
    /// is all zero (SetNull); a real one is not -- even a parent whose nBits
    /// is 0, as namecoin-core's own regtest mining writes it. Namecoin never
    /// reads the parent's nBits (BlockHeaderType::IsNull's sentinel): its PoW
    /// is checked against the aux block's bits (CheckProofOfWork).
    bool has_parent_header() const {
        const auto& h = parent_header;
        return h.m_version != 0 || !h.m_previous_block.IsNull() || !h.m_merkle_root.IsNull()
            || h.m_timestamp != 0 || h.m_bits != 0 || h.m_nonce != 0;
    }

    bool IsNull() const { return !has_parent_header(); }

    /// Canonical Namecoin CAuxPow wire layout, fenced to the NMC tree (only
    /// core/* + nmc::coin types -- no btc/ or bitcoin_family/ include). A
    /// byte-faithful port of Namecoin CAuxPow / classic Bitcoin auxpow: the
    /// CMerkleTx coinbase leg, then the chain-merkle leg, then the parent
    /// header, in daemon field order:
    ///   1. parent_coinbase        -- parent (BTC) coinbase CTransaction,
    ///      read and written WITNESS-ALLOWED (TX_WITH_WITNESS), as the daemon
    ///      does (auxpow.h READWRITE(tx) with the stream's default params): a
    ///      BTC coinbase carries the BIP141 witness-reserved value since 2017,
    ///      and a peer serves it with the marker/flag whenever it stored it
    ///      that way; a stripped one (non-empty vin) reads the same, and one
    ///      without a witness writes exactly as before. The txid the parent
    ///      tx-merkle tree commits stays witness-stripped (parent_coinbase_txid);
    ///   2. parent_block_hash      -- CMerkleTx::hashBlock;
    ///   3. parent_coinbase_branch -- CMerkleTx::vMerkleBranch;
    ///   4. parent_coinbase_index  -- CMerkleTx::nIndex (int32 LE);
    ///   5. chain_merkle_branch    -- CAuxPow::vChainMerkleBranch;
    ///   6. chain_merkle_index     -- CAuxPow::nChainIndex (int32 LE);
    ///   7. parent_header          -- CAuxPow::parentBlock (80-byte header).
    /// Hand-written (not C2POOL_SERIALIZE_METHODS) because the parent coinbase
    /// needs the explicit TX_WITH_WITNESS param wrapper. Backs the P1f on-disk
    /// auxpow blob and is reused by PD dual-target wire path.
    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, TX_WITH_WITNESS(parent_coinbase));
        ::Serialize(s, parent_block_hash);
        ::Serialize(s, parent_coinbase_branch);
        ::Serialize(s, parent_coinbase_index);
        ::Serialize(s, chain_merkle_branch);
        ::Serialize(s, chain_merkle_index);
        ::Serialize(s, parent_header);
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        ::Unserialize(s, TX_WITH_WITNESS(parent_coinbase));
        ::Unserialize(s, parent_block_hash);
        ::Unserialize(s, parent_coinbase_branch);
        ::Unserialize(s, parent_coinbase_index);
        ::Unserialize(s, chain_merkle_branch);
        ::Unserialize(s, chain_merkle_index);
        ::Unserialize(s, parent_header);
    }

    /// Result of a (future) AuxPow verification.
    enum class CheckResult {
        NOT_IMPLEMENTED_P0,   //!< P0 leaf — verification path not built yet
        INCOMPLETE,           //!< P1b — merkle leg(s) wired; steps 2/3/4 pending
        VALID,
        INVALID,
    };

    /// Verify that this AuxPow actually proves work for `aux_block_hash`
    /// against the given expected aux chain id.
    ///
    /// P1b: step 1 (chain-merkle leg) is wired below via aux_merkle_root().
    /// The FULL implementation must, against
    /// a properly-pinned Namecoin chainparams:
    ///   1. recompute the merged-mining merkle root from `chain_merkle_branch`
    ///      + `chain_merkle_index` starting at `aux_block_hash`, and confirm
    ///      the slot derivation matches (chain_id, nonce) — i.e. consume the
    ///      btc tree's parent merkle-branch helper READ-ONLY;
    ///   2. confirm that root is committed in `parent_coinbase`'s MM marker;
    ///   3. recompute the parent tx-merkle-root from `parent_coinbase_branch`
    ///      + `parent_coinbase_index` and confirm it == parent_header merkle
    ///      root;
    ///   4. verify the PARENT block's proof-of-work (SHA256d(parent_header) <
    ///      target) — this is the parent-powhash verification path, consumed
    ///      from the btc tree READ-ONLY (e.g. btc::coin pow check).
    /// Until all four steps exist, NMC MUST NOT block-validate off this leaf.
    CheckResult check_proof(const uint256& aux_block_hash,
                            int32_t expected_chain_id,
                            uint32_t aux_bits = 0) const {
        // P1b+P1c — three merkle legs wired. Step 1 (chain-merkle) walks the
        // aux (NMC) block hash through chain_merkle_branch/index to reconstruct
        // the merged-mining root; step 2 (MM-marker) confirms that root is the
        // one committed inside the parent coinbase's merged-mining marker, with
        // the (nonce, chain_id) slot binding; step 3 (parent-coinbase tx-merkle)
        // walks the witness-stripped parent coinbase txid through
        // parent_coinbase_branch/index and, when a parent header is present,
        // requires it to reproduce that header's tx-merkle-root; step 4 (parent
        // PoW) verifies the parent block's SHA256d hash clears the AUX block's
        // target. A structurally-complete proof — all four legs, a matched MM
        // marker, a real parent header, and an aux_bits that the parent PoW
        // satisfies — is VALID. Absent any of those (a leg-only fixture: null
        // parent, no marker, or aux_bits unset) the proof stays INCOMPLETE, so
        // NMC never block-validates off a partial proof. Any malformed leg (negative slot index, an
        // index wider than its branch depth, a parent-coinbase leg that does not
        // reconstruct the parent header's tx-merkle-root, or an MM marker that
        // commits a different root / wrong tree-size / wrong slot) is INVALID.

        // namecoin-core auxpow.cpp:41-60, validation.cpp:1918: the parent
        // transaction is the parent block's coinbase (its first transaction),
        // the chain merkle branch has at most 30 levels, and the parent block
        // has no AuxPoW of its own.
        if (parent_coinbase_index != 0 || chain_merkle_branch.size() > 30 || has_auxpow_flag(parent_header))
            return CheckResult::INVALID;

        // ── step 1 (P1b): chain-merkle leg ──
        if (chain_merkle_index < 0)
            return CheckResult::INVALID;  // negative slot index is malformed
        uint256 reconstructed_mm_root;
        try {
            // Reconstruct the merged-mining merkle root; step 2 binds it to the
            // parent coinbase commitment.
            reconstructed_mm_root = aux_merkle_root(
                aux_block_hash, chain_merkle_branch,
                static_cast<uint32_t>(chain_merkle_index));
        } catch (const std::invalid_argument&) {
            return CheckResult::INVALID;  // branch index out of range for depth
        }

        // ── step 2 (P1c-step2): MM-marker commitment + chain_id/slot binding ──
        // Confirm the reconstructed MM root is the one committed inside the
        // parent coinbase's merged-mining marker, with the (nonce, chain_id)
        // slot binding. When the coinbase carries no marker (a leg-only
        // structural fixture, or an empty parent coinbase) there is nothing to
        // assert yet — staged posture, mirrors the null-parent-header gate in
        // step 3. A marker present but committing a different root / wrong size /
        // wrong slot is INVALID.
        bool mm_marker_matched = false;
        if (!parent_coinbase.vin.empty()) {
            MMScan scan = scan_mm_commitment(
                parent_coinbase.vin[0].scriptSig.m_data,
                reconstructed_mm_root,
                static_cast<unsigned>(chain_merkle_branch.size()),
                expected_chain_id,
                static_cast<uint32_t>(chain_merkle_index));
            if (scan == MMScan::MISMATCH)
                return CheckResult::INVALID;
            mm_marker_matched = (scan == MMScan::MATCH);
        }

        // ── step 3 (P1c): parent-coinbase tx-merkle leg ──
        // The parent tx-merkle tree commits the WITNESS-STRIPPED txid.
        const uint256 reconstructed_parent_merkle =
            aux_merkle_root(parent_coinbase_txid(parent_coinbase), parent_coinbase_branch, 0);
        // The equality gate only fires once a parent header is present: a real
        // proof always carries one, but a leg-only structural fixture leaves it
        // null and has nothing to match against yet (step 2 may also pend).
        if (has_parent_header() &&
            reconstructed_parent_merkle != parent_header.m_merkle_root)
            return CheckResult::INVALID;

        // ── step 4 (P1c-step4): parent proof-of-work vs the AUX target ──
        // The parent (BTC) block's SHA256d PoW hash is the work backing this
        // Namecoin block. Per Namecoin's CheckAuxPowProofOfWork the parent PoW
        // hash must satisfy the AUX (NMC) block's difficulty target — aux_bits,
        // the NMC header's nBits — NOT the parent header's own nBits. Target is
        // expanded with the shared core helper chain::bits_to_target(); the hash
        // is the nmc-local pow_hash(parent_header). No btc-tree dependency: both
        // helpers live outside src/impl/btc (core + nmc-local).
        //
        // aux_bits == 0 is the leg-only-fixture sentinel (caller has not supplied
        // the aux header's difficulty): step 4 is skipped and the proof stays
        // INCOMPLETE, mirroring the null-parent / no-marker gates above.
        bool parent_pow_ok = false;
        if (has_parent_header() && aux_bits != 0) {
            uint256 parent_powhash = pow_hash(parent_header);
            // The claimed target must be a target: not negative, not zero, no
            // overflow. Its upper bound (the chain's pow limit) is the header
            // chain's check (derive_target), made before this proof is checked.
            bool negative = false, overflow = false;
            uint256 aux_target;
            aux_target.SetCompact(aux_bits, &negative, &overflow);
            if (negative || overflow || aux_target.IsNull())
                return CheckResult::INVALID;
            // Valid PoW means hash <= target, i.e. NOT (hash > target) — same
            // ordering convention as the btc work_source block/share gate.
            if (parent_powhash > aux_target)
                return CheckResult::INVALID;  // parent has insufficient work
            parent_pow_ok = true;
        }

        // Only a structurally-complete proof is VALID: all four legs satisfied
        // against a real parent header, a matched MM-marker commitment, and a
        // parent PoW that clears the aux target. Anything short stays INCOMPLETE.
        if (parent_pow_ok && mm_marker_matched && has_parent_header())
            return CheckResult::VALID;

        return CheckResult::INCOMPLETE;
    }
};

// ─── Chain parameters ────────────────────────────────────────────────────────

/// NMC chain parameters. Mirror of btc::coin::BTCChainParams shape; Namecoin
/// shares Bitcoin's retarget window/spacing (SHA256d, 2016-block window,
/// 10-minute target).
struct NMCChainParams {
    // Namecoin shares Bitcoin's retarget window/spacing.
    static constexpr int64_t MAINNET_TARGET_TIMESPAN = 1209600;   // 2 weeks
    static constexpr int64_t MAINNET_TARGET_SPACING  = 600;       // 10 minutes
    static constexpr bool    MAINNET_ALLOW_MIN_DIFF  = false;

    static constexpr int64_t TESTNET_TARGET_TIMESPAN = 1209600;   // 2 weeks
    static constexpr int64_t TESTNET_TARGET_SPACING  = 600;       // 10 minutes
    static constexpr bool    TESTNET_ALLOW_MIN_DIFF  = true;

    static constexpr int64_t difficulty_adjustment_interval(int64_t timespan, int64_t spacing) {
        return timespan / spacing;
    }

    int64_t target_timespan{MAINNET_TARGET_TIMESPAN};
    int64_t target_spacing{MAINNET_TARGET_SPACING};
    bool    allow_min_difficulty{false};
    // consensus.nMinDifficultySince (namecoin-core kernel/chainparams.cpp):
    // the minimum-difficulty rule applies only to blocks timed after it
    // (testnet 1394838000, regtest 0).
    int64_t min_difficulty_since{0};
    bool    no_retargeting{false};

    /// namecoin-core Consensus::Params::AllowMinDifficultyBlocks.
    bool allow_min_difficulty_at(int64_t block_time) const {
        return allow_min_difficulty && block_time > min_difficulty_since;
    }
    uint256 pow_limit;
    uint256 genesis_hash;
    // Total work a synced chain from genesis has (chainparams nMinimumChainWork);
    // zero: none known. HeaderChain::add_headers.
    uint256 minimum_chain_work;
    // P2P network magic (Namecoin Core pchMessageStart). The 4-byte frame
    // prefix every parent-NMC P2P message carries; the embedded won-block
    // broadcaster (PE) needs it to talk the NMC wire protocol. SSOT for the
    // host get_chain_p2p_prefix table (a follow-on host slice references this).
    // Sourced from namecoin-core src/kernel/chainparams.cpp, NOT from memory.
    std::array<unsigned char, 4> p2p_magic{};

    // ── Merge-mining consensus parameters ──
    //
    // PINNED: every field below is now committed against namecoin-core
    // src/kernel/chainparams.cpp and cross-checked on a live namecoind
    // (synced .140). auxpow_activation_height (#258), pow_limit + genesis_hash
    // (#261/#262), aux_chain_id (#264) and p2p_magic (2b-ii) all carry their
    // per-field provenance in the inline comments. The earlier "placeholder
    // sentinel / TO-CONFIRM" banner is retired; default sentinels (-1) remain
    // only as a fail-safe so a hand-built Params never claims merge-mining is
    // active off an unset value.
    //
    // auxpow_activation_height: the height at/after which a Namecoin block MAY
    //   (and on mainnet, MUST) carry an AuxPow. Historically cited as 19200 on
    //   Namecoin mainnet — but this is left UNBAKED on purpose; -1 = unpinned.
    // PINNED per-network in mainnet()/testnet() factories below against
    // namecoin-core src/kernel/chainparams.cpp (consensus.nAuxpowStartHeight):
    // mainnet=19200, testnet=0, regtest/signet=0. Default -1 = unpinned so a
    // hand-built Params never claims merge-mining is active off a placeholder.
    int32_t auxpow_activation_height{-1};   // -1 = unpinned default; pinned per-net in factory
    // aux_chain_id: the chain id this NMC instance claims in the parent's
    //   merged-mining tree. PINNED via the aux_id.hpp SSOT (no longer a -1
    //   sentinel); live cross-check vs .140 namecoind deferred to PE item4 soak.
    int32_t aux_chain_id{static_cast<int32_t>(NMC_AUXPOW_CHAIN_ID)};                // = 0x0001; namecoin-core@6697dba src/kernel/chainparams.cpp:179/345/620/725

    bool    strict_chain_id{true};   // consensus.fStrictChainId (testnet: false)

    // legacy_blocks_before: consensus.nLegacyBlocksBefore, from namecoin-core
    // src/kernel/chainparams.cpp (mainnet 19200, testnet -1, regtest 0). A
    // legacy header (full version 1) at or above it is refused
    // ("late-legacy-block"); -1: always allowed.
    int32_t legacy_blocks_before{-1};

    // segwit_height: consensus.SegwitHeight, from namecoin-core
    // src/kernel/chainparams.cpp (mainnet 475000, testnet 232000, regtest 0).
    // At and after it a block template activates the segwit rule, and its
    // coinbase carries the witness commitment. -1 (unset): never.
    int32_t segwit_height{-1};

    // subsidy_halving_interval: consensus.nSubsidyHalvingInterval, from
    // namecoin-core src/kernel/chainparams.cpp (210000; regtest 150).
    uint32_t subsidy_halving_interval{210'000u};
    bool is_segwit_active(int32_t height) const { return segwit_height >= 0 && height >= segwit_height; }

    int64_t difficulty_adjustment_interval() const {
        return target_timespan / target_spacing;
    }

    /// Whether merge-mining is required at `height`. Returns false while the
    /// activation height is unpinned (sentinel -1) so the P0 leaf never claims
    /// merge-mining is active off a placeholder.
    bool is_auxpow_active(int32_t height) const {
        if (auxpow_activation_height < 0) return false; // TO-CONFIRM unpinned
        return height >= auxpow_activation_height;
    }

    /// namecoin-core Consensus::Params::AllowLegacyBlocks: whether a legacy
    /// header (full version 1) may sit at `height`.
    bool allow_legacy_blocks(int32_t height) const {
        return legacy_blocks_before < 0 || height < legacy_blocks_before;
    }

    /// NMC mainnet params skeleton. pow_limit + genesis_hash PINNED from
    /// namecoin-core src/kernel/chainparams.cpp (CMainParams). The 80-byte
    /// mainnet_genesis_header() seed is now PINNED + SHA256d-cross-checked
    /// (mainnet_genesis_header() below, KAT MainnetHeaderRederivesPinnedHash);
    /// no longer deferred.
    static NMCChainParams mainnet() {
        NMCChainParams p;
        p.target_timespan = MAINNET_TARGET_TIMESPAN;
        p.target_spacing  = MAINNET_TARGET_SPACING;
        p.allow_min_difficulty = MAINNET_ALLOW_MIN_DIFF;
        p.no_retargeting = false;
        // Namecoin mainnet powLimit = 2^224-1, PINNED from namecoin-core
        // src/kernel/chainparams.cpp:151 (CMainParams consensus.powLimit). Feeds
        // the retarget clamp (apply_retarget below); a genuine consensus value,
        // NOT the 0x1c007fff genesis-bits expansion the placeholder carried.
        p.pow_limit.SetHex("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // Namecoin mainnet genesis hash PINNED from namecoin-core
        // src/kernel/chainparams.cpp:202 (CMainParams hashGenesisBlock assert).
        p.genesis_hash.SetHex("000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770");
        // P2P magic PINNED: namecoin-core kernel/chainparams.cpp CMainParams
        // pchMessageStart = { 0xf9, 0xbe, 0xb4, 0xfe }. (Magic is a published
        // network constant, distinct from the genesis hash which stays
        // TO-CONFIRM pending a mainnet namecoind.)
        p.p2p_magic = {{ 0xf9, 0xbe, 0xb4, 0xfe }};
        // PINNED: namecoin-core CMainParams consensus.nAuxpowStartHeight = 19200
        // (src/kernel/chainparams.cpp). AuxPoW MAY appear at/after height 19200;
        // chain_id stays 1 (field default, nAuxpowChainId = 0x0001).
        p.auxpow_activation_height = 19200;
        p.legacy_blocks_before = 19200;   // CMainParams consensus.nLegacyBlocksBefore
        p.segwit_height = 475000;   // CMainParams consensus.SegwitHeight
        // namecoin-core ba124bac7 src/kernel/chainparams.cpp:176
        p.minimum_chain_work.SetHex("0000000000000000000000000000000000000000c4359afc65ff5ca49a7fd1d9");
        return p;
    }

    /// NMC testnet params skeleton. pow_limit PINNED (CTestNetParams); genesis
    /// PINNED + KAT-cross-checked against testnet_genesis_header().
    static NMCChainParams testnet() {
        NMCChainParams p;
        p.target_timespan = TESTNET_TARGET_TIMESPAN;
        p.target_spacing  = TESTNET_TARGET_SPACING;
        p.allow_min_difficulty = TESTNET_ALLOW_MIN_DIFF;
        p.min_difficulty_since = 1394838000;   // CTestNetParams nMinDifficultySince (15 Mar 2014)
        p.no_retargeting = false;
        // Namecoin testnet powLimit = 2^228-1, PINNED from namecoin-core
        // src/kernel/chainparams.cpp:314 (CTestNetParams consensus.powLimit).
        // Distinct from mainnet 2^224-1; consistent with the testnet3 genesis
        // bits=0x1d07fff8 pinned below (genesis target < powLimit).
        p.pow_limit.SetHex("0000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // Genesis PINNED against a live namecoind on namecoin testnet
        // (getblockhash 0 / getblockheader, 2026-06-19). block_hash(genesis_header)
        // re-derives this value (nmc_auxpow_wire_test GenesisTestnet KAT).
        p.genesis_hash.SetHex("00000007199508e34a9ff81e6ec0c477a4cccff2a4767a8eee39c11db367b008");
        // P2P magic PINNED: namecoin-core kernel/chainparams.cpp CTestNetParams
        // pchMessageStart = { 0xfa, 0xbf, 0xb5, 0xfe } (testnet3 -- matches the
        // pinned testnet3 genesis time=1296688602 above; testnet4 differs).
        p.p2p_magic = {{ 0xfa, 0xbf, 0xb5, 0xfe }};
        // PINNED: namecoin-core CTestNetParams consensus.nAuxpowStartHeight = 0
        // (fStrictChainId=false). AuxPoW is active from genesis on testnet, so
        // is_auxpow_active(0) must be true.
        p.auxpow_activation_height = 0;
        p.strict_chain_id = false;
        p.legacy_blocks_before = -1;   // CTestNetParams consensus.nLegacyBlocksBefore
        p.segwit_height = 232000;   // CTestNetParams consensus.SegwitHeight
        return p;
    }

    /// Namecoin testnet genesis header (the 80-byte parent the HeaderChain seeds
    /// at height 0). Fields PINNED against a live namecoind getblockheader on
    /// namecoin testnet, 2026-06-19:
    ///   version=1  time=1296688602  bits=0x1d07fff8  nonce=384568319
    ///   merkleroot=4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b
    /// SHA256d(header) == genesis_hash() above (verified locally + by KAT).
    static BlockHeaderType testnet_genesis_header() {
        BlockHeaderType g;
        g.m_previous_block.SetNull();
        g.m_version = 1;
        g.m_merkle_root.SetHex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
        g.m_timestamp = 1296688602;
        g.m_bits      = 0x1d07fff8;
        g.m_nonce     = 384568319;
        return g;
    }

    /// Namecoin MAINNET genesis header (the 80-byte parent the HeaderChain seeds
    /// at height 0). Fields PINNED against a live SYNCED mainnet namecoind
    /// (getblockhash 0 / getblockheader <hash> false, .140 PID 5860,
    /// blocks=830010 IBD=false, 2026-06-20):
    ///   version=1  time=1303000001  bits=0x1c007fff  nonce=0xa21ea192
    ///   merkleroot=41c62dbd9068c89a449525e3cd5ac61b20ece28c3c38b3f35b2161f0e6d3cb0d
    /// Source-anchored to namecoin-core@6697dba src/kernel/chainparams.cpp:200
    ///   CreateGenesisBlock(1303000001, 0xa21ea192, 0x1c007fff, 1, 50 * COIN):
    ///   version/time/bits/nonce match those literals, so the pin no longer
    ///   rests solely on the ephemeral .140 daemon.
    /// SHA256d(header) == 000000000062b72c..c770 == mainnet genesis_hash
    /// (verified locally + by the MainnetHeaderRederivesPinnedHash KAT). This
    /// retires the deferred mainnet_genesis_header() seed; the expected hash is
    /// external daemon truth, not self-derived from the header fields.
    static BlockHeaderType mainnet_genesis_header() {
        BlockHeaderType g;
        g.m_previous_block.SetNull();
        g.m_version = 1;
        g.m_merkle_root.SetHex("41c62dbd9068c89a449525e3cd5ac61b20ece28c3c38b3f35b2161f0e6d3cb0d");
        g.m_timestamp = 1303000001;
        g.m_bits      = 0x1c007fff;
        g.m_nonce     = 0xa21ea192;  // 2719621522
        return g;
    }

    /// NMC regtest params, from namecoin-core src/kernel/chainparams.cpp
    /// CRegTestParams: powLimit 2^255-1, a one-day timespan with 10-minute
    /// spacing, fPowAllowMinDifficultyBlocks and fPowNoRetargeting,
    /// nAuxpowStartHeight 0, nAuxpowChainId 1, pchMessageStart fabfb5da, and
    /// Bitcoin's regtest genesis (CreateTestnetGenesisBlock(1296688602, 2,
    /// 0x207fffff, 1, 50 * COIN), hash 0f9188f1..2206).
    static constexpr int64_t REGTEST_TARGET_TIMESPAN = 24 * 60 * 60;   // one day
    static constexpr int64_t REGTEST_TARGET_SPACING  = 600;            // 10 minutes

    static NMCChainParams regtest() {
        NMCChainParams p;
        p.target_timespan = REGTEST_TARGET_TIMESPAN;
        p.target_spacing  = REGTEST_TARGET_SPACING;
        p.allow_min_difficulty = true;
        p.no_retargeting = true;
        p.pow_limit.SetHex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        p.genesis_hash.SetHex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
        p.p2p_magic = {{ 0xfa, 0xbf, 0xb5, 0xda }};
        p.auxpow_activation_height = 0;
        p.legacy_blocks_before = 0;   // CRegTestParams consensus.nLegacyBlocksBefore
        p.segwit_height = 0;        // CRegTestParams consensus.SegwitHeight
        p.subsidy_halving_interval = 150;   // CRegTestParams consensus.nSubsidyHalvingInterval
        return p;
    }

    /// Namecoin regtest genesis header (Bitcoin's regtest genesis).
    /// SHA256d(header) == regtest().genesis_hash.
    static BlockHeaderType regtest_genesis_header() {
        BlockHeaderType g;
        g.m_previous_block.SetNull();
        g.m_version = 1;
        g.m_merkle_root.SetHex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
        g.m_timestamp = 1296688602;
        g.m_bits      = 0x207fffff;
        g.m_nonce     = 2;
        return g;
    }
};

// ─── Index Entry ─────────────────────────────────────────────────────────────

/// Status flags for header validation state (mirror of btc::coin shape).
enum HeaderStatus : uint32_t {
    HEADER_VALID_UNKNOWN  = 0,
    HEADER_VALID_HEADER   = 1,  // Header parsed and (own) PoW valid
    HEADER_VALID_TREE     = 2,  // Connected to genesis via prev_hash chain
    HEADER_VALID_CHAIN    = 3,  // Difficulty validated
};

/// A validated header with chain metadata (in-memory representation).
///
/// Mirror of btc::coin::IndexEntry, with an OPTIONAL AuxPow attachment: once
/// merge-mining is active a Namecoin header carries its parent-chain proof.
/// In P0 the AuxPow is stored structurally but NOT verified.
struct IndexEntry {
    BlockHeaderType        header;
    uint256                block_hash;   // SHA256d(header)
    uint32_t               height{0};
    uint256                chain_work;   // cumulative work up to this header
    HeaderStatus           status{HEADER_VALID_UNKNOWN};
    std::optional<AuxPow>  auxpow;       // merge-mining proof (P0: stored, unverified)
};

/// P1f on-disk layout for an IndexEntry (mirror of btc::coin::IndexEntryDiskV1,
/// adapted to NMC). Serialize order: header, block_hash, height, chain_work,
/// status (as uint32_t), then the AuxPow presence flag (uint8_t: 1 if the entry
/// carried a merge-mining proof, else 0).
///
/// P1f(a): the AuxPow proof blob is persisted behind has_auxpow using the
/// canonical Namecoin CAuxPow wire layout (AuxPow::Serialize, fenced to
/// src/impl/nmc/). When has_auxpow == 1 the blob trails the flag and is
/// restored verbatim on load; when 0, nothing follows. The entry's status
/// (HEADER_VALID_CHAIN for a merge-mined header) is preserved either way, so
/// the restored chain's validation state is never lost.
struct IndexEntryDiskV1 {
    BlockHeaderType header;
    uint256         block_hash;   // SHA256d(header)
    uint32_t        height{0};
    uint256         chain_work;   // cumulative work up to this header
    HeaderStatus    status{HEADER_VALID_UNKNOWN};
    uint8_t         has_auxpow{0};  // presence flag for the trailing blob
    std::optional<AuxPow> auxpow;   // P1f(a): proof blob, present iff has_auxpow

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, header);
        ::Serialize(s, block_hash);
        ::Serialize(s, height);
        ::Serialize(s, chain_work);
        ::Serialize(s, static_cast<uint32_t>(status));
        ::Serialize(s, has_auxpow);
        // P1f(a): the canonical CAuxPow blob trails the flag iff present.
        if (has_auxpow)
            ::Serialize(s, *auxpow);
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        ::Unserialize(s, header);
        ::Unserialize(s, block_hash);
        ::Unserialize(s, height);
        ::Unserialize(s, chain_work);
        uint32_t st;
        ::Unserialize(s, st);
        status = static_cast<HeaderStatus>(st);
        ::Unserialize(s, has_auxpow);
        // P1f(a): read the canonical CAuxPow blob iff the flag says it is there.
        if (has_auxpow) {
            AuxPow ap;
            ::Unserialize(s, ap);
            auxpow = std::move(ap);
        } else {
            auxpow = std::nullopt;
        }
    }

    /// Materialize the slim in-memory form. auxpow is reconstructed as nullopt
    /// in this leg (blob deferred); status carries the merge-mined verdict.
    ///
    /// MEMORY: the resident IndexEntry deliberately does NOT carry the AuxPow
    /// blob. It stays on disk behind has_auxpow and is never needed after
    /// admission (verification runs BEFORE connect); keeping it resident across
    /// the ~740k-header NMC history is the OOM balloon this defers. status
    /// (HEADER_VALID_CHAIN for a merge-mined header) preserves the validation
    /// verdict, matching connect_locked which also drops the blob post-persist.
    IndexEntry to_entry() const {
        IndexEntry e;
        e.header     = header;
        e.block_hash = block_hash;
        e.height     = height;
        e.chain_work = chain_work;
        e.status     = status;
        e.auxpow     = std::nullopt;  // blob stays on disk behind has_auxpow
        return e;
    }

    /// Build the on-disk form from a slim entry.
    static IndexEntryDiskV1 from_entry(const IndexEntry& e) {
        IndexEntryDiskV1 d;
        d.header      = e.header;
        d.block_hash  = e.block_hash;
        d.height      = e.height;
        d.chain_work  = e.chain_work;
        d.status      = e.status;
        d.has_auxpow  = e.auxpow.has_value() ? 1 : 0;
        d.auxpow      = e.auxpow;      // P1f(a): carry the proof blob too
        return d;
    }
};

/// Work represented by a compact target. Mirror of btc::coin::get_block_proof
/// (src/impl/btc/coin/header_chain.hpp) — NMC is a SHA256d Bitcoin fork, so the
/// work metric is identical. Kept local to the NMC lane (btc tree is read-only;
/// core/ is an exceptional SSOT) rather than cross-including the btc header.
///   work = 2^256 / (target + 1) = ~target / (target + 1) + 1
inline uint256 get_block_proof(uint32_t bits) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(bits, &negative, &overflow);
    if (negative || target.IsNull() || overflow)
        return uint256::ZERO;
    return (~target / (target + uint256::ONE)) + uint256::ONE;
}

/// The target `bits` claims, when it is in range: not negative, not zero, no
/// overflow, not above `pow_limit` (namecoin-core pow.cpp DeriveTarget). Every
/// header's nBits is checked with it before its proof of work or its work.
inline std::optional<uint256> derive_target(uint32_t bits, const uint256& pow_limit) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(bits, &negative, &overflow);
    if (negative || target.IsNull() || overflow || target > pow_limit)
        return std::nullopt;
    return target;
}

// NMC Difficulty Retarget
// Mirror of btc::coin::calculate_next_work_required / get_next_work_required
// (src/impl/btc/coin/header_chain.hpp). Namecoin is a SHA256d Bitcoin fork and
// shares Bitcoin's 2016-block retarget window / 10-minute spacing, so the
// retarget algorithm is identical. Kept local to the NMC lane (the btc tree is
// read-only; core/ is the exceptional SSOT) rather than cross-including the btc
// header. Adapted from Bitcoin Core pow.cpp (MIT license).

/// Core retarget calculation: adjust difficulty based on actual vs target
/// timespan.
inline uint32_t calculate_next_work_required(
    uint32_t tip_bits,
    int64_t tip_time,
    int64_t first_block_time,
    const NMCChainParams& params)
{
    if (params.no_retargeting)
        return tip_bits;

    int64_t actual_timespan = tip_time - first_block_time;

    // Clamp to [timespan/4, timespan*4].
    if (actual_timespan < params.target_timespan / 4)
        actual_timespan = params.target_timespan / 4;
    if (actual_timespan > params.target_timespan * 4)
        actual_timespan = params.target_timespan * 4;

    // Retarget.
    uint256 bn_new;
    bn_new.SetCompact(tip_bits);
    const uint256 bn_pow_limit = params.pow_limit;

    // Intermediate uint256 can overflow by 1 bit (same guard as btc/ltc).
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
inline uint32_t get_next_work_required(
    std::function<std::optional<IndexEntry>(uint32_t)> get_ancestor,
    uint32_t tip_height,
    uint32_t tip_bits,
    uint32_t tip_time,
    uint32_t new_time,
    const NMCChainParams& params)
{
    uint256 pow_limit_compact;
    pow_limit_compact = params.pow_limit;
    uint32_t pow_limit_bits = pow_limit_compact.GetCompact();

    // Next block height.
    uint32_t new_height = tip_height + 1;
    int64_t interval = params.difficulty_adjustment_interval();

    // Only change once per difficulty adjustment interval.
    if (new_height % interval != 0) {
        if (params.allow_min_difficulty_at(new_time)) {
            // namecoin-core keeps old namecoind's unsigned time comparison: a
            // block timed before its parent is also a minimum-difficulty block.
            if (static_cast<int64_t>(new_time) < static_cast<int64_t>(tip_time))
                return pow_limit_bits;
            // Testnet special rule: if >2x target spacing since last block,
            // allow a min-difficulty block.
            if (static_cast<int64_t>(new_time) > static_cast<int64_t>(tip_time) + params.target_spacing * 2)
                return pow_limit_bits;

            // Return the last non-special-min-difficulty-rules block.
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

    // The retarget window's first block: `interval - 1` blocks back (2015,
    // as Bitcoin), and `interval` blocks back (2016) once the tip is at or
    // after the auxpow start height (namecoin-core pow.cpp GetNextWorkRequired:
    // nAuxpowStartHeight, past the first interval).
    int64_t blocks_to_go_back = interval - 1;
    if (params.auxpow_activation_height >= 0
        && static_cast<int64_t>(tip_height) >= params.auxpow_activation_height
        && static_cast<int64_t>(tip_height) + 1 > interval)
        blocks_to_go_back = interval;
    if (blocks_to_go_back > static_cast<int64_t>(tip_height))
        return tip_bits;   // a chain rooted above its genesis: no window below the root

    uint32_t first_height = static_cast<uint32_t>(tip_height - blocks_to_go_back);
    auto first_entry = get_ancestor(first_height);
    if (!first_entry)
        return tip_bits; // shouldn't happen for a connected chain

    int64_t first_time = first_entry->header.m_timestamp;

    return calculate_next_work_required(tip_bits, tip_time, first_time, params);
}

// ─── HeaderChain ─────────────────────────────────────────────────────────────

/// One entry of a 'headers' message: the 80-byte base header and, iff the
/// version flags AuxPoW, the merge-mining proof that backs it.
struct WireHeader {
    BlockHeaderType        header;
    std::optional<AuxPow>  auxpow;
};

/// Header-only chain for embedded NMC. Mirrors the public surface of
/// btc::coin::HeaderChain. The validation internals are WIRED: AuxPow gate
/// (P1d), in-memory connect / cumulative-work / fork-choice (P1e) and LevelDB
/// persistence (P1f). The only deferred leg is the live-node constant
/// cross-check (PE item4 soak); see the STATUS banner above.
class HeaderChain {
public:
    explicit HeaderChain(const NMCChainParams& params, const std::string& db_path = "")
        : m_params(params)
        , m_db_path(db_path)
    {
    }

    ~HeaderChain() = default;

    // Disable copy (mirror of btc).
    HeaderChain(const HeaderChain&) = delete;
    HeaderChain& operator=(const HeaderChain&) = delete;

    /// Initialize the chain. Opens LevelDB at m_db_path (when set) and reloads
    /// persisted state via load_from_db(); degrades to in-memory on open
    /// failure (mirror of btc). Returns true.
    bool init() {
        LOG_INFO << "[EMB-NMC] HeaderChain::init() db_path="
                 << (m_db_path.empty() ? "(in-memory)" : m_db_path);
        if (m_db_path.empty())
            return true;                        // pure in-memory mode

        core::LevelDBOptions opts;
        opts.write_buffer_size = 2 * 1024 * 1024;   // 2MB
        opts.block_cache_size  = 4 * 1024 * 1024;   // 4MB
        m_db = std::make_unique<core::LevelDBStore>(m_db_path, opts);
        if (!m_db->open()) {
            // Non-fatal (mirror of btc): degrade to in-memory and keep running.
            LOG_WARNING << "[EMB-NMC] HeaderChain LevelDB open FAILED at "
                        << m_db_path << " -- continuing in-memory";
            m_db.reset();
            return true;
        }
        LOG_INFO << "[EMB-NMC] HeaderChain LevelDB opened at " << m_db_path;
        if (!ensure_rules_version()) {
            LOG_ERROR << "[EMB-NMC] the header store at " << m_db_path
                      << " could not be checked or cleared -- continuing in-memory: NMC headers"
                      << " will not persist, and the node syncs them again on its next start";
            m_db.reset();
            return true;
        }
        load_from_db();
        if (!chain_links_to_root()) {
            LOG_WARNING << "[EMB-NMC] the stored chain has a gap between its tip and its root";
            m_index.clear();
            m_tip.SetNull();
            m_tip_height = 0;
            m_best_work.SetNull();
            m_best_chain.clear();
            m_fallback_valid = false;
            if (!reset_store("with a gap in the stored chain")) {
                LOG_ERROR << "[EMB-NMC] continuing in-memory: NMC headers will not persist,"
                          << " and the node syncs them again on its next start";
                m_db.reset();
            }
        }
        return true;
    }

    /// The header rules a store's headers were admitted under. A store that
    /// does not carry this version (written before these rules) is cleared,
    /// and the chain syncs again under them.
    static constexpr uint8_t HEADER_RULES_VERSION = 1;

    /// Current chain tip (best header); std::nullopt on an empty chain.
    std::optional<IndexEntry> tip() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return std::nullopt;
        auto it = m_index.find(m_tip);
        if (it == m_index.end()) return std::nullopt;
        return it->second;
    }

    /// Current chain tip height (0 if empty).
    uint32_t height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_tip_height;
    }

    /// Cumulative work at the tip.
    uint256 cumulative_work() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_best_work;
    }

    /// Number of headers tracked.
    size_t size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_index.size();
    }

    /// Whether a header with `block_hash` is known.
    bool has_header(const uint256& block_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_index.find(block_hash) != m_index.end();
    }

    /// Look up a header by its block hash.
    std::optional<IndexEntry> get_header(const uint256& block_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_index.find(block_hash);
        if (it == m_index.end()) return std::nullopt;
        return it->second;
    }

    /// P1f: build a block locator for getheaders (BIP 31-style exponential
    /// backoff) by walking the tip's ancestry through m_previous_block. Walking
    /// parent links always follows the BEST chain we just fork-chose, so the
    /// locator stays correct across reorgs without a separate height index.
    /// Returns hashes tip..root: dense near the tip, doubling the stride after
    /// the first 10 entries, with the chain root always anchoring the list.
    /// The best chain's hashes by height are kept between calls
    /// (m_best_chain), so a call walks only the headers connected since the
    /// last one, down to where they meet it (a reorg's fork point), not the
    /// whole history: during the NMC IBD it is asked once per 2000-header
    /// batch, and the full walk is ~850k lookups under m_mutex.
    std::vector<uint256> get_locator() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<uint256> locator;
        if (m_tip.IsNull()) return locator;

        // A tip and index size whose walk found a dangling link: the fallback
        // locator computed for them, not another full walk per call.
        const bool dangling = m_fallback_valid && m_fallback_tip == m_tip
                           && m_fallback_size == m_index.size();
        if (!dangling && refresh_best_chain_locked()) {
            int64_t step = 1;
            for (int64_t h = static_cast<int64_t>(m_best_chain.size()) - 1; h >= 0; h -= step) {
                locator.push_back(m_best_chain[static_cast<size_t>(h)]);
                if (locator.size() > 10)
                    step *= 2;
            }
            if (locator.back() != m_best_chain.front())
                locator.push_back(m_best_chain.front());
            return locator;
        }
        if (dangling)
            return m_fallback_locator;

        // A dangling parent link (not produced by connect_locked; a damaged
        // store could): the full walk, stopping cleanly at the gap, kept until
        // the tip or the index changes.
        if (!m_dangling_logged) {
            m_dangling_logged = true;
            LOG_WARNING << "[EMB-NMC] get_locator: the tip's ancestry has a dangling parent link;"
                        << " the locator stops at the gap";
        }
        // Materialise the tip's ancestry (tip..root) via parent links.
        std::vector<uint256> ancestry;
        uint256 cursor = m_tip;
        while (true) {
            ++m_locator_steps;
            auto it = m_index.find(cursor);
            if (it == m_index.end()) break;        // dangling link -- stop cleanly
            ancestry.push_back(cursor);
            if (it->second.height == 0) break;     // reached chain root
            cursor = it->second.header.m_previous_block;
        }
        if (ancestry.empty()) return locator;

        // BIP 31-style exponential backoff over the ancestry.
        int64_t step = 1;
        for (size_t i = 0; i < ancestry.size(); i += static_cast<size_t>(step)) {
            locator.push_back(ancestry[i]);
            if (locator.size() > 10)
                step *= 2;
        }
        // Guarantee the chain root anchors the locator.
        if (locator.back() != ancestry.back())
            locator.push_back(ancestry.back());
        m_fallback_valid = true;
        m_fallback_tip = m_tip;
        m_fallback_size = m_index.size();
        m_fallback_locator = locator;
        return locator;
    }

    /// Add a single plain (non-merge-mined) header.
    /// P1e storage leg: in-memory connect path. On an empty chain the header
    /// seeds the chain root (height 0, checkpoint anchor); otherwise it must
    /// connect to a known parent via m_previous_block. The activation gate
    /// decides admissibility from the connected height (a plain header is
    /// admissible only BELOW activation). While the activation height is the
    /// -1 sentinel the gate returns REJECT_UNPINNED, so in production nothing
    /// connects -- the P1 leaf never builds chain off a placeholder constant.
    /// NO difficulty/PoW validation and NO cumulative-work summation yet (the
    /// next sub-leg); this leg pins connection topology + the activation gate.
    bool add_header(const BlockHeaderType& header) {
        const std::vector<BlockHeaderType> one{header};
        const uint256 floor = header_work_floor();
        core::coin::HeaderBatchWork work(one, floor);
        const bool ok = enough_work(work, floor, one, 0, [&](size_t) { return proof_meets_bits(header, nullptr); })
                     && store_header(header);
        log_low_work(work.refused(), 1);
        return ok;
    }

    /// Verify the AuxPow consensus GATE for an incoming merge-mined header.
    /// P1d: factored out so the gate is unit-testable independently of the
    /// (still-deferred) header-storage path. Runs the full four-leg
    /// AuxPow::check_proof against the AUX block hash (block_hash(header)), this
    /// chain's claimed aux_chain_id, and the header's own nBits as the aux PoW
    /// target (Namecoin checks the parent PoW against the AUX bits, not the
    /// parent's own). A header is admissible ONLY when this returns VALID.
    AuxPow::CheckResult verify_auxpow_header(const BlockHeaderType& header,
                                             const AuxPow& auxpow) const {
        // namecoin-core auxpow.cpp:44: the parent is not a block of this chain.
        if (m_params.strict_chain_id
            && static_cast<int32_t>(auxpow.parent_header.m_version) / (1 << 16) == m_params.aux_chain_id)
            return AuxPow::CheckResult::INVALID;
        return auxpow.check_proof(block_hash(header), m_params.aux_chain_id,
                                  header.m_bits);
    }

    /// P1e: verdict for the activation-height admission gate.
    enum class AdmitResult {
        ADMIT,                    // height / auxpow-presence consistent (proof checked separately)
        REJECT_PREMATURE_AUXPOW,  // header carries an AuxPow below the activation height
        REJECT_MISSING_AUXPOW,    // no AuxPow at/after activation height (mainnet requirement)
        REJECT_UNPINNED,          // activation height still the -1 sentinel - refuse to judge
    };

    /// P1e: the activation-height GATE, factored out for unit-testing
    /// independent of the (still-deferred) storage path - the same pattern as
    /// verify_auxpow_header(). Decides admissibility from the connected `height`
    /// and whether the header carries an AuxPow, BEFORE the four-leg proof is
    /// walked: below activation an AuxPow is premature, at/after activation
    /// (mainnet) one is mandatory. While auxpow_activation_height is the
    /// unpinned -1 sentinel it refuses to judge (REJECT_UNPINNED) so the P1 leaf
    /// never renders an activation verdict off a placeholder constant.
    AdmitResult check_activation_gate(int32_t height, bool has_auxpow) const {
        if (m_params.auxpow_activation_height < 0)
            return AdmitResult::REJECT_UNPINNED;          // TO-CONFIRM unpinned
        if (!m_params.is_auxpow_active(height))
            return has_auxpow ? AdmitResult::REJECT_PREMATURE_AUXPOW
                              : AdmitResult::ADMIT;
        // D1 (issue #980): AuxPoW is OPTIONAL post-activation in Namecoin. A plain
        // (non-merge-mined) header at/after activation is admissible provided it
        // clears its OWN proof-of-work (enforced in connect_locked); an auxpow
        // header is admissible once its four-leg proof verifies. Either way the
        // gate ADMITs. The old mandatory REJECT_MISSING_AUXPOW wedged live sync at
        // h19204 — there are 14 real plain post-activation blocks in 19200..20000.
        return AdmitResult::ADMIT;
    }

    /// Add a header that carries a merge-mining AuxPow proof.
    /// P1d: the AuxPow VERIFICATION GATE is now wired - check_proof() must
    /// return VALID or the header is rejected, so the (future) accept path can
    /// never admit an unproven merge-mined header. P1e/P1f then wired the rest:
    /// a header that passes the gate is CONNECTED via connect_locked() (prev-hash
    /// linkage, height-derived activation gate, work-based fork choice) and
    /// PERSISTED to LevelDB by persist_entry_locked() -- including its AuxPow
    /// blob -- so it survives a reopen. The rejection half still runs first:
    /// nothing unproven (or premature, or orphan) gets in.
    bool add_auxpow_header(const BlockHeaderType& header, const AuxPow& auxpow) {
        const std::vector<BlockHeaderType> one{header};
        const uint256 floor = header_work_floor();
        core::coin::HeaderBatchWork work(one, floor);
        const bool ok = enough_work(work, floor, one, 0, [&](size_t) { return proof_meets_bits(header, &auxpow); })
                     && store_auxpow_header(header, auxpow);
        log_low_work(work.refused(), 1);
        return ok;
    }

    /// Add the headers of one 'headers' message, in its order. Returns the
    /// number of headers newly stored. Headers of a chain with too little work
    /// are not stored (the rule of core/coin/header_work_floor.hpp).
    int add_headers(const std::vector<WireHeader>& batch) {
        std::vector<BlockHeaderType> headers;
        headers.reserve(batch.size());
        for (const auto& wh : batch)
            headers.push_back(wh.header);
        const uint256 floor = header_work_floor();
        core::coin::HeaderBatchWork work(headers, floor);
        int accepted = 0;
        for (size_t i = 0; i < batch.size(); ++i) {
            const auto proof_ok = [&](size_t k) {
                return proof_meets_bits(headers[k], batch[k].auxpow ? &*batch[k].auxpow : nullptr);
            };
            if (!enough_work(work, floor, headers, i, proof_ok))
                continue;
            if (batch[i].auxpow ? store_auxpow_header(headers[i], *batch[i].auxpow)
                                : store_header(headers[i]))
                ++accepted;
        }
        log_low_work(work.refused(), headers.size());
        return accepted;
    }

private:
    /// The total work a chain of headers needs to be stored. The pinned minimum
    /// counts from genesis, so it applies to a chain rooted there.
    /// Minimum-difficulty networks have no floor.
    uint256 header_work_floor() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_params.allow_min_difficulty) return uint256::ZERO;
        const auto tip = m_index.find(m_tip);
        if (tip == m_index.end()) return uint256::ZERO;
        return core::coin::header_work_floor(
            tip->second.chain_work, get_block_proof(tip->second.header.m_bits),
            m_index.count(m_params.genesis_hash) != 0 ? m_params.minimum_chain_work : uint256::ZERO);
    }

    /// May headers[i] be stored, by the work of its chain? Yes for a header the
    /// chain holds or cannot connect: connect_locked stores neither. No for one
    /// on top of a header of the same message that was not stored.
    template <typename ProofOk>
    bool enough_work(core::coin::HeaderBatchWork<std::vector<BlockHeaderType>>& work, const uint256& floor,
                     const std::vector<BlockHeaderType>& headers, size_t i, ProofOk&& proof_ok) const {
        if (floor.IsNull()) return true;
        uint256 parent_work;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_index.count(block_hash(headers[i])) != 0) return true;
            const auto parent = m_index.find(headers[i].m_previous_block);
            if (parent == m_index.end())
                return i == 0 || headers[i].m_previous_block != block_hash(headers[i - 1]);
            parent_work = parent->second.chain_work;
        }
        return work.allows(
            i, parent_work, [](const BlockHeaderType& h) { return block_hash(h); },
            [](const BlockHeaderType& h) { return get_block_proof(h.m_bits); }, proof_ok);
    }

    /// The header's own chain id (namecoin-core CheckAuxPowProofOfWork): with
    /// strict_chain_id (fStrictChainId), a header that is not legacy (full
    /// version 1) carries this chain's aux_chain_id in its version.
    bool own_chain_id_ok(const BlockHeaderType& header) const {
        return !m_params.strict_chain_id || is_legacy_version(header)
            || version_chain_id(header) == m_params.aux_chain_id;
    }

    /// Does the header's proof of work meet its nBits? An AuxPoW header's is its
    /// parent block's.
    bool proof_meets_bits(const BlockHeaderType& header, const AuxPow* auxpow) {
        const auto target = derive_target(header.m_bits, m_params.pow_limit);
        if (!target || has_auxpow_flag(header) != (auxpow != nullptr)) return false;
        if (!own_chain_id_ok(header)) return false;
        if (!auxpow) return pow_hash(header) <= *target;
        m_auxpow_checks.fetch_add(1, std::memory_order_relaxed);
        return verify_auxpow_header(header, *auxpow) == AuxPow::CheckResult::VALID;
    }

    /// At most one line a minute.
    void log_low_work(size_t refused, size_t total) {
        if (refused == 0) return;
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto now = std::chrono::steady_clock::now();
        if (m_last_low_work_log != std::chrono::steady_clock::time_point{}
            && now - m_last_low_work_log < std::chrono::minutes(1))
            return;
        m_last_low_work_log = now;
        LOG_WARNING << "[EMB-NMC] ignored headers on a chain with too little proven work (" << total
                    << " headers in the message); the tip is at height=" << m_tip_height;
    }

    bool store_header(const BlockHeaderType& header) {
        std::lock_guard<std::mutex> lock(m_mutex);
        return connect_locked(header, std::nullopt);
    }

    bool store_auxpow_header(const BlockHeaderType& header, const AuxPow& auxpow) {
        // Answered before the proof is checked, as connect_locked would answer
        // them, so they cost a lookup, not a verify: a header already stored
        // (a batch a second peer re-sends), a header without the AuxPoW
        // version flag, an orphan, and a header whose nBits is out of range or
        // is not the required difficulty.
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_index.find(block_hash(header)) != m_index.end())
                return false;
            if (!has_auxpow_flag(header))
                return false;   // a proof on a header without the AuxPoW flag
            if (!own_chain_id_ok(header))
                return false;   // another chain id in its version
            if (!derive_target(header.m_bits, m_params.pow_limit))
                return false;
            if (!m_index.empty()) {
                auto pit = m_index.find(header.m_previous_block);
                if (pit == m_index.end() || !nbits_rule_ok_locked(header, pit->second))
                    return false;
            }
        }
        m_auxpow_checks.fetch_add(1, std::memory_order_relaxed);
        if (verify_auxpow_header(header, auxpow) != AuxPow::CheckResult::VALID) {
            LOG_WARNING << "[EMB-NMC] reject auxpow header "
                        << block_hash(header).ToString()
                        << ": AuxPow check_proof != VALID";
            return false;
        }
        // P1e storage leg: proof verified -- now connect into the in-memory
        // chain, with the height-derived activation gate enforced inside.
        std::lock_guard<std::mutex> lock(m_mutex);
        return connect_locked(header, auxpow);
    }

public:
    /// P1 PC: look up a header by absolute height by walking the tip's ancestry
    /// through m_previous_block. NMC keeps NO height index (mirror of
    /// get_locator()'s note) so a height lookup walks parent links down the
    /// BEST chain. Returns nullopt when the height is above the tip or the walk
    /// hits a dangling parent. The TemplateBuilder's difficulty retarget needs
    /// at most `interval` ancestors, so this O(depth) walk is bounded in
    /// practice. Caller must NOT hold m_mutex (this acquires it).
    std::optional<IndexEntry> get_header_by_height(uint32_t h) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return std::nullopt;
        auto it = m_index.find(m_tip);
        if (it == m_index.end()) return std::nullopt;
        if (h > it->second.height) return std::nullopt;   // above the tip
        // Walk parent links from the tip down to height h.
        uint256 cursor = m_tip;
        while (true) {
            auto cit = m_index.find(cursor);
            if (cit == m_index.end()) return std::nullopt; // dangling link
            if (cit->second.height == h) return cit->second;
            if (cit->second.height == 0) return std::nullopt; // reached root, not found
            cursor = cit->second.header.m_previous_block;
        }
    }

    /// Namecoin Core refuses a header dated more than MAX_FUTURE_BLOCK_TIME
    /// (7200 s) after the clock ("time-too-new").
    /// Reference: namecoin-core/src/chain.h MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60.
    static constexpr int64_t MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60;

    /// Whether a tip timed `tip_time` is synced at `wall_clock`, the local
    /// clock: the tip-age part of Namecoin Core's IsInitialBlockDownload. The
    /// tip is synced unless its timestamp is more than DEFAULT_MAX_TIP_AGE
    /// (86400 s) before `wall_clock`; the age is signed, so a tip exactly
    /// 86400 s behind is synced. A tip dated more than MAX_FUTURE_BLOCK_TIME
    /// (7200 s) after `wall_clock`, a header Namecoin Core refuses, is not
    /// synced; a tip up to 7200 s ahead is.
    static bool synced_at(int64_t wall_clock, uint32_t tip_time) {
        return int64_t{tip_time} <= wall_clock + MAX_FUTURE_BLOCK_TIME
            && wall_clock - int64_t{tip_time} <= int64_t{core::coin::DEFAULT_MAX_TIP_AGE};
    }

    /// P1 PC: whether the chain tip is recent enough to be considered synced
    /// with the network: synced_at(wall clock, tip timestamp). A chain whose
    /// tip is further behind is still in IBD. An empty chain is never synced.
    bool is_synced() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return false;
        auto it = m_index.find(m_tip);
        if (it == m_index.end()) return false;
        return synced_at(static_cast<int64_t>(std::time(nullptr)), it->second.header.m_timestamp);
    }

    const NMCChainParams& params() const { return m_params; }

    /// L2 support: record the connected peer's advertised chain height. Feeds
    /// sync-progress logging only (no consensus). Mirror of
    /// doge::coin::HeaderChain::set_peer_tip_height.
    void set_peer_tip_height(uint32_t h) { m_peer_tip_height.store(h); }
    uint32_t peer_tip_height() const { return m_peer_tip_height.load(); }

private:
    // P1e storage leg: shared in-memory connect path for plain and merge-mined
    // headers. Caller holds m_mutex. Derives the connected height from the
    // parent (or 0 for the chain-root seed), runs the activation gate, and on
    // ADMIT inserts the IndexEntry and advances the tip by WORK-BASED fork
    // choice (most-cumulative-work wins, with an equal-work tie-break at the
    // tip height). Returns false -- nothing persisted -- on already-known /
    // orphan / activation-gate rejection.
    bool connect_locked(const BlockHeaderType& header,
                        const std::optional<AuxPow>& auxpow) {
        const uint256 bh = block_hash(header);
        if (m_index.find(bh) != m_index.end())
            return false;                       // already known -- idempotent reject

        int32_t height;
        uint256 parent_work;
        const IndexEntry* parent = nullptr;
        if (m_index.empty()) {
            height = 0;                         // chain-root seed (checkpoint anchor)
            parent_work.SetNull();
        } else {
            auto pit = m_index.find(header.m_previous_block);
            if (pit == m_index.end()) {
                LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                            << ": unknown parent "
                            << header.m_previous_block.ToString() << " (orphan)";
                return false;                   // no orphan headers
            }
            parent      = &pit->second;
            height      = static_cast<int32_t>(pit->second.height) + 1;
            parent_work = pit->second.chain_work;
        }

        // namecoin-core ContextualCheckBlockHeader "late-legacy-block": no
        // legacy header (full version 1) at or above legacy_blocks_before. The
        // chain root (the genesis) is not checked, as Core does not check it.
        if (parent && static_cast<int32_t>(header.m_version) == 1
            && !m_params.allow_legacy_blocks(height)) {
            LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                        << ": legacy version 1 at height " << height
                        << " (legacy blocks only below " << m_params.legacy_blocks_before << ")";
            return false;
        }

        const bool has_auxpow = auxpow.has_value();
        switch (check_activation_gate(height, has_auxpow)) {
            case AdmitResult::ADMIT:
                break;
            case AdmitResult::REJECT_PREMATURE_AUXPOW:
                LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                            << ": premature AuxPow below activation (height "
                            << height << ")";
                return false;
            case AdmitResult::REJECT_MISSING_AUXPOW:
                // D1: no longer produced by check_activation_gate (plain post-
                // activation is admissible on own-PoW, enforced below). Kept for
                // switch totality / ABI compatibility.
                LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                            << ": AuxPow required at/after activation (height "
                            << height << ")";
                return false;
            case AdmitResult::REJECT_UNPINNED:
                return false;                   // activation unpinned: refuse to build
        }

        // The AuxPoW flag and the proof go together (namecoin-core
        // CheckProofOfWork): a flagged header without a proof, or a proof on
        // an unflagged header, is refused.
        if (has_auxpow_flag(header) != has_auxpow) {
            LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                        << (has_auxpow ? ": AuxPoW on a header without the AuxPoW version flag"
                                       : ": no AuxPoW on a header with the AuxPoW version flag")
                        << " (height " << height << ")";
            return false;
        }

        // The header's own chain id (namecoin-core CheckAuxPowProofOfWork):
        // with strict_chain_id, a header other than a legacy one (full version
        // 1) carries this chain's aux_chain_id in its version.
        if (!own_chain_id_ok(header)) {
            LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                        << ": chain id " << version_chain_id(header) << " in version 0x"
                        << std::hex << header.m_version << std::dec << ", expected "
                        << m_params.aux_chain_id << " (height " << height << ")";
            return false;
        }

        // nBits, on every header: a target in range (namecoin-core DeriveTarget).
        const auto target = derive_target(header.m_bits, m_params.pow_limit);
        if (!target) {
            LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                        << ": nBits 0x" << std::hex << header.m_bits << std::dec
                        << " out of range (height " << height << ")";
            return false;
        }
        // A plain header's own proof of work, at every height (an AuxPoW
        // header's parent proof of work is checked against the same target by
        // check_proof before connect: add_auxpow_header).
        if (!has_auxpow && pow_hash(header) > *target) {
            LOG_WARNING << "[EMB-NMC] reject plain header " << bh.ToString()
                        << ": own PoW does not clear target (height "
                        << height << ")";
            return false;
        }
        // nBits is what namecoin-core's GetNextWorkRequired asks of the
        // header on its own branch ("bad-diffbits").
        bool missing_ancestor = false;
        if (parent && !nbits_rule_ok_locked(header, *parent, &missing_ancestor)) {
            if (missing_ancestor)
                LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                            << ": an ancestor its nBits rule reads is not stored (height "
                            << height << ")";
            else
                LOG_WARNING << "[EMB-NMC] reject header " << bh.ToString()
                            << ": nBits 0x" << std::hex << header.m_bits << std::dec
                            << " is not the required difficulty (height " << height << ")";
            return false;
        }

        IndexEntry e;
        e.header     = header;
        e.block_hash = bh;
        e.height     = static_cast<uint32_t>(height);
        // cumulative-work summation: this header's chain_work is the parent's
        // running total plus its own block proof.
        e.chain_work = parent_work + get_block_proof(header.m_bits);
        e.status     = has_auxpow ? HEADER_VALID_CHAIN : HEADER_VALID_TREE;
        e.auxpow     = auxpow;
        const uint256 entry_work = e.chain_work;
        m_index.emplace(bh, std::move(e));

        // Work-based fork choice (mirror of btc::coin::HeaderChain): the best
        // chain is the one with the most CUMULATIVE work, not the greatest
        // height -- so a heavier competing branch reorgs the tip even when it
        // is shorter. An equal-work header at the tip height also switches the
        // tip: it represents network consensus on a tie, which matters on
        // min-difficulty testnet where every block carries identical work.
        // Re-receiving a stored header is the idempotent reject above, so the
        // switch cannot flip-flop.
        bool tip_changed        = false;
        const bool first        = m_tip.IsNull();
        const bool dominated    = entry_work > m_best_work;
        const bool equal_at_tip = entry_work == m_best_work
                               && height == static_cast<int32_t>(m_tip_height)
                               && bh != m_tip;
        if (first || dominated || equal_at_tip) {
            const uint32_t old_height = m_tip_height;
            const uint256  old_tip    = m_tip;
            m_tip        = bh;
            m_tip_height = static_cast<uint32_t>(height);
            m_best_work  = entry_work;          // cumulative work at the new tip
            tip_changed  = true;
            if (!first && (equal_at_tip
                           || height <= static_cast<int32_t>(old_height))) {
                LOG_WARNING << "[EMB-NMC] "
                            << (equal_at_tip ? "EQUAL-WORK REORG" : "REORG")
                            << " at height " << height
                            << ": old_tip=" << old_tip.ToString().substr(0, 16)
                            << " new_tip=" << bh.ToString().substr(0, 16);
            }
        }

        // P1f: persist the newly-accepted header (and, if the tip moved, the
        // tip/height pointers) atomically. Only on this success path -- the
        // idempotent / orphan / activation-gate early returns above never reach
        // here, so nothing is written for a rejected header.
        persist_entry_locked(bh, tip_changed);

        // MEMORY: the verified AuxPow proof is now durably on disk behind
        // has_auxpow (persist_entry_locked / IndexEntryDiskV1, P1f(a)). Drop the
        // resident copy so m_index stays headers-only (~200 B/entry) instead of
        // pinning the full parent coinbase tx + two merkle branches + parent
        // header (~1-3 KB) for every merge-mined header across the ~740k-header
        // NMC history -- the residency balloon that OOM-killed the embedded arm
        // mid-IBD under MemoryMax. status (HEADER_VALID_CHAIN) and chain_work are
        // retained, so fork-choice and validation state are unaffected; the blob
        // is verified BEFORE connect (add_auxpow_header -> check_proof) and no
        // path reads the resident IndexEntry::auxpow after admission (disk
        // restore likewise defers it, see to_entry()).
        if (auto it = m_index.find(bh); it != m_index.end())
            it->second.auxpow.reset();
        return true;
    }

    // P1f: write a single accepted entry to LevelDB in one synced batch. Caller
    // holds m_mutex and has already inserted the entry into m_index. No-op when
    // running in pure in-memory mode (m_db null / not open).
    void persist_entry_locked(const uint256& bh, bool tip_changed) {
        if (!m_db || !m_db->is_open()) return;
        auto eit = m_index.find(bh);
        if (eit == m_index.end()) return;       // defensive -- should never miss

        auto batch = m_db->create_batch();

        // "h" + block_hash(32 raw bytes) -> serialized IndexEntryDiskV1.
        auto disk   = IndexEntryDiskV1::from_entry(eit->second);
        auto packed = pack(disk);
        std::vector<uint8_t> data(
            reinterpret_cast<const uint8_t*>(packed.data()),
            reinterpret_cast<const uint8_t*>(packed.data()) + packed.size());
        std::string hkey = "h";
        hkey.append(reinterpret_cast<const char*>(bh.data()), 32);
        batch.put(hkey, data);

        if (tip_changed) {
            std::vector<uint8_t> tip_data(m_tip.data(), m_tip.data() + 32);
            batch.put("tip", tip_data);

            const uint32_t h = m_tip_height;
            std::vector<uint8_t> height_data(4);
            height_data[0] = static_cast<uint8_t>((h >> 24) & 0xFF);
            height_data[1] = static_cast<uint8_t>((h >> 16) & 0xFF);
            height_data[2] = static_cast<uint8_t>((h >>  8) & 0xFF);
            height_data[3] = static_cast<uint8_t>( h        & 0xFF);
            batch.put("height", height_data);
        }

        if (!batch.commit_sync())
            LOG_ERROR << "[EMB-NMC] persist_entry_locked: WriteBatch FAILED for "
                      << bh.ToString().substr(0, 16);
    }

    // The store's "rules" key: HEADER_RULES_VERSION, else every key is
    // removed (the headers were admitted under older rules) and the key set.
    // false: the store could not be read or cleared (the caller then runs
    // in memory, without loading it). Caller is init(), before any
    // concurrent access.
    bool ensure_rules_version() {
        if (!m_db || !m_db->is_open()) return true;
        std::vector<uint8_t> v;
        if (m_db->get("rules", v) && v.size() == 1 && v[0] == HEADER_RULES_VERSION)
            return true;
        return reset_store("stored under older header rules");
    }

    // Every key of the store removed (scanned with for_each_prefix, which
    // reports a read error, then removed in synced batches), then the
    // "rules" key written. false on a read error or a failed write.
    bool reset_store(const char* why) {
        std::vector<std::string> keys;
        const bool read_ok = m_db->for_each_prefix(
            "", [&keys](const std::string& k, const std::vector<uint8_t>&) {
                keys.push_back(k);
                return true;
            });
        if (!read_ok) {
            LOG_ERROR << "[EMB-NMC] reading the header store to clear it (" << why << ") FAILED";
            return false;
        }
        constexpr size_t kBatch = 10000;
        for (size_t i = 0; i < keys.size(); i += kBatch) {
            auto batch = m_db->create_batch();
            for (size_t j = i; j < keys.size() && j < i + kBatch; ++j)
                batch.remove(keys[j]);
            if (!batch.commit_sync()) {
                LOG_ERROR << "[EMB-NMC] clearing the header store (" << why << ") FAILED";
                return false;
            }
        }
        if (!keys.empty())
            LOG_WARNING << "[EMB-NMC] cleared " << keys.size() << " keys " << why
                        << "; the chain syncs again";
        if (!m_db->put("rules", std::vector<uint8_t>{HEADER_RULES_VERSION})) {
            LOG_ERROR << "[EMB-NMC] writing the header store's rules key FAILED";
            return false;
        }
        return true;
    }

    // The loaded best chain is whole: every header from the tip down to the
    // root (height 0) is stored, each one height above its parent. A header
    // that failed to persist, or a corrupt entry skipped on load, leaves a gap
    // the nBits rule would meet at the first retarget whose window spans it.
    // Caller is init(), before any concurrent access.
    bool chain_links_to_root() const {
        if (m_index.empty()) return true;
        if (m_tip.IsNull()) return false;            // headers without a tip
        auto it = m_index.find(m_tip);
        while (it != m_index.end()) {
            if (it->second.height == 0) return true;
            auto parent = m_index.find(it->second.header.m_previous_block);
            if (parent == m_index.end() || parent->second.height + 1 != it->second.height)
                return false;
            it = parent;
        }
        return false;
    }

    // P1f: restore m_index / m_tip / m_tip_height / m_best_work from LevelDB.
    // Schema (NMC has no height-index, so NO "i" key):
    //   "h" + block_hash(32 raw bytes) -> serialized IndexEntryDiskV1
    //   "tip"                          -> block_hash(32 raw bytes)
    //   "height"                       -> uint32_t, 4 bytes big-endian
    // Caller is init() before any concurrent access; no lock held / needed.
    void load_from_db() {
        if (!m_db || !m_db->is_open()) return;

        // Enumerate every stored header under the "h" prefix and rebuild m_index.
        auto h_keys = m_db->list_keys("h", 10000000);
        size_t loaded = 0;
        for (auto& k : h_keys) {
            if (k.size() != 33 || k[0] != 'h') continue;  // "h" + 32 raw bytes
            std::vector<uint8_t> data;
            if (!m_db->get(k, data)) continue;
            try {
                PackStream ps(data);
                IndexEntryDiskV1 disk;
                ps >> disk;
                IndexEntry e = disk.to_entry();
                const uint256 bh = e.block_hash;
                m_index.emplace(bh, std::move(e));
                ++loaded;
            } catch (const std::exception& ex) {
                LOG_WARNING << "[EMB-NMC] load_from_db: corrupt header entry, skipped: "
                            << ex.what();
            }
        }

        // Restore the tip pointer (32 raw bytes) and height (4 BE bytes).
        std::vector<uint8_t> tip_data;
        if (m_db->get("tip", tip_data) && tip_data.size() == 32) {
            std::memcpy(m_tip.data(), tip_data.data(), 32);
            auto tit = m_index.find(m_tip);
            if (tit == m_index.end()) {
                LOG_WARNING << "[EMB-NMC] load_from_db: tip hash not in index -- resetting";
                m_tip.SetNull();
            } else {
                m_best_work = tit->second.chain_work;   // recompute best-work from tip
            }
        }
        std::vector<uint8_t> height_data;
        if (!m_tip.IsNull() && m_db->get("height", height_data) && height_data.size() == 4) {
            m_tip_height = (static_cast<uint32_t>(height_data[0]) << 24)
                         | (static_cast<uint32_t>(height_data[1]) << 16)
                         | (static_cast<uint32_t>(height_data[2]) <<  8)
                         |  static_cast<uint32_t>(height_data[3]);
        }

        LOG_INFO << "[EMB-NMC] load_from_db: loaded " << loaded << " headers"
                 << " tip=" << (m_tip.IsNull() ? "(null)" : m_tip.ToString().substr(0, 16))
                 << " height=" << m_tip_height;
    }

    // The nBits rule for `header` on `parent`: get_next_work_required over the
    // ancestors of the header's own branch, by parent links (not the best
    // chain). Caller holds m_mutex. An ancestor the rule needs that is not
    // stored fails the header.
    bool nbits_rule_ok_locked(const BlockHeaderType& header, const IndexEntry& parent,
                              bool* missing_ancestor = nullptr) const {
        bool missing = false;
        const IndexEntry* cur = &parent;
        auto ancestor = [&](uint32_t h) -> std::optional<IndexEntry> {
            if (h > cur->height) {   // heights asked never increase
                missing = true;
                return std::nullopt;
            }
            while (cur->height > h) {
                auto it = m_index.find(cur->header.m_previous_block);
                if (it == m_index.end() || it->second.height + 1 != cur->height) {
                    missing = true;
                    return std::nullopt;
                }
                cur = &it->second;
            }
            return *cur;
        };
        const uint32_t expected = get_next_work_required(
            ancestor, parent.height, parent.header.m_bits, parent.header.m_timestamp,
            header.m_timestamp, m_params);
        if (missing_ancestor) *missing_ancestor = missing;
        return !missing && header.m_bits == expected;
    }

    // get_locator's cache: m_best_chain[h] is the best chain's hash at height
    // h, root..tip. Brought up to m_tip by walking down from it until a
    // height whose cached hash is the one walked (the old tip, or a reorg's
    // fork point), then replacing the cache above that height. Caller holds
    // m_mutex. false (cache cleared) on a dangling parent link.
    bool refresh_best_chain_locked() const {
        if (!m_best_chain.empty() && m_best_chain.back() == m_tip)
            return true;
        std::vector<uint256> segment;   // tip downward
        uint256 cursor = m_tip;
        while (true) {
            ++m_locator_steps;
            auto it = m_index.find(cursor);
            if (it == m_index.end()) {
                m_best_chain.clear();
                return false;
            }
            const size_t h = it->second.height;
            if (h < m_best_chain.size() && m_best_chain[h] == cursor) {
                m_best_chain.resize(h + 1);
                break;
            }
            segment.push_back(cursor);
            if (h == 0) {
                m_best_chain.clear();
                break;
            }
            cursor = it->second.header.m_previous_block;
        }
        m_best_chain.insert(m_best_chain.end(), segment.rbegin(), segment.rend());
        return true;
    }

public:
    /// AuxPoW proofs checked (a header already stored is answered before its
    /// proof is checked and is not counted).
    uint64_t auxpow_checks() const { return m_auxpow_checks.load(std::memory_order_relaxed); }
    /// Index lookups get_locator has made walking parent links (KAT: a call
    /// whose tip has not changed makes none).
    uint64_t locator_walk_steps() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_locator_steps;
    }

private:
    std::atomic<uint64_t> m_auxpow_checks{0};
    // get_locator's cache (refresh_best_chain_locked), under m_mutex. Filled
    // on the first get_locator call only (the embedded NMC sync's): 32 bytes
    // a header, ~27 MB at 850k; a binary that never asks NMC peers for
    // headers allocates none of it.
    mutable std::vector<uint256> m_best_chain;
    mutable uint64_t m_locator_steps{0};          // index lookups by get_locator (KAT)
    mutable bool m_fallback_valid{false};         // a dangling walk's locator, for:
    mutable uint256 m_fallback_tip;               //   this tip
    mutable size_t m_fallback_size{0};            //   and this index size
    mutable std::vector<uint256> m_fallback_locator;
    mutable bool m_dangling_logged{false};

    NMCChainParams m_params;
    std::string    m_db_path;
    std::unique_ptr<core::LevelDBStore> m_db;   // P1f: null in pure in-memory mode

    mutable std::mutex m_mutex;
    std::unordered_map<uint256, IndexEntry, Uint256Hasher> m_index;
    uint256        m_tip;            // null until first accepted header
    uint32_t       m_tip_height{0};
    uint256        m_best_work;
    std::chrono::steady_clock::time_point m_last_low_work_log{};   // log_low_work
    std::atomic<uint32_t> m_peer_tip_height{0};  // L2: peer-advertised height (log only)

    // Wired so far: AuxPow verification (P1d), the in-memory connect /
    // cumulative-work / fork-choice path (P1e), and LevelDB persistence +
    // reload incl. the AuxPow blob (P1f). Still deferred: nBits difficulty
    // RETARGET validation (calculate_next_work is provided but not enforced in
    // connect_locked -- tracked as a hardening follow-up; low-nBits headers
    // cannot outweigh the honest chain since chain_work is derived from nBits).
    // MEMORY: m_index is HEADERS-ONLY -- the AuxPow proof blob is persisted to
    // LevelDB behind has_auxpow and dropped from the resident IndexEntry after
    // admission (connect_locked) and never restored into RAM (to_entry), so RSS
    // plateaus at ~200 B/entry across the full ~740k-header NMC history instead
    // of ballooning by the ~1-3 KB proof per merge-mined header. No height-index.
};

} // namespace coin
} // namespace nmc