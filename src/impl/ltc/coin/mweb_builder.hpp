// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// MWEB (MimbleWimble Extension Block) builder for embedded LTC mode.
///
/// Implements the carry-forward approach: extract MWEB state from the
/// previous block (via P2P full block), then construct an empty MWEB
/// block + HogEx transaction for the next block.
///
/// Key structures:
///   MWEBState       — carries forward roots/sizes/HogEx outpoint
///   MWEBBuilder     — constructs empty mw::Block bytes + HogEx tx
///
/// The MWEB block hash uses blake3 (matching Litecoin Core's libmw).
///
/// ════════════════════════════════════════════════════════════════════════
/// ⚠ INCLUDE-ORDER INVARIANT ⚠
/// ────────────────────────────────────────────────────────────────────────
/// This file pulls in <btclibs/serialize.h>, a Bitcoin-Core-derived
/// serialization framework that `#undef`s and redefines the global
/// `SERIALIZE_METHODS` and `READWRITE` macros to its own two-argument
/// form. c2pool's native framework in <core/pack.hpp> defines the same
/// macros with a one-argument signature. The two can coexist within a
/// single translation unit ONLY if:
///
///   1. Every pack.hpp-style `BEGIN_MESSAGE` / `C2POOL_SERIALIZE_METHODS(TYPE)`
///      header is included FIRST, so its macros expand against pack.hpp's
///      definitions before btclibs swaps them out.
///   2. mweb_builder.hpp (this file) comes AFTER those includes.
///
/// In c2pool_refactored.cpp today: pack.hpp lands at line 24, every LTC
/// message header expands BEGIN_MESSAGE against pack.hpp between there
/// and line 265, and mweb_builder.hpp itself is included at line 266.
/// That order is load-bearing — breaking it causes silent macro-binding
/// errors where later `C2POOL_SERIALIZE_METHODS(TYPE)` calls resolve against
/// btclibs's two-argument macro and fail to compile, or worse bind to
/// btclibs's read/write dispatch and silently corrupt wire format.
///
/// If you need to add a new pack.hpp consumer to a TU that already
/// includes this file, move the new include to BEFORE this one.
///
/// See `frstrtr/the/docs/c2pool-dash-self-sufficient-spv-plan.md`
/// Phase S2 §vendor/shim.hpp for the analysis, and c2pool's
/// `src/impl/dash/coin/vendor/shim.hpp` for the other pattern we use
/// (pack.hpp-native reimplementation of btclibs formatters, isolating
/// the btclibs include to a single TU entirely).
/// ════════════════════════════════════════════════════════════════════════

#include "transaction.hpp"
#include "block.hpp"
#include "mweb_advisor.hpp"
#include "mweb_p2.hpp"

#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/coin/check_transaction.hpp>
#include <core/coin/sigop_cost.hpp>
#include <btclibs/uint256.h>
#include <btclibs/serialize.h>
#include <btclibs/util/strencodings.h>
#include <crypto/blake3/blake3.h>

#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace ltc {
namespace coin {

// ─── MWEB Header (matches libmw mw::Header serialization) ──────────────────

/// Serializable MWEB header — exact wire format matching Litecoin Core.
/// Fields are serialized as:
///   VARINT_MODE(height, NONNEGATIVE_SIGNED), output_root[32], kernel_root[32],
///   leafset_root[32], kernel_offset[32], stealth_offset[32],
///   VARINT(output_mmr_size), VARINT(kernel_mmr_size)
struct MWEBHeader {
    int64_t  height{0};
    uint256  output_root;
    uint256  kernel_root;
    uint256  leafset_root;
    std::array<uint8_t, 32> kernel_offset{};
    std::array<uint8_t, 32> stealth_offset{};
    uint64_t output_mmr_size{0};
    uint64_t kernel_mmr_size{0};

    template <typename Stream>
    void Serialize(Stream& s) const {
        // Height uses NONNEGATIVE_SIGNED varint — write manually matching libmw format
        // libmw uses same varint encoding as Bitcoin's WriteVarInt with NONNEGATIVE_SIGNED
        legacy::WriteVarInt<Stream, legacy::VarIntMode::NONNEGATIVE_SIGNED, int64_t>(s, height);
        ::Serialize(s, output_root);
        ::Serialize(s, kernel_root);
        ::Serialize(s, leafset_root);
        // Blinding factors are raw 32-byte arrays
        auto ko_span = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(kernel_offset.data()), 32);
        s.write(ko_span);
        auto so_span = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(stealth_offset.data()), 32);
        s.write(so_span);
        // MMR sizes use default unsigned varint
        legacy::WriteVarInt<Stream, legacy::VarIntMode::DEFAULT, uint64_t>(s, output_mmr_size);
        legacy::WriteVarInt<Stream, legacy::VarIntMode::DEFAULT, uint64_t>(s, kernel_mmr_size);
    }

    template <typename Stream>
    void Unserialize(Stream& s) {
        height = legacy::ReadVarInt<Stream, legacy::VarIntMode::NONNEGATIVE_SIGNED, int64_t>(s);
        ::Unserialize(s, output_root);
        ::Unserialize(s, kernel_root);
        ::Unserialize(s, leafset_root);
        auto ko_span = std::span<std::byte>(
            reinterpret_cast<std::byte*>(kernel_offset.data()), 32);
        s.read(ko_span);
        auto so_span = std::span<std::byte>(
            reinterpret_cast<std::byte*>(stealth_offset.data()), 32);
        s.read(so_span);
        output_mmr_size = legacy::ReadVarInt<Stream, legacy::VarIntMode::DEFAULT, uint64_t>(s);
        kernel_mmr_size = legacy::ReadVarInt<Stream, legacy::VarIntMode::DEFAULT, uint64_t>(s);
    }
};

// ─── MWEB TxBody ───────────────────────────────────────────────────────────

/// MWEB transaction body (libmw TxBody: vec<Input> vec<Output> vec<Kernel>,
/// CompactSize lengths). Embedded mode only produces empty bodies, so
/// Serialize writes three empty vectors; Unserialize walks a real body item
/// by item (mweb_tx_wire.hpp) and keeps its summary.
struct MWEBTxBody {
    mweb_wire::MwebBodySummary summary;

    template <typename Stream>
    void Serialize(Stream& s) const {
        // inputs, outputs, kernels: CompactSize(0) each
        uint8_t zero = 0;
        ::Serialize(s, zero);
        ::Serialize(s, zero);
        ::Serialize(s, zero);
    }

    template <typename Stream>
    void Unserialize(Stream& s) {
        summary = mweb_wire::read_mw_body(s);
    }
};

// ─── MWEB Block (Header + TxBody) ──────────────────────────────────────────

/// Full MWEB block = Header + TxBody.
/// Serialization matches libmw mw::Block::Serialize.
struct MWEBBlock {
    MWEBHeader header;
    MWEBTxBody body;

    template <typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, header);
        ::Serialize(s, body);
    }
    template <typename Stream>
    void Unserialize(Stream& s) {
        ::Unserialize(s, header);
        ::Unserialize(s, body);
    }
};

// ─── Blake3 hash helper ─────────────────────────────────────────────────────

/// Compute blake3 hash of arbitrary data (matches libmw Hasher).
inline uint256 blake3_hash(const std::vector<unsigned char>& data) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, data.data(), data.size());
    uint256 result;
    blake3_hasher_finalize(&hasher, result.data(), 32);
    return result;
}

/// Compute blake3 hash of a serializable object.
inline uint256 blake3_hash_serialized(const MWEBHeader& hdr) {
    PackStream ps;
    ps << hdr;
    auto sp = ps.get_span();
    std::vector<unsigned char> data(
        reinterpret_cast<const unsigned char*>(sp.data()),
        reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
    return blake3_hash(data);
}

// ─── MWEB State ─────────────────────────────────────────────────────────────

/// State carried forward from the previous block's MWEB data.
/// Extracted from a full block received via P2P.
struct MWEBState {
    // Previous HogEx outpoint (for building chain link input)
    uint256  prev_hogex_txid;
    uint32_t prev_hogex_vout{0};  // always 0 (first output)
    int64_t  hogaddr_value{0};    // carry-forward value in satoshis

    // The previous block's MWEB header. The next empty-body header takes its
    // cumulative fields and zeroes the per-block ones (next_empty_header).
    MWEBHeader prev_header;

    // The raw serialized MWEB block from the previous block (for reference)
    std::vector<unsigned char> prev_mweb_raw;

    // Block this state was captured from (height + SHA256d header hash). A
    // template may only use it when building on exactly that block.
    uint32_t captured_at_height{0};
    uint256  captured_block_hash;
    bool     valid{false};
};

// ─── MWEB Builder ───────────────────────────────────────────────────────────

class MWEBBuilder {
public:
    /// Extract MWEB state from a full block received via P2P.
    /// The block must have at least 2 transactions, with the last being HogEx.
    /// Returns true if extraction succeeded.
    /// With `why`, a refusal is stored there instead of logged.
    static bool extract_state(const BlockType& block, uint32_t block_height, MWEBState& state,
                              std::string* why = nullptr) {
        if (block.m_txs.size() < 2) {
            if (why) {
                *why = "need >=2 txs for HogEx";
                return false;
            }
            LOG_DEBUG_COIND << "[MWEB] Block has " << block.m_txs.size()
                           << " txs, need >=2 for HogEx";
            return false;
        }

        // A block's transactions never carry MWEB data: litecoind strips it
        // from a peg-in and keeps MWEB-only txs out of vtx; a block with it
        // is mutated (mweb_node.cpp CheckBlock: unexpected-mweb-data).
        for (size_t i = 0; i < block.m_txs.size(); ++i) {
            if (block.m_txs[i].HasMWEBTx()) {
                if (why) {
                    *why = "unexpected-mweb-data (tx " + std::to_string(i) + ")";
                    return false;
                }
                LOG_WARNING << "[MWEB] Block at height " << block_height
                            << " refused: unexpected-mweb-data (tx " << i << ")";
                return false;
            }
        }

        // Last transaction should be HogEx
        const auto& hogex_tx = block.m_txs.back();
        if (hogex_tx.vout.empty()) {
            if (why) {
                *why = "last tx has no outputs";
                return false;
            }
            LOG_WARNING << "[MWEB] Last tx has no outputs — not a valid HogEx";
            return false;
        }

        // First output should be HogAddr: OP_8 (0x58) PUSH32 (0x20) <32-byte-hash>
        const auto& hogaddr_out = hogex_tx.vout[0];
        const auto& script = hogaddr_out.scriptPubKey;
        if (script.m_data.size() != 34 ||
            script.m_data[0] != 0x58 ||  // OP_8
            script.m_data[1] != 0x20)     // PUSH 32 bytes
        {
            if (why) {
                *why = "first output not HogAddr (script size=" + std::to_string(script.m_data.size()) + ")";
                return false;
            }
            LOG_WARNING << "[MWEB] First output not HogAddr (script size="
                       << script.m_data.size() << ")";
            return false;
        }

        // Compute HogEx txid (non-witness, non-MWEB serialization)
        auto hogex_txid = compute_hogex_txid(hogex_tx);

        state.prev_hogex_txid = hogex_txid;
        state.prev_hogex_vout = 0;
        state.hogaddr_value = hogaddr_out.value;
        state.captured_at_height = block_height;
        {
            auto packed_hdr = pack(static_cast<const BlockHeaderType&>(block));
            state.captured_block_hash = Hash(packed_hdr.get_span());
        }
        state.valid = true;

        LOG_INFO << "[MWEB] Extracted state from height " << block_height
                 << ": HogEx txid=" << hogex_txid.GetHex().substr(0, 16) << "..."
                 << " value=" << hogaddr_out.value
                 << " HogEx_ins=" << hogex_tx.vin.size()
                 << " HogEx_outs=" << hogex_tx.vout.size();

        return true;
    }

    /// Extract MWEB header from raw MWEB block bytes.
    /// These bytes come after the transaction list in the full block serialization,
    /// prefixed by the OptionalPtr 0x01 byte.
    /// The bytes must be exactly one mw::Block (header + body walked to the
    /// end), and the header's kernel count must be the body's
    /// (mw::Block::Validate); otherwise the block is not trusted for state.
    /// With `why`, a refusal is stored there instead of logged.
    static bool extract_mweb_header_from_raw(const std::vector<unsigned char>& mweb_raw,
                                              MWEBState& state, std::string* why = nullptr) {
        if (mweb_raw.empty()) {
            if (why) {
                *why = "empty MWEB raw data";
                return false;
            }
            LOG_WARNING << "[MWEB] Empty MWEB raw data";
            return false;
        }

        try {
            PackStream ps(mweb_raw);
            // The raw bytes ARE the mw::Block (Header + TxBody), no OptionalPtr wrapper
            MWEBBlock mweb_block;
            ps >> mweb_block;
            if (ps.cursor_size() != 0) {
                if (why) {
                    *why = "mweb-body-malformed: " + std::to_string(ps.cursor_size())
                         + " bytes after the mw::Block";
                    return false;
                }
                LOG_WARNING << "[MWEB] mweb-body-malformed: " << ps.cursor_size()
                            << " bytes after the mw::Block (" << mweb_raw.size() << " B)";
                return false;
            }
            if (mweb_block.header.kernel_mmr_size != mweb_block.body.summary.kernels.size()) {
                if (why) {
                    *why = "mweb-body-malformed: header kernel count "
                         + std::to_string(mweb_block.header.kernel_mmr_size) + " != body kernels "
                         + std::to_string(mweb_block.body.summary.kernels.size());
                    return false;
                }
                LOG_WARNING << "[MWEB] mweb-body-malformed: header kernel count "
                            << mweb_block.header.kernel_mmr_size << " != body kernels "
                            << mweb_block.body.summary.kernels.size();
                return false;
            }
            state.prev_header = mweb_block.header;
            state.prev_mweb_raw = mweb_raw;

            LOG_INFO << "[MWEB] Parsed header: height=" << mweb_block.header.height
                     << " output_mmr=" << mweb_block.header.output_mmr_size
                     << " kernel_mmr=" << mweb_block.header.kernel_mmr_size
                     << " body=" << mweb_block.body.summary.n_inputs << "/"
                     << mweb_block.body.summary.n_outputs << "/"
                     << mweb_block.body.summary.kernels.size();
            return true;
        } catch (const std::exception& e) {
            if (why) {
                *why = std::string("MWEB block does not parse: ") + e.what();
                return false;
            }
            LOG_WARNING << "[MWEB] Failed to parse MWEB block: " << e.what();
            return false;
        }
    }

    /// The MWEB header of the next block when its body is empty, built the way
    /// libmw builds it (CoinsViewCache::BuildNextBlock):
    ///   - cumulative chain state carries over from `prev`: output_root and
    ///     output_mmr_size (the output PMMR), leafset_root (the unspent-output
    ///     leafset) and kernel_offset (the running total of kernel offsets) --
    ///     an empty block adds no output, spends none and adds a zero offset;
    ///   - per-block fields are zero: kernel_root and kernel_mmr_size (a fresh
    ///     kernel MMR over this block's kernels; with no leaves its root is the
    ///     null hash) and stealth_offset (this block's own offset).
    /// Copying the per-block fields from a block that had kernels is rejected
    /// by litecoind (bad-blk-mweb: mw::Block::Validate checks the kernel count,
    /// the stealth sum and the kernel root against the body).
    static MWEBHeader next_empty_header(const MWEBHeader& prev, uint32_t next_height)
    {
        MWEBHeader hdr;
        hdr.height = static_cast<int64_t>(next_height);
        hdr.output_root = prev.output_root;
        hdr.leafset_root = prev.leafset_root;
        hdr.output_mmr_size = prev.output_mmr_size;
        hdr.kernel_offset = prev.kernel_offset;
        hdr.kernel_root.SetNull();
        hdr.kernel_mmr_size = 0;
        hdr.stealth_offset.fill(0);
        return hdr;
    }

    /// Build an empty MWEB block for the given height: next_empty_header() and
    /// an empty body (no inputs/outputs/kernels).
    /// Returns the serialized mw::Block bytes (WITHOUT OptionalPtr wrapper).
    static std::vector<unsigned char> build_empty_mweb_block(
        const MWEBState& state,
        uint32_t next_height)
    {
        MWEBBlock block;
        block.header = next_empty_header(state.prev_header, next_height);

        PackStream ps;
        ps << block;
        auto sp = ps.get_span();
        return std::vector<unsigned char>(
            reinterpret_cast<const unsigned char*>(sp.data()),
            reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
    }

    /// Compute the blake3 hash of the next (empty-body) block's MWEB header.
    /// This hash goes into the HogAddr output script.
    static uint256 compute_mweb_hash(const MWEBState& state, uint32_t next_height) {
        MWEBHeader hdr = next_empty_header(state.prev_header, next_height);
        // Debug: dump serialized header for hash verification
        PackStream dbg_ps;
        dbg_ps << hdr;
        auto dbg_sp = dbg_ps.get_span();
        LOG_INFO << "[MWEB-HASH] height=" << hdr.height
                 << " output_mmr=" << hdr.output_mmr_size
                 << " kernel_mmr=" << hdr.kernel_mmr_size
                 << " serialized=" << dbg_sp.size() << " bytes"
                 << " hex=" << HexStr(std::span<const unsigned char>(
                    reinterpret_cast<const unsigned char*>(dbg_sp.data()), dbg_sp.size()));
        auto result = blake3_hash_serialized(hdr);
        LOG_INFO << "[MWEB-HASH] blake3=" << result.GetHex();
        return result;
    }

    /// Build the HogEx transaction for a block with no MWEB activity.
    /// This is a minimal transaction that:
    ///   vin[0]: spends previous HogEx output[0] (chain link)
    ///   vout[0]: HogAddr = OP_8 <32-byte mweb_block_hash>, value = carry-forward
    static MutableTransaction build_hogex(
        const MWEBState& state,
        uint32_t next_height)
    {
        uint256 mweb_hash = compute_mweb_hash(state, next_height);

        MutableTransaction tx;
        tx.version = 2;
        tx.locktime = 0;
        tx.m_hogEx = true;

        // Input: spend previous block's HogEx output[0]
        TxIn input;
        input.prevout.hash = state.prev_hogex_txid;
        input.prevout.index = state.prev_hogex_vout;
        input.sequence = 0xffffffff;
        // scriptSig is empty (HogEx inputs don't need signatures — validated by consensus)
        tx.vin.push_back(std::move(input));

        // Output: HogAddr = OP_8 (0x58) PUSH32 (0x20) <mweb_hash>
        TxOut output;
        output.value = state.hogaddr_value;  // carry forward
        output.scriptPubKey.m_data.resize(34);
        output.scriptPubKey.m_data[0] = 0x58;  // OP_8
        output.scriptPubKey.m_data[1] = 0x20;  // PUSH 32 bytes
        std::memcpy(output.scriptPubKey.m_data.data() + 2, mweb_hash.data(), 32);
        tx.vout.push_back(std::move(output));

        LOG_INFO << "[MWEB] Built HogEx for height " << next_height
                 << ": mweb_hash=" << mweb_hash.GetHex().substr(0, 16) << "..."
                 << " value=" << state.hogaddr_value
                 << " prev_txid=" << state.prev_hogex_txid.GetHex().substr(0, 16) << "...";

        return tx;
    }

    /// Serialize HogEx as hex for GBT template "transactions" entry.
    /// CRITICAL: must include MWEB flag (0x08) so litecoind recognizes it as HogEx.
    static std::string serialize_hogex_hex(const MutableTransaction& hogex) {
        // Serialize with witness+MWEB support
        // HogEx wire format:
        //   [version 4B] [00] [08] [vin] [vout] [00=null_mweb_tx] [locktime 4B]
        // The flag 0x08 triggers m_hogEx=true on deserialization
        PackStream ps;
        // Version
        ::Serialize(ps, hogex.version);
        // Dummy vin (marker for extended format)
        std::vector<TxIn> dummy;
        ::Serialize(ps, dummy);
        // Flags: 0x08 = MWEB (no witness needed for HogEx)
        uint8_t flags = 0x08;
        ::Serialize(ps, flags);
        // Actual vin and vout
        ::Serialize(ps, hogex.vin);
        ::Serialize(ps, hogex.vout);
        // Null MWEB tx (OptionalPtr null = 0x00)
        uint8_t null_mweb = 0x00;
        ::Serialize(ps, null_mweb);
        // Locktime
        ::Serialize(ps, hogex.locktime);

        return HexStr(ps.get_span());
    }

    /// Compute the txid of a HogEx transaction.
    /// txid = SHA256d of non-witness, non-MWEB serialization.
    static uint256 compute_hogex_txid(const MutableTransaction& tx) {
        // Non-witness serialization: [version][vin][vout][locktime]
        PackStream ps;
        ps << TX_NO_WITNESS(tx);
        return Hash(ps.get_span());
    }

    /// Compute the wtxid of a HogEx transaction.
    /// For HogEx with null mweb_tx, HasWitness() is false, so wtxid == txid.
    static uint256 compute_hogex_wtxid(const MutableTransaction& tx) {
        return compute_hogex_txid(tx);
    }

    /// The commitment checks litecoind runs on a block's HogEx and MWEB header
    /// (mweb_node.cpp ContextualCheckBlock): the tx is a HogEx, its first
    /// output is the HogAddr OP_8 PUSH32 blake3(serialized MWEB header), and
    /// the MWEB header height is the block height (an old mweb block replayed
    /// under a new header fails). Returns the refusal reason, nullopt when the
    /// HogEx commits to `hdr` at `height`.
    static std::optional<std::string> check_commitment(const MutableTransaction& hogex,
                                                       const MWEBHeader& hdr,
                                                       uint32_t height)
    {
        if (!hogex.m_hogEx)
            return std::string("last-tx-not-hogex");
        if (hogex.vout.empty())
            return std::string("hogex-no-outputs");
        const auto& script = hogex.vout[0].scriptPubKey.m_data;
        if (script.size() != 34 || script[0] != 0x58 || script[1] != 0x20)
            return std::string("hogaddr-malformed");
        const uint256 mweb_hash = blake3_hash_serialized(hdr);
        if (std::memcmp(script.data() + 2, mweb_hash.data(), 32) != 0)
            return std::string("mweb-hash-mismatch");
        if (hdr.height != static_cast<int64_t>(height))
            return std::string("mweb-height-mismatch");
        return std::nullopt;
    }

    /// A peg-in output script (CScript::IsMWEBPegin, script.cpp:237-252): a
    /// witness program of version 9 and 32 bytes, `0x59 0x20 <32 bytes>`.
    /// `kernel_id` (optional) gets the program.
    static bool is_mweb_pegin(const OPScript& script, p2::Hash32* kernel_id = nullptr)
    {
        int version = -1;
        core::coin::sigops::Bytes program;
        if (!core::coin::sigops::witness_program(
                core::coin::sigops::Bytes(script.m_data.data(), script.m_data.size()), version, program))
            return false;
        if (version != 9 || program.size() != 32) return false;
        if (kernel_id) std::memcpy(kernel_id->data(), program.data(), 32);
        return true;
    }

    /// P2's node rules (mweb_p2.hpp) on a full block, in litecoind's order
    /// (mweb_node.cpp:16-161), stopping at the first failure:
    ///   - the value pre-check: Core's CheckTransaction rules 4-6
    ///     (check_transaction.hpp:13-15) on the coinbase, every tx with a
    ///     peg-in output and the last tx; litecoind runs them in CheckBlock,
    ///     before #1;
    ///   - the MWEB bytes parse as exactly one mw::Block (litecoind would
    ///     not deserialize the block otherwise);
    ///   - #1-#7, the node half of #8 (the HogAddr hash against c2pool's
    ///     MWEB header hash), #9, the node half of #10 (the header's kernel
    ///     count against the body's), #13 and #14.
    /// It also collects the peg-ins, the peg-outs (HogEx vout[1..]) and the
    /// HogEx data the helper and the parent rules need. Pure: it reads only
    /// its arguments, and it decides nothing about the block.
    static p2::NodeData p2_node_pass(const BlockType& block, uint32_t height,
                                     const p2::NetParams& net,
                                     const std::vector<unsigned char>& mweb_raw)
    {
        p2::NodeData d;
        d.ran = true;
        d.has_pin = net.pin != 0;
        d.first_hogex = d.has_pin && height == net.pin;
        std::memcpy(d.prev_block.data(), block.m_previous_block.data(), 32);
        const auto& txs = block.m_txs;
        const size_t n = txs.size();

        // The peg lists for the helper, as litecoind's ValidateMWEBBlock
        // collects them (mweb_node.cpp:178-195): peg-in outputs of every tx
        // but the first and the last, and the HogEx's outputs but its first.
        // Before the first rule: a block that fails one can still be posted.
        for (size_t i = 1; i + 1 < n; ++i)
            for (const auto& out : txs[i].vout) {
                p2::PegIn p;
                if (is_mweb_pegin(out.scriptPubKey, &p.kernel_id)) {
                    p.amount = out.value;
                    d.pegins.push_back(p);
                }
            }
        if (n != 0 && txs.back().m_hogEx)
            for (size_t i = 1; i < txs.back().vout.size(); ++i)
                d.pegouts.push_back(
                    p2::PegOut{txs.back().vout[i].value, txs.back().vout[i].scriptPubKey.m_data});

        // Values: rules 4-6 of Core's CheckTransaction (the later rules
        // are not P2's to name). Middle txs only when they peg in.
        for (size_t i = 0; i < n; ++i) {
            if (i != 0 && i + 1 != n) {
                bool pegs_in = false;
                for (const auto& out : txs[i].vout) pegs_in = pegs_in || is_mweb_pegin(out.scriptPubKey);
                if (!pegs_in) continue;
            }
            std::string why;
            const bool ok = core::coin::check_transaction(
                txs[i], core::coin::LTC_LIMITS, UINT64_MAX, [](const auto&) { return 0; }, why,
                /*mweb_only=*/true, /*mempool=*/false);
            if (!ok && (why == "bad-txns-vout-negative" || why == "bad-txns-vout-toolarge"
                        || why == "bad-txns-txouttotal-toolarge")) {
                d.pre_p2_bad = true;
                d.pre_p2_reason = why + " (tx " + std::to_string(i) + ")";
                return d;
            }
        }

        // The MWEB bytes, by c2pool's parser.
        MWEBBlock mb;
        const bool have_mweb = !mweb_raw.empty();
        if (have_mweb) {
            try {
                PackStream ps(mweb_raw);
                ps >> mb;
                if (ps.cursor_size() != 0) {
                    d.parse_bad = true;
                    return d;
                }
            } catch (const std::exception&) {
                d.parse_bad = true;
                return d;
            }
        }

        p2::States& st = d.states;
        // #1 (mweb_node.cpp:22-26).
        for (const auto& tx : txs)
            if (tx.HasMWEBTx()) {
                p2::fail(st, 1);
                return d;
            }
        p2::pass(st, 1);

        // #2 and #3 (mweb_node.cpp:33-49). Without a pin the node cannot
        // tell whether MWEB is active at this height.
        bool any_hogex = false;
        for (const auto& tx : txs) any_hogex = any_hogex || tx.m_hogEx;
        if (!d.has_pin) {
            if (have_mweb || any_hogex)
                p2::not_run(st, 2, p2::Cause::NoPin);
            else
                p2::pass(st, 2);
            if (!have_mweb) {
                p2::not_run(st, 3, p2::Cause::NoPin);
                d.no_pin_no_mweb = true;
                return d;
            }
            p2::pass(st, 3);
        } else if (height < net.pin) {
            if (have_mweb || any_hogex) {
                p2::fail(st, 2);
                return d;
            }
            p2::pass(st, 2);
            d.pre_activation = true;
            return d;
        } else {
            p2::pass(st, 2);
            if (!have_mweb) {
                p2::fail(st, 3);
                return d;
            }
            p2::pass(st, 3);
        }

        // #4 and #5 (mweb_node.cpp:54-64).
        if (n == 0 || !txs.back().m_hogEx) {
            p2::fail(st, 4);
            return d;
        }
        p2::pass(st, 4);
        for (size_t i = 0; i + 1 < n; ++i)
            if (txs[i].m_hogEx) {
                p2::fail(st, 5);
                return d;
            }
        p2::pass(st, 5);

        // #6: no peg-in output in the coinbase or the HogEx (mweb_node.cpp:68-77).
        for (const auto& tx : txs) {
            if (!core::coin::is_coinbase_tx(tx) && !tx.m_hogEx) continue;
            for (const auto& out : tx.vout)
                if (is_mweb_pegin(out.scriptPubKey)) {
                    p2::fail(st, 6);
                    return d;
                }
        }
        p2::pass(st, 6);

        // #7: the HogEx's first output is the HogAddr (mweb_node.cpp:84-86).
        const auto& hogex = txs.back();
        if (hogex.vout.empty() || hogex.vout[0].scriptPubKey.m_data.size() != 34
            || hogex.vout[0].scriptPubKey.m_data[0] != 0x58
            || hogex.vout[0].scriptPubKey.m_data[1] != 0x20) {
            p2::fail(st, 7);
            return d;
        }
        p2::pass(st, 7);

        // What the parent rules need.
        d.has_hogex = true;
        const uint256 hogex_txid = compute_hogex_txid(hogex);
        std::memcpy(d.hogex_txid.data(), hogex_txid.data(), 32);
        d.hogex_vout0 = hogex.vout[0].value;
        for (const auto& out : hogex.vout) d.hogex_value_out += out.value;   // in range: rule 6 held
        d.hogex_has_vin = !hogex.vin.empty();
        if (d.hogex_has_vin) {
            std::memcpy(d.hogex_vin0_hash.data(), hogex.vin[0].prevout.hash.data(), 32);
            d.hogex_vin0_n = hogex.vin[0].prevout.index;
        }

        // #8, node half: the HogAddr hash against c2pool's header hash.
        const uint256 mweb_hash = blake3_hash_serialized(mb.header);
        if (std::memcmp(hogex.vout[0].scriptPubKey.m_data.data() + 2, mweb_hash.data(), 32) != 0) {
            p2::fail(st, 8);
            return d;
        }
        p2::pass(st, 8);

        // #9 (mweb_node.cpp:94-96).
        if (mb.header.height != static_cast<int64_t>(height)) {
            p2::fail(st, 9);
            return d;
        }
        p2::pass(st, 9);

        // #10, node half: the header's kernel count against the body's.
        if (mb.header.kernel_mmr_size != mb.body.summary.kernels.size()) {
            p2::fail(st, 10);
            return d;
        }
        p2::pass(st, 10);

        // #11 and #12 are the helper's. #13 and #14 (mweb_node.cpp:129-161):
        // the HogEx inputs after the parent HogEx input are exactly the
        // block's peg-in outputs, in order.
        if (!d.has_pin) {
            p2::not_run(st, 13, p2::Cause::NoPin);
            p2::not_run(st, 14, p2::Cause::NoPin);
            return d;
        }
        size_t next_pegin_idx = d.first_hogex ? 0 : 1;
        for (size_t i = 1; i + 1 < n; ++i) {
            const auto& tx = txs[i];
            bool have_txid = false;
            uint256 txid;
            for (size_t o = 0; o < tx.vout.size(); ++o) {
                if (!is_mweb_pegin(tx.vout[o].scriptPubKey)) continue;
                if (hogex.vin.size() <= next_pegin_idx) {
                    p2::fail(st, 13, "pegins-missing");
                    return d;
                }
                if (!have_txid) {
                    txid = compute_hogex_txid(tx);   // the txid: no witness, no MWEB data
                    have_txid = true;
                }
                const auto& in = hogex.vin[next_pegin_idx++].prevout;
                if (in.index != o || in.hash != txid) {
                    p2::fail(st, 13, "pegin-mismatch");
                    return d;
                }
            }
        }
        p2::pass(st, 13);
        if (next_pegin_idx != hogex.vin.size()) {
            p2::fail(st, 14);
            return d;
        }
        p2::pass(st, 14);
        return d;
    }

    /// p2_node_pass for update() and the recheck: when it throws (no
    /// memory) the data says that it did not run, and the block is handled
    /// as it is without P2.
    static p2::NodeData p2_node_pass_or_none(const BlockType& block, uint32_t height,
                                             const p2::NetParams& net,
                                             const std::vector<unsigned char>& mweb_raw) noexcept
    {
        try {
            return p2_node_pass(block, height, net, mweb_raw);
        } catch (...) {
            return p2::NodeData{};
        }
    }

    /// How update() names a refusal: the node pass's first failure, else
    /// V1's own reason with "no P2 rule failed" (§2).
    static std::string p2_refusal_text(const p2::NodeData& d, const std::string& v1_reason)
    {
        if (!d.ran) return v1_reason;
        const p2::Verdict v = p2::node_only_verdict(d, p2::Cause::NotPosted);
        if (v.kind == p2::Kind::NoRuleFailed)
            return v1_reason + " (" + p2::verdict_text(v) + ")";
        return p2::verdict_text(v);
    }
};

// ─── Thread-safe MWEB State Tracker ─────────────────────────────────────────

/// uint256 bytes as the MWEB advisor keys them.
inline MwebHash to_mweb_hash(const uint256& h)
{
    MwebHash out{};
    std::memcpy(out.data(), h.data(), out.size());
    return out;
}

/// Tracks the latest MWEB state, updated when full blocks are received.
class MWEBTracker {
public:
    /// The advisory libmw check of MWEB block copies (#2137); set once at
    /// startup, nullptr for none. It outlives the tracker's callers.
    void set_advisor(MwebAdvisor* advisor) { m_advisor.store(advisor); }
    MwebAdvisor* advisor() const { return m_advisor.load(); }

    /// The network's P2 values (mweb_p2.hpp NetParams: the activation pin,
    /// the kernel feature heights, the frozen output); set once at startup.
    /// The default has no pin.
    void set_p2_network(const p2::NetParams& net) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_net = net;
    }
    p2::NetParams p2_network() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_net;
    }

    /// The text of update()'s last refusal (for the tests).
    std::string last_refusal() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_last_refusal;
    }

    /// The P2 node pass and post of a block, for a recheck (§3): the same
    /// post update() builds.
    struct P2Post {
        p2::NodeData node;
        p2::NetParams net;
    };
    P2Post p2_post_for(const BlockType& block, uint32_t height,
                       const std::vector<unsigned char>& mweb_raw) const {
        P2Post out;
        out.net = p2_network();
        out.node = MWEBBuilder::p2_node_pass_or_none(block, height, out.net, mweb_raw);
        return out;
    }

    /// Update state from a full block.
    /// Called when a new block is received via P2P. The caller has checked
    /// the header (it is in the header chain: PoW, difficulty, connects) and
    /// that the transactions are the ones the header commits to (Merkle
    /// root). update() checks the rest before trusting the block:
    ///   - the last tx is the block's only HogEx;
    ///   - the HogEx commits to the MWEB header and the MWEB header height is
    ///     the block height (MWEBBuilder::check_commitment);
    /// The state records the block it came from (captured_at_height and
    /// captured_block_hash, set by extract_state).
    /// Only accepts blocks that advance the state — bootstrap/historical blocks
    /// are silently ignored to prevent stale HogEx references.
    ///
    /// With `tag` and an advisor set, a block taken as the new state is
    /// posted for the advisory libmw check, after the state is taken. The
    /// post never throws and never changes the result or the state.
    bool update(const BlockType& block, uint32_t height,
                const std::vector<unsigned char>& mweb_raw,
                const MwebAdviceTag* tag = nullptr) {
        // P2 (#2137): the node rules first, in litecoind's order. They
        // decide nothing here; a refusal below is named by their first
        // failure (§2 of the P2 note).
        const p2::NetParams net = p2_network();
        const p2::NodeData p2d = MWEBBuilder::p2_node_pass_or_none(block, height, net, mweb_raw);
        const auto refuse = [&](const std::string& v1_reason) {
            const std::string text = MWEBBuilder::p2_refusal_text(p2d, v1_reason);
            LOG_WARNING << "[MWEB] Block at height " << height << " refused: " << text;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_last_refusal = text;
            }
            if (tag != nullptr) {
                if (MwebAdvisor* advisor = m_advisor.load())
                    advisor->note_refused(p2d, *tag);
            }
            return false;
        };

        if (mweb_raw.empty())
            return refuse("no MWEB raw data");
        size_t hogex_count = 0;
        for (const auto& tx : block.m_txs)
            hogex_count += tx.m_hogEx ? 1 : 0;
        if (block.m_txs.empty() || !block.m_txs.back().m_hogEx || hogex_count != 1)
            return refuse(hogex_count > 1 ? "more than one HogEx" : "last tx is not a HogEx");
        MWEBState new_state;
        std::string why;
        if (!MWEBBuilder::extract_state(block, height, new_state, &why))
            return refuse(why);
        if (!MWEBBuilder::extract_mweb_header_from_raw(mweb_raw, new_state, &why))
            return refuse(why);
        if (auto commit = MWEBBuilder::check_commitment(block.m_txs.back(), new_state.prev_header, height))
            return refuse(*commit + " (mweb header height="
                          + std::to_string(new_state.prev_header.height) + ")");
        MwebPost post;
        post.block_hash = to_mweb_hash(new_state.captured_block_hash);
        post.height = height;
        // The header hash the HogEx commits to (check_commitment above).
        std::memcpy(post.expected_header_hash.data(),
                    block.m_txs.back().vout[0].scriptPubKey.m_data.data() + 2, 32);
        post.p2 = &p2d;
        post.net = net;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            // Only accept blocks that advance or match current height.
            // Bootstrap delivers hundreds of old blocks whose HogEx references
            // are long spent — accepting them would produce invalid templates.
            if (m_state.valid && height < m_state.captured_at_height) {
                return false;
            }
            // Parent rule for the kernel sums: the previous kernel offset is
            // sent only when the state held before this block is its parent.
            // A sibling, a gap or a reorg is checked without sums.
            if (m_state.valid && m_state.captured_block_hash == block.m_previous_block) {
                post.has_prev_offset = true;
                post.prev_kernel_offset = m_state.prev_header.kernel_offset;
            }
            m_state = std::move(new_state);
            if (height > m_seen_height)
                m_seen_height = height;
        }
        if (tag != nullptr) {
            if (MwebAdvisor* advisor = m_advisor.load())
                advisor->post(post, *tag, mweb_raw);
        }
        return true;
    }

    /// Highest height of a block whose MWEB state was accepted (0 = never).
    /// Monotonic: invalidate() does not clear it, so once an MWEB block has
    /// been seen the chain is known to be MWEB-active even while the state
    /// itself is being re-fetched.
    uint32_t mweb_seen_height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_seen_height;
    }

    /// MWEB is active for a block at `height`: an MWEB block has been seen,
    /// or `height` reaches the chain's activation height (0 = not pinned).
    bool mweb_active_at(uint32_t height, uint32_t activation_height) const {
        return mweb_seen_height() > 0 || (activation_height != 0 && height >= activation_height);
    }

    /// Get current MWEB state (thread-safe copy).
    std::optional<MWEBState> get_state() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_state.valid)
            return std::nullopt;
        return m_state;
    }

    bool has_state() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_state.valid;
    }

    /// Hash of the block the current state was captured from; null when
    /// there is no state.
    uint256 state_hash() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_state.valid ? m_state.captured_block_hash : uint256();
    }

    /// Invalidate current MWEB state (e.g., after a chain reorg).
    /// Templates are refused (HOLD) until a fresh full block is received;
    /// mweb_seen_height() is kept.
    void invalidate() {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_state.valid) {
            LOG_WARNING << "[MWEB] State INVALIDATED (chain reorg) — was at height "
                        << m_state.captured_at_height;
        }
        m_state = MWEBState{};  // reset to default (valid=false)
    }

    /// Tip change: keep the state if it belongs to `tip` (it can be captured
    /// before the header chain reports the new tip), drop it otherwise.
    /// Returns true when the state for `tip` was kept.
    bool invalidate_unless(const uint256& tip) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_state.valid && m_state.captured_block_hash == tip)
            return true;
        if (m_state.valid) {
            LOG_INFO << "[MWEB] State for h=" << m_state.captured_at_height << " "
                     << m_state.captured_block_hash.GetHex().substr(0, 16)
                     << "... dropped: the tip is now " << tip.GetHex().substr(0, 16) << "...";
        }
        m_state = MWEBState{};
        return false;
    }

private:
    mutable std::mutex m_mutex;
    MWEBState m_state;
    uint32_t  m_seen_height{0};
    p2::NetParams m_net;
    std::string m_last_refusal;
    std::atomic<MwebAdvisor*> m_advisor{nullptr};
};

} // namespace coin
} // namespace ltc