// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase C-TEMPLATE step 5: embedded GBT skeleton (S7 capstone).
///
/// First credible local implementation of getblocktemplate-equivalent
/// output. Combines:
///   - Phase C-PAY    GetMNPayee()                       → expected payee
///   - Phase C-PAY    MnState.scriptPayout               → payee script
///   - Phase C-PAY    subsidy.hpp formulas               → block reward + MN split
///   - Phase C-MEMPOOL get_sorted_txs_with_fees()        → tx selection + fees
///
/// Oracle: frstrtr/p2pool-dash getwork() (older-than-v35 semantics).
/// dashd getblocktemplate RPC fallback remains the cross-check path
/// (gbt_xcheck / cbtx_xcheck below).
///
/// What's NOT yet built (each is a follow-up step):
///   - bits / target adjustment (would use header_chain difficulty)
///   - mintime (median-time-past of last 11 blocks) — caller supplies
///   - version (BIP9 deployment-flag-aware)
///   - CCbTx extra_payload encoder for the FULL v3+ payload (creditPool
///     needs the DIP-0027 asset-lock state machine, not built yet)
///   - operator-reward + worker-payout split inside MN payment
///   - superblock budget outputs (every 16616 blocks)
///
/// As log-only output via [GBT-EMB], operators can compare against
/// `dashd-cli getblocktemplate` to spot drift in the parts we DO
/// produce. When --dashd-rpc set, [GBT-XCHECK] cross-checks against
/// the actual coin_rpc->getwork() output, logging match/mismatch.

#include <impl/dash/coin/mn_state_machine.hpp>
#include <impl/dash/coin/sml_projection.hpp>    // confirmedHash rollover pass + collateral-spend predicate
#include <impl/dash/coin/sml_special_fold.hpp>  // template-side types 1-4 MN-list fold (merkleRootMNList parity)
#include <impl/dash/coin/gbt_xcheck_dashd_only_collateral.hpp>  // XcheckCollateralAid (label aid, never served)
#include <impl/dash/coin/protx_check.hpp>       // Dash Core CheckPro*Tx for template selection
#include <impl/dash/coin/mnhf_check.hpp>        // Dash Core CheckMNHFTx for type-7 signals
#include <impl/dash/coin/service_update_order.hpp>  // Dash Core: service updates before a key change
#include <impl/dash/coin/sml_pose_fold.hpp>     // serve-time PoSe pass over the body's type-6 commitments
#include <impl/dash/coin/mempool.hpp>
#include <impl/dash/coin/inject_ride_log.hpp>  // S2: per-build inject RIDES / HELD lines
#include <impl/dash/coin/asset_lock_fold.hpp>   // #107 phase 2: DIP-0027 type-8 credit-pool fold
#include <impl/dash/coin/asset_unlock_admission.hpp>  // #143 Variant B: verified type-9 set (light bridge struct)
#include <impl/dash/coin/subsidy.hpp>
#include <impl/dash/coin/governance_object.hpp>   // SuperblockPayment (daemonless superblock outputs)
#include <impl/dash/coin/utxo_adapter.hpp>
#include <impl/dash/coin/rpc_data.hpp>
#include <impl/dash/coin/quorum_root.hpp>
#include <impl/dash/coin/quorum_manager.hpp>
#include <impl/dash/coin/dkg_commitments.hpp>   // E1: build_qc_tx (mandatory type-6 txs)
#include <impl/dash/coin/vendor/cbtx.hpp>
#include <impl/dash/coin/cbtx_asset_unlocks.hpp>  // Dash Core v24: CbTx v4 + merkleRootAssetUnlocks
#include <impl/dash/coin/vendor/simplifiedmns.hpp>

#include <btclibs/util/strencodings.h>          // HexStr (m_tx_data_hex fill)

#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/log.hpp>
#include <core/address_utils.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace dash {
namespace coin {

// ── Underfill guard (v36 cutover deploy path) ───────────────────────────────
// Port of the LTC/DOGE template-builder guard (src/impl/ltc/coin/
// template_builder.hpp, src/impl/doge/coin/template_builder.hpp) to the DASH
// embedded GBT path. Detects the "near-empty template on a non-empty mempool"
// regression: the tx selector returns almost no transactions even though the
// local mempool holds a substantial fee-paying backlog. c2pool-side
// template-fill safety net — NOT the byte-parity KAT axis; thresholds are the
// v36-native shared structure (bucket-2, standardize cross-coin) pinned to
// the legacy p2pool near-empty floor (~50 kB), identical to LTC/DOGE.
// DASH counts base_size bytes (no segwit), so "bytes" here are the same
// serialized-tx bytes the mempool byte cap and dashcore's 2 MB limit count.
inline constexpr uint64_t UNDERFILL_MIN_FILL_BYTES = 50'000ull; // < this = near-empty block
inline constexpr uint64_t UNDERFILL_BACKLOG_SLACK  = 50'000ull; // unselected fee-paying material that should have filled it

/// Pure trip predicate — the exact boolean the LTC/DOGE guards evaluate.
/// Factored out so the KAT can pin it without a log scraper:
///   near_empty  : template packed fewer bytes than the near-empty floor
///   has_backlog : the mempool holds fee-paying material (known fees > 0)
///                 well beyond what was selected (> selected + slack)
/// Genuinely empty (or fee-unknown-only) mempools never trip.
inline bool underfill_guard_trips(uint64_t selected_bytes,
                                  uint64_t mempool_bytes,
                                  uint64_t mempool_known_fees)
{
    const bool near_empty  = selected_bytes < UNDERFILL_MIN_FILL_BYTES;
    const bool has_backlog = mempool_known_fees > 0
                          && mempool_bytes > selected_bytes + UNDERFILL_BACKLOG_SLACK;
    return near_empty && has_backlog;
}

/// Build the GBT-equivalent fields we currently know how to compute
/// for a block at height (prev_height+1). Returns a partially-filled
/// DashWorkData; missing fields documented above.
// Forward decls (definitions below) -- E2d folds the DIP-0004 type-5
// CCbTx extra_payload into the embedded template via these.
inline vendor::CCbTx build_embedded_cbtx(
    uint32_t, const vendor::CSimplifiedMNList&, const QuorumManager&,
    int32_t, const std::array<uint8_t, 96>&, int64_t,
    const uint256* quorum_root_override,
    bool v24_active, const uint256& asset_unlock_root);
inline std::vector<unsigned char> encode_cbtx(const vendor::CCbTx&);
// Zero CLSIG default for the E2d best_cl_sig seam (no temporary-bound ref).
inline const std::array<uint8_t, 96> k_zero_cl_sig{};

/// PINNED LOCAL TX splice — the ONE admission-and-append used by BOTH serving
/// arms (embedded builder and the served-dashd-template arm), so the gate can
/// never drift between them. `arm` names the caller in the log lines
/// ("GBT-EMB" / "dashd-splice") so soaks can tell which arm carried the pin.
/// Exclusion is the only failure mode: gate re-checked on EVERY build (inputs
/// unspent against OUR UTXO view, coinbase-mature at this height, fee exactly
/// zero, no MN-collateral spend). A bad pin must never cost a block, and an
/// unverifiable one (utxo-view-unset) must never be included.
/// The pin gate's ANSWER as a self-contained VALUE.
///
/// The served-dashd arm cannot run the gate where it appends. The gate reads
/// the mempool UTXO view and the MN state machine, which the coin-P2P
/// maintainer mutates on the io thread — reading them from the re-source
/// thread is the #1134 heap-corruption shape on the serve path. So the gate
/// runs beside the coin state and only this value crosses.
struct PinVerdict {
    bool        ok{false};
    const char* cause{""};     ///< named refusal reason when !ok
    uint32_t    at_height{0};  ///< the height the gate judged AT
};

/// Gate only — no template touched. Same checks, same order, same names as the
/// splice below, because it IS the splice's gate.
inline PinVerdict pin_gate_verdict(const MutableTransaction& pin,
                                   const Mempool& mempool,
                                   const MnStateMachine& mnstates,
                                   uint32_t next_height)
{
    PinVerdict v;
    v.at_height = next_height;
    const auto gate = mempool.pinned_tx_admissible(pin, next_height);
    if (gate != Mempool::PinnedTxGate::Ok) {
        v.cause = Mempool::pinned_gate_name(gate);
        return v;
    }
    uint256 protx;
    if (tx_spends_mn_collateral(mnstates, pin, &protx)) {
        v.cause = "spends-mn-collateral";
        return v;
    }
    v.ok = true;
    return v;
}

/// Wire-form hex of one transaction — the shape dashd's testmempoolaccept and
/// submitblock both take.
inline std::string embedded_tx_hex(const MutableTransaction& mtx)
{
    auto stream = ::pack(mtx);
    auto sp = stream.get_span();
    return HexStr(std::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(sp.data()), sp.size()));
}

/// TRUE when `tx` spends an output of a transaction ALREADY in `in_set`.
///
/// The MEMPOOL VALIDITY GATE (mempool_validity_gate.hpp) probes one
/// transaction at a time, because that is the only shape Dash Core's
/// testmempoolaccept takes. A child probed alone answers `missing-inputs`
/// whenever its parent rides the same template but is not (yet) in dashd's own
/// mempool — an artefact of the probe, not a defect of the transaction, since
/// selection is topological (mempool.hpp G1) and the parent IS in the block.
/// Recording the dependency HERE, from the real vins, is what lets the gate
/// excuse exactly that case without excusing a genuine missing input.
inline bool spends_earlier_in_set(const MutableTransaction& tx,
                                  const std::set<uint256>& in_set)
{
    for (const auto& vin : tx.vin)
        if (in_set.count(vin.prevout.hash)) return true;
    return false;
}

/// The first input of `tx` that spends an output of a MEMPOOL transaction not
/// in `in_body` (the txids placed before `tx`); nullopt when there is none.
/// `pooled` holds the pool's txids among the inputs being judged
/// (pooled_input_txids, one Mempool lock per body). Such an output exists
/// neither on chain (its tx is unconfirmed) nor in the block before `tx`, so a
/// block carrying `tx` is bad-txns-inputs-missingorspent. Shared by the
/// builder's topology pass and the pre-emit gate (node_coin_state.hpp).
template <typename Tx>
inline std::optional<uint256> unserved_mempool_parent(const Tx& tx,
                                                      const std::set<uint256>& in_body,
                                                      const std::set<uint256>& pooled)
{
    for (const auto& vin : tx.vin)
        if (!in_body.count(vin.prevout.hash) && pooled.count(vin.prevout.hash))
            return vin.prevout.hash;
    return std::nullopt;
}

/// The txids the pool holds among the inputs of `txs` (`tx_of(element)` is
/// the transaction), read under one Mempool lock.
template <typename Range, typename TxOf>
inline std::set<uint256> pooled_input_txids(const Range& txs, TxOf&& tx_of, const Mempool& mempool)
{
    std::set<uint256> refs;
    for (const auto& t : txs)
        for (const auto& vin : tx_of(t).vin) refs.insert(vin.prevout.hash);
    return mempool.contained(refs);
}

/// Topology pass over the mempool range: drop, with its fee, every selected
/// tx that spends an output of a mempool tx placed neither before the range
/// (`placed_before`: the type-6 commitments, the pins that ride, the type-9
/// unlocks) nor earlier in it (unserved_mempool_parent). Walking in body
/// order takes every descendant of a dropped tx out as well: its input names
/// the dropped txid, which is still in the mempool and no longer in the body.
/// Returns how many it dropped.
template <typename Fees>
inline size_t drop_txs_spending_unserved_mempool_parents(
    std::vector<Mempool::SelectedTx>& selected, Fees& total_fees,
    const Mempool& mempool, uint32_t height,
    const std::set<uint256>& placed_before = {})
{
    const auto pooled = pooled_input_txids(
        selected, [](const Mempool::SelectedTx& s) -> const MutableTransaction& { return s.tx; },
        mempool);
    std::set<uint256> in_body = placed_before;
    size_t kept = 0, dropped = 0;
    for (size_t i = 0; i < selected.size(); ++i) {
        const uint256 id = dash::coin::dash_txid(selected[i].tx);
        if (const auto parent = unserved_mempool_parent(selected[i].tx, in_body, pooled)) {
            total_fees -= selected[i].fee;
            ++dropped;
            LOG_WARNING << "[GBT-EMB] excluding tx " << id.GetHex().substr(0, 16)
                        << " from template h=" << height
                        << ": it spends an output of mempool tx "
                        << parent->GetHex().substr(0, 16)
                        << ", which the template does not carry";
            continue;
        }
        in_body.insert(id);
        if (kept != i) selected[kept] = std::move(selected[i]);
        ++kept;
    }
    selected.resize(kept);
    return dropped;
}

/// Append only — the caller must already hold an ok PinVerdict for THIS height.
inline void pin_append(DashWorkData& w, const MutableTransaction& pin)
{
    auto stream = ::pack(pin);
    auto sp = stream.get_span();
    w.m_txs.emplace_back(pin);
    w.m_tx_hashes.push_back(dash::coin::dash_txid(pin));
    w.m_tx_fees.push_back(0);
    w.m_tx_data_hex.push_back(HexStr(std::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(sp.data()), sp.size())));
}

// ── BLOCK-LEVEL PIN BUDGET ──────────────────────────────────────────────
// #1177 unified the size budget on the EMBEDDED arm: the consensus-required
// set is measured BEFORE mempool selection and deducted, with an explicit
// zero floor. The SERVED-DASHD arm never got that discipline. Its only cap
// was pins-vs-kMaxPinnedTotalBytes — never pins-vs-what-dashd's-template-
// ALREADY-HOLDS. dashd fills its own template to its own blockmaxsize
// (node/miner.cpp:212 clamps to MaxBlockSize()-1000, DEFAULT_BLOCK_MAX_SIZE
// is 2000000, policy/policy.h:23); splicing 400000 bytes of pins onto a
// template already near that reproduces EXACTLY the bad-blk-length overshoot
// #1177 removed — on the arm we describe as the always-reachable safety path.
//
// This is not hypothetical: block 2518186 was won on arm=dashd-fallback
// carrying 154 KB of pinned donation. One large dashd template away.
//
// ORDER, mirrored from dashd node/miner.cpp deliberately, because the order
// encodes which component may be dropped:
//   1. coinbase reserve   (miner.cpp:115, resetBlock: nBlockSize = 1000)
//   2. consensus-required (miner.cpp:235, nBlockSize += qcTx->GetTotalSize())
//   3. mempool selection  (miner.cpp:361, TestPackage against nBlockMaxSize)
// On the served-dashd arm steps 1-3 have ALREADY happened inside dashd and
// arrive as a finished template. The only component left that may yield is
// the pin set — pins are policy, everything already in dashd's template is
// either required for validity or paid for with fees we would be throwing
// away. So the pins yield, and they yield by being REFUSED WITH A NAME.

/// dashd consensus.h:10 — MAX_DIP0001_BLOCK_SIZE. A block over this is
/// INVALID (bad-blk-length), not merely large.
inline constexpr uint64_t kDashMaxBlockBytes = 2'000'000;

/// dashd node/miner.cpp:115 — resetBlock() starts nBlockSize at 1000 for a
/// coinbase it has not built yet. We reserve the same, for the same reason:
/// at splice time our coinbase does not exist either.
inline constexpr uint64_t kCoinbaseReserveBytes = 1'000;

/// serialize_full_block (block_producer.hpp:207-217) emits an 80-byte header
/// plus a CompactSize tx count before the coinbase. 9 is the WIDEST
/// CompactSize, so this over-reserves by at most 8 bytes — in the safe
/// direction, which is the only direction a budget may err.
inline constexpr uint64_t kBlockOverheadBytes = 80 + 9;

/// Bytes the template body ALREADY occupies, measured from the exact field
/// serialize_full_block() emits verbatim (block_producer.hpp:220). Not an
/// estimate and not a re-derivation: these ARE the bytes that go on the wire.
inline uint64_t template_body_bytes(const DashWorkData& w)
{
    uint64_t n = 0;
    for (const auto& h : w.m_tx_data_hex) n += h.size() / 2;
    return n;
}

/// How many MORE bytes the pin set may add before the ASSEMBLED block
/// exceeds the consensus limit, capped by the pin policy budget.
///
/// The subtraction has an explicit zero floor. An unsigned subtraction of an
/// over-cap occupancy wraps to ~18 EB and hands the splice an unbounded
/// budget, silently restoring the very behaviour this removes — the same
/// underflow face #1177 called out on the embedded arm.
inline uint64_t pin_headroom_bytes(const DashWorkData& w)
{
    const uint64_t occupied =
        kBlockOverheadBytes + kCoinbaseReserveBytes + template_body_bytes(w);
    const uint64_t left =
        occupied >= kDashMaxBlockBytes ? 0ull : kDashMaxBlockBytes - occupied;
    return std::min<uint64_t>(left, Mempool::kMaxPinnedTotalBytes);
}

/// The NAMED answer to "may this pin ride?" at BLOCK scale. nullptr == yes.
///
/// Two distinct refusals, kept distinct on purpose. "tx-too-large" (the
/// gate's own TooLarge face) blames the TRANSACTION; neither of these is a
/// property of the transaction — one is the pin set's own policy budget, the
/// other is a property of the TEMPLATE this pin happened to meet. A cause
/// name is the operator's only handle on a refusal, so it must say which.
inline const char* pin_budget_refusal(uint64_t spliced_bytes,
                                      uint64_t pin_bytes,
                                      uint64_t pin_cap,
                                      uint64_t headroom)
{
    if (spliced_bytes + pin_bytes > pin_cap)  return "pin-total-too-large";
    if (spliced_bytes + pin_bytes > headroom) return "pin-over-block-headroom";
    return nullptr;
}

/// What a splice DID, as a value — so a test can assert the NAMED refusal
/// without scraping a log line, and a caller can report it.
struct PinSpliceReport {
    size_t   included{0};
    size_t   excluded{0};
    uint64_t spliced_bytes{0};   ///< bytes actually appended
    uint64_t headroom{0};        ///< the budget this splice ran against
    /// Per-pin outcome in file order: "" when included, else the named cause.
    std::vector<const char*> causes;
};

/// THE splice, in file order, under a CUMULATIVE byte cap AND the block
/// budget. Both serving arms land here so neither can drift from the other.
///
/// The donation consolidation had to be split into four transactions after a
/// single 152258-byte pin was rejected as bad-txns-oversize and cost block
/// 2517855. Four quarter-sized transactions ride ONE template, so the money
/// lands in one block instead of four.
///
/// Each pin is judged INDEPENDENTLY: one bad pin excludes itself and the
/// others still ride. Both caps are checked against what has ALREADY been
/// accepted, so the answer never depends on the order the caller happened to
/// pass them in beyond file order itself.
///
/// The served-dashd arm cannot run the gate where it appends (the gate reads
/// coin state the io thread mutates — the #1134 heap-corruption shape), so it
/// arrives with verdicts already decided beside that state. The embedded arm
/// gates in place and hands the verdicts straight through. Either way the
/// SIZE arithmetic below is one implementation.
///
/// `enforce_block_budget` is the money-path flag. OFF (default) reproduces
/// the pre-fix arithmetic byte-for-byte: headroom == the pin policy cap, so
/// the block-headroom arm of pin_budget_refusal is unreachable and every
/// splice decision is identical to what shipped. ON measures dashd's real
/// template and refuses against the REAL remaining room.
inline PinSpliceReport splice_verdicted_pins(
    DashWorkData& w,
    const std::vector<MutableTransaction>& pins,
    const std::vector<PinVerdict>& verdicts,
    const char* arm,
    bool enforce_block_budget)
{
    PinSpliceReport rep;
    rep.causes.assign(pins.size(), "");
    if (verdicts.size() != pins.size()) return rep;

    constexpr uint64_t pin_cap = Mempool::kMaxPinnedTotalBytes;
    // Measured ONCE, from the template as dashd handed it over — before a
    // single pin is appended. `spliced_bytes` then tracks what we add, so the
    // two together are exactly "occupied now". Re-measuring inside the loop
    // would double-count the pins already appended.
    rep.headroom = enforce_block_budget ? pin_headroom_bytes(w) : pin_cap;

    for (size_t i = 0; i < pins.size(); ++i) {
        const auto& pin = pins[i];
        const auto& v   = verdicts[i];
        const auto txid = dash::coin::dash_txid(pin).GetHex().substr(0, 16);

        if (!v.ok) {
            rep.causes[i] = v.cause;
            ++rep.excluded;
            LOG_INFO << "[" << arm << "] pinned tx EXCLUDED h=" << v.at_height
                     << " cause=" << v.cause << " txid=" << txid
                     << " (template built without it; re-checked next build)";
            continue;
        }

        const uint64_t sz = ::pack(pin).get_span().size();
        if (const char* why = pin_budget_refusal(rep.spliced_bytes, sz,
                                                 pin_cap, rep.headroom)) {
            rep.causes[i] = why;
            ++rep.excluded;
            LOG_INFO << "[" << arm << "] pinned tx EXCLUDED h=" << v.at_height
                     << " cause=" << why << " txid=" << txid
                     << " (" << rep.spliced_bytes << "+" << sz
                     << " > pin_cap=" << pin_cap
                     << " headroom=" << rep.headroom
                     << " body=" << template_body_bytes(w)
                     << "; earlier pins keep their places)";
            continue;
        }

        pin_append(w, pin);
        rep.spliced_bytes += sz;
        ++rep.included;
        LOG_INFO << "[" << arm << "] pinned tx INCLUDED h=" << v.at_height
                 << " txid=" << txid << " vin=" << pin.vin.size()
                 << " fee=0 (rides this template)";
    }
    return rep;
}

/// Splice EVERY admissible pin, in file order, gating each one HERE. The
/// embedded arm's entry point; the size arithmetic is the shared one above.
inline PinSpliceReport splice_pinned_txs(DashWorkData& w,
                                         const std::vector<MutableTransaction>& pins,
                                         const Mempool& mempool,
                                         const MnStateMachine& mnstates,
                                         const char* arm,
                                         bool enforce_block_budget = false)
{
    std::vector<PinVerdict> verdicts;
    verdicts.reserve(pins.size());
    for (const auto& pin : pins)
        verdicts.push_back(pin_gate_verdict(pin, mempool, mnstates, w.m_height));
    return splice_verdicted_pins(w, pins, verdicts, arm, enforce_block_budget);
}

/// GetKeyChangeTarget (txmempool.cpp) against the masternode list at the tip:
/// the masternode a ProUpRegTx / ProUpSharedRegTx gives a different operator
/// key (CBLSLazyPublicKey equality is point equality, so a re-encoding of the
/// held key is no change; the store is canonical basic), or a ProUpRevTx
/// revokes a held key from.
inline std::optional<uint256> template_key_change_target(const MutableTransaction& tx,
                                                         const MnStateMachine& mnstates)
{
    if (!tx_has_extra_payload(tx.version, tx.type)) return std::nullopt;
    auto changes = [&](const uint256& pro, const std::array<uint8_t, vendor::BLS_PUBKEY_SIZE>& wire, bool legacy) {
        const auto it = mnstates.entries().find(pro);
        return it != mnstates.entries().end() && vendor::opkey_to_basic(wire, legacy) != it->second.pubKeyOperator;
    };
    if (tx.type == vendor::CProUpRegTx::SPECIALTX_TYPE) {
        vendor::CProUpRegTx p;
        if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
        if (changes(p.proTxHash, p.pubKeyOperator, p.nVersion < vendor::ProTxVersion::BASIC_BLS)) return p.proTxHash;
    } else if (tx.type == vendor::CProUpSharedRegTx::SPECIALTX_TYPE) {
        vendor::CProUpSharedRegTx p;
        if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
        if (changes(p.proTxHash, p.pubKeyOperator, /*legacy=*/false)) return p.proTxHash;
    } else if (tx.type == vendor::CProUpRevTx::SPECIALTX_TYPE) {
        vendor::CProUpRevTx p;
        if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
        const auto it = mnstates.entries().find(p.proTxHash);
        if (it != mnstates.entries().end()
            && std::any_of(it->second.pubKeyOperator.begin(), it->second.pubKeyOperator.end(),
                           [](uint8_t b) { return b != 0; }))
            return p.proTxHash;
    }
    return std::nullopt;
}

/// Apply order_service_updates (service_update_order.hpp) to the selected
/// body: reorder it, and leave out (fee follows) what Dash Core's miner would.
template <typename Fees>
void order_template_service_updates(std::vector<Mempool::SelectedTx>& selected, Fees& total_fees,
                                    const MnStateMachine& mnstates, uint32_t height)
{
    bool any_service = false, any_key_change = false;
    std::vector<ServiceOrderTx> body;
    body.reserve(selected.size());
    for (const auto& s : selected) {
        ServiceOrderTx o;
        o.txid = dash::coin::dash_txid(s.tx);
        for (const auto& in : s.tx.vin) o.spends.push_back(in.prevout.hash);
        o.key_change_of = template_key_change_target(s.tx, mnstates);
        if (s.tx.type == vendor::CProUpServTx::SPECIALTX_TYPE && tx_has_extra_payload(s.tx.version, s.tx.type)) {
            vendor::CProUpServTx p;
            if (vendor::parse_protx_payload(s.tx.extra_payload, p)) o.service_update_of = p.proTxHash;
        }
        o.unorderable_kind = tx_has_extra_payload(s.tx.version, s.tx.type)
                          && (s.tx.type == vendor::MNHFTxPayload::SPECIALTX_TYPE || s.tx.type == 8 || s.tx.type == 9);
        any_service = any_service || o.service_update_of.has_value();
        any_key_change = any_key_change || o.key_change_of.has_value();
        body.push_back(std::move(o));
    }
    if (!any_service || !any_key_change) return;
    const ServiceOrderResult r = order_service_updates(body);
    if (r.moved == 0 && r.dropped.empty()) return;
    for (const auto& [i, why] : r.dropped) {
        total_fees -= selected[i].fee;
        LOG_WARNING << "[GBT-EMB] excluding tx " << body[i].txid.GetHex().substr(0, 16) << " from template h=" << height
                    << ": " << why << " (Dash Core puts a service update before the key change or leaves it out)";
    }
    std::vector<Mempool::SelectedTx> out;
    out.reserve(r.order.size());
    for (size_t i : r.order) out.push_back(std::move(selected[i]));
    selected = std::move(out);
    if (r.moved > 0)
        LOG_INFO << "[GBT-EMB] h=" << height << ": moved " << r.moved
                 << " tx(s) of pending service updates in front of an operator key change (Dash Core order)";
}

/// The ONE MnFoldContext both the template builder and the NodeCoinState emit
/// gate fold with (sml_special_fold.hpp): the pre-block list from the live
/// MnStateMachine, external-collateral proofs from the same chain views the
/// selector priced from (Mempool::prove_chain_coin), and the BLS operator-
/// signature verifier (nullptr/empty ⇒ ProUpServTx / ProUpRevTx refused).
///
/// Every provider tx must also pass Dash Core's full CheckPro*Tx for the block
/// being built (protx_check.hpp, `next_height`, `v24_active`): without a
/// ProTxCheckEnv no provider tx is checkable, so none rides (fail closed).
inline MnFoldContext make_template_fold_context(
    const MnStateMachine& mnstates, const Mempool& mempool,
    const MnFoldContext::OperatorSigFn* protx_sig_verifier,
    const ProTxCheckEnv* protx_check_env = nullptr,
    uint32_t next_height = 0,
    bool v24_active = false)
{
    MnFoldContext::CollateralCoinFn coin =
        [&mempool](const MnFoldContext::Outpoint& op, int64_t& value) {
            ::core::coin::Coin c;
            switch (mempool.prove_chain_coin(::core::coin::Outpoint(op.hash, op.index), c)) {
            case Mempool::CoinProof::Unspent:
                value = c.value;
                return MnFoldContext::CollateralProof::Unspent;
            case Mempool::CoinProof::Absent:
                return MnFoldContext::CollateralProof::Absent;
            case Mempool::CoinProof::Unknown:
                break;
            }
            return MnFoldContext::CollateralProof::Unknown;
        };
    MnFoldContext ctx = MnFoldContext::from(
        mnstates, std::move(coin),
        protx_sig_verifier != nullptr ? *protx_sig_verifier
                                      : MnFoldContext::OperatorSigFn{});
    ctx.require_core_check = true;
    // Dash Core v24: every provider type (1-4 and 10-12) folds through the v24
    // transitions on full states (sml_special_fold.hpp, the v24 fold).
    ctx.v24_rules = v24_active;
    ctx.height = next_height;
    ctx.netinfo_rules = netinfo_rules_for(protx_check_env != nullptr ? protx_check_env->net
                                                                     : DashNetwork::MAINNET);
    if (protx_check_env != nullptr && protx_check_env->check_override) {
        ctx.core_check = protx_check_env->check_override;
    } else if (protx_check_env != nullptr) {
        const ProTxCheckRules rules = protx_rules_for(*protx_check_env, next_height, v24_active);
        ProTxCoinFn script_coin =
            [&mempool](const bitcoin_family::coin::TxPrevOut& op, int64_t& value,
                       std::vector<uint8_t>& script) {
                ::core::coin::Coin c;
                switch (mempool.prove_chain_coin(::core::coin::Outpoint(op.hash, op.index), c)) {
                case Mempool::CoinProof::Unspent:
                    value = c.value;
                    script = c.scriptPubKey.m_data;
                    return ProTxCoinProof::Unspent;
                case Mempool::CoinProof::Absent:
                    return ProTxCoinProof::Absent;
                case Mempool::CoinProof::Unknown:
                    break;
                }
                return ProTxCoinProof::Unknown;
            };
        ctx.core_check = [&mnstates, rules, script_coin = std::move(script_coin),
                          ecdsa = protx_check_env->ecdsa](const MutableTransaction& tx) {
            return protx_core_refusal(tx, mnstates, rules, script_coin, ecdsa);
        };
    }
    return ctx;
}

inline DashWorkData build_embedded_workdata(
    uint32_t prev_height,
    const uint256& prev_hash,
    const MnStateMachine& mnstates,
    const Mempool& mempool,
    uint32_t bits_for_next,
    uint32_t mtp_at_tip,
    uint8_t  address_version,
    uint8_t  address_p2sh_version,
    // Step 8 seam: injectable block time. Defaults to std::time(nullptr) so
    // every existing caller is byte-for-byte unchanged (SAFE-ADDITIVE); the
    // G1 golden KAT pins it for a deterministic template+coinbase vector.
    uint32_t curtime = static_cast<uint32_t>(std::time(nullptr)),
    // Seam: injectable block version. Defaults to 0x20000000 (BIP9 "no
    // signaling" baseline) so every existing caller is byte-for-byte
    // unchanged (SAFE-ADDITIVE); the G1 golden KAT pins it, and a real
    // BIP9-deployment-aware value can later be threaded in without touching
    // the default header projection.
    uint32_t version = 0x20000000u,
    // Seam: optional underfill-guard observation point. Defaults to nullptr so
    // every existing caller is byte-for-byte unchanged (SAFE-ADDITIVE); the
    // guard KAT passes a bool to pin the wiring without a log scraper. The
    // guard itself is log-only (WARNING), exactly like LTC/DOGE — it never
    // alters the template.
    bool* underfill_tripped = nullptr,
    // E2d seams: optional SML/quorum inputs for the DIP-0004 type-5
    // CCbTx extra_payload. Default nullptr so every existing caller is
    // byte-for-byte unchanged (SAFE-ADDITIVE) and still gets an empty
    // payload; when supplied, the template becomes block-valid.
    const vendor::CSimplifiedMNList* sml = nullptr,
    const QuorumManager* qmgr = nullptr,
    int32_t best_cl_height = 0,
    const std::array<uint8_t, 96>& best_cl_sig = k_zero_cl_sig,
    int64_t last_observed_credit_pool = 0,
    // E1 seams: the mandatory type-6 quorum-commitment set for THIS height
    // (dkg_commitments.hpp daemonless plan) and the with-block
    // merkleRootQuorums the CbTx must commit. Default nullptr => every
    // existing caller is byte-for-byte unchanged (SAFE-ADDITIVE): no qc txs,
    // plain compute_merkle_root_quorums root.
    const std::vector<vendor::CFinalCommitment>* qc_commitments = nullptr,
    const uint256* quorum_root_override = nullptr,
    // Network seam: the MN_RR activation height gating the DIP-0027
    // platform-share accrual (dashcore Params().GetConsensus().MN_RRHeight).
    // Defaults to MAINNET (existing callers byte-unchanged); testnet callers
    // MUST pass DASH_MN_RR_HEIGHT_TESTNET or the platform reward evaluates to
    // 0 and the committed creditPoolBalance sits one block-reward low (the E4
    // re-soak constant −66,966,830-duff bias).
    int mn_rr_height = DASH_MN_RR_HEIGHT_MAINNET,
    // E-SUPERBLOCK seam: daemonless superblock (governance treasury) outputs.
    // Default nullptr => every existing caller byte-unchanged (no superblock
    // outputs — the normal-block path). At a FUNDED superblock height the
    // governance provider resolves the winning trigger's (script, amount)
    // vector (superblock.hpp::get_superblock_payments) and threads it here;
    // build appends those outputs AND adds their total to the coinbase value,
    // exactly as dashd's getblocktemplate augments coinbasevalue with the
    // superblock array. An empty/nullptr vector is a normal block (a
    // confidently-UNFUNDED superblock height serves normally). The MN payment /
    // platform burn / mempool selection above are untouched — superblock
    // outputs are purely additive, matching dashcore GetBlockTxOuts ordering.
    const std::vector<SuperblockPayment>* superblock_payments = nullptr,
    // Network seam: Consensus::Params.nMasternodeMinimumConfirmations for the
    // confirmedHash rollover projection (sml_projection.hpp). Mainnet default
    // (15, dashcore chainparams.cpp:177); testnet/devnet/regtest are 1. Only
    // consulted when the CCbTx seams (sml + qmgr) are supplied. SAFE-ADDITIVE:
    // appended last so every existing positional caller is byte-unchanged.
    int mn_min_confirmations = DASH_MN_MIN_CONFIRMATIONS_MAINNET,
    // ── UTXO-IMMATURE SERVING seam ───────────────────────────────────────────
    // When true, SKIP mempool selection entirely and build a coinbase-only body
    // (the mandatory type-6 quorum commitments above still ride -- they are
    // consensus-REQUIRED at a DKG height and carry zero fee, so dropping them
    // would make the block invalid while keeping none of them costs nothing).
    //
    // WHY THIS IS CONSENSUS-SAFE, not a shortcut: consensus never requires any
    // mempool transaction in a block. With zero selected txs total_fees is
    // exactly 0, so block_value == subsidy exactly; platform_reward and the
    // creditPool accrual are height-derived and never touched fees; mn_payment
    // is a pure function of block_value. Every value this template commits is
    // therefore EXACT, and exact by the cheapest possible route -- there is no
    // fee to overstate, so the bad-cb-amount risk the maturity gate exists to
    // prevent is structurally absent rather than merely unlikely. That matters
    // here because this builder has no TestBlockValidity equivalent: fee
    // exactness normally rides entirely on the UTXO lane, and this mode is the
    // one path that does not depend on it at all.
    //
    // Default false => every existing positional caller is byte-unchanged.
    bool suppress_mempool_txs = false,
    // NAME-THE-STATE seam for the suppressed body: WHY this template is
    // coinbase-only. Two producers exist: the UTXO-immature serving window
    // (the historical default, kept as the default string so every existing
    // positional caller is byte-unchanged) and the --embedded-serve-mempool-txs
    // default-OFF posture ("mempool-txs-disabled", node_coin_state.hpp). The
    // cause rides the template (m_txset_empty_cause) + the log line, so soaks
    // can tell the two coinbase-only modes apart.
    const char* txset_empty_cause = "utxo-immature-serving",
    // ── PINNED LOCAL TX seam (donation-dust consolidation lane) ──────────
    // An operator-supplied, externally-signed, ZERO-fee tx that can only
    // reach the chain through OUR OWN block (relay rejects 0-fee). Included
    // right after the mandatory type-6 commitments when — and only when —
    // Mempool::pinned_tx_admissible() passes against the live UTXO view; on
    // ANY failure the tx is EXCLUDED and the template is built exactly as if
    // no pin existed (a bad pinned tx must never cost a block, and must
    // never refuse a template). Fee is 0 by the gate's contract, so
    // total_fees / block_value / mn_payment stay exact untouched. Rides
    // regardless of suppress_mempool_txs — the coinbase-only posture is
    // about MEMPOOL selection; the pin is not a mempool tx.
    // Default nullptr => every existing positional caller byte-unchanged.
    const std::vector<MutableTransaction>* pinned_local_txs = nullptr,
    // ── #107 PHASE 2 seam: ACCRUE PENDING TYPE-8 ASSET LOCKS ──────────────
    // --embedded-accrue-asset-locks (default OFF). When true, the CbTx
    // creditPoolBalance below accrues the DIP-0027 asset-lock (type-8) term
    // dashd would commit for this block — Σ first-OP_RETURN value over the
    // pending type-8 locks in the mempool (asset_lock_fold.hpp, dashd
    // creditpool.cpp:262-276). This makes our committed pool match dashd's so
    // the gbt-xcheck-modulo-special-explained swap stops firing on the
    // EXPLAINED (type-8-only) case. DEFAULT false => the accrual is exactly
    // last_observed + platform_reward, byte-identical to today. Type-9
    // (unlock) is OUT OF SCOPE and never accrued.
    //
    // CONSENSUS NOTE (why default OFF): the value committed here is re-derived
    // and compared by the validator (specialtxman.cpp:749-755) against the
    // block's OWN txs. A block that commits this accrual is VALID only if the
    // SAME type-8 txs are in the served body (which requires tx-serving,
    // --embedded-serve-mempool-txs, itself blocked on #125). Committing the
    // accrual with a coinbase-only body would be a bad-cbtx-assetlocked-amount
    // REJECTED block — see the PR body B1.
    bool accrue_pending_asset_locks = false,
    // ── Variant B (#143) seam: VERIFIED TYPE-9 ASSET UNLOCKS ──────────────
    // --embedded-accrue-asset-unlocks (default OFF). The SINGLE template-side
    // call site of the CreditPool INDEX follower: nullptr or empty (the
    // default, and the ONLY possible value while the flag is OFF or any
    // fail-closed conjunct fails) means EXCLUDE-ALL — byte-identical to
    // today's template. When non-empty, every tx here already passed the
    // follower's full predicate (proven-complete index, fresh at THIS
    // template's parent, index ∉ CRangesSet, era-correct LimitAmount,
    // expiry window, quorumSig BLS-verified — credit_pool_idx.hpp
    // try_admit_unlocks), and three values thread through:
    //   * txs ride the body right after the pinned local txs (byte-budgeted
    //     like them, BEFORE mempool selection gets the remainder);
    //   * total_payload_fees joins total_fees (dashd GetAssetUnlockFee: the
    //     unlock fee is ordinary miner fee), so block_value stays exact and
    //     the coinbase-split FORMULA is untouched (reward_path_note);
    //   * gross_unlocked (Σ vout + fee) is SUBTRACTED from the committed
    //     creditPoolBalance — exactly dashd's GetTotalLocked sessionUnlocked
    //     term (creditpool.h:98-100) — so the validator's re-derivation from
    //     the block's OWN txs matches (specialtxman.cpp bad-cbtx-assetlocked-
    //     amount otherwise).
    const AssetUnlockAdmission* admitted_asset_unlocks = nullptr,
    // ── SUPERSET seam: INCLUDE MEMPOOL PROVIDER SPECIAL TXS (types 1-4) ────
    // --embedded-include-mn-special-txs (default OFF). When true AND the
    // template-side SML fold is available (sml != nullptr), mempool selection
    // admits ProRegTx/ProUpServTx/ProUpRegTx/ProUpRevTx (types 1-4) and the
    // builder folds their effect over a COPY of the projected SML
    // (sml_special_fold.hpp) so the committed merkleRootMNList matches the list
    // those txs produce — exactly dashd BuildNewListFromBlock + the CbTx root
    // it commits. A tx the fold cannot apply exactly is EXCLUDED (never a bad
    // root). Default false => types 1-4 stay excluded and every existing
    // positional caller is byte-unchanged (the folded copy is never built).
    // Dash Core v24: with v24_active the same lever admits the shared-
    // masternode types 10-12 (the fold then runs the v24 transitions for every
    // provider type; include_v24_provider_txs=false keeps 10-12 and version-3
    // ProTx payloads out), and, with mnhf_check_env, type-7 MNHF signals.
    // The type-8 (asset-lock) selection leg rides accrue_pending_asset_locks;
    // types 5/6/9 are never selected (type-6 is builder-generated, type-9 is
    // admission-path-only via admitted_asset_unlocks).
    bool include_mn_special_txs = false,
    // ── PoSe PASS seams (sml_pose_fold.hpp, incident h=2561514) ──────────
    // The member proTxHash source and the penalty oracle for dashd's
    // HandleQuorumCommitment/PoSePunish pass over the REAL commitments in
    // qc_commitments (specialtxman.cpp:159-174, :427-451). When the pass
    // proves a ban, the committed merkleRootMNList carries it (isValid=false
    // on that leaf); when it cannot be decided exactly, the unfolded root is
    // committed exactly as before and the NodeCoinState viability + pre-emit
    // gates refuse the template (emit-qc-real-pose-unfolded). Default
    // nullptr => every existing positional caller is byte-unchanged: no
    // member source means no ban can be proven, so no root changes.
    const QcMembersFn* qc_pose_members = nullptr,
    const PoSeOracle* qc_pose_oracle = nullptr,
    // ── B.9 seam: the BLS operator-signature verifier for ProUpServTx /
    // ProUpRevTx in the types 1-4 fold (vendor::verify_protx_operator_sig in
    // c2pool-dash). nullptr => those two types are REFUSED (fail closed): a
    // stale-key ProUpServTx is bad-protx-sig on every block that carries it.
    // Only consulted when include_mn_special_txs admitted types 1-4.
    const MnFoldContext::OperatorSigFn* protx_sig_verifier = nullptr,
    // Dash Core v24: DEPLOYMENT_V24 is active for this block, so the CbTx is
    // version 4 and commits merkleRootAssetUnlocks over this body. Default
    // false => version 3, byte-identical for every existing caller.
    bool v24_active = false,
    // Dash Core's full provider-tx checks (protx_check.hpp) for the provider
    // types the template folds. nullptr => no provider tx is checkable, none
    // rides.
    const ProTxCheckEnv* protx_check_env = nullptr,
    // Dash Core's CheckMNHFTx for type-7 signals (mnhf_check.hpp). nullptr =>
    // no signal rides (they are not selected).
    const MnhfCheckEnv* mnhf_check_env = nullptr,
    // GBT-xcheck label aid (gbt_xcheck_dashd_only_collateral.hpp): keep the
    // committed fold's list and its collateral index in
    // w.m_xcheck_collateral_aid. Only a node that runs the GBT-xcheck asks for
    // it. false (default) => nothing kept; the template is byte-unchanged
    // either way.
    bool want_xcheck_aid = false,
    // --embedded-include-v24-provider-txs (default true). With the special-tx
    // superset armed and v24 active, false keeps the shared-masternode types
    // 10-12 (ProDisTx, ProUpShareTx, ProUpSharedRegTx) and every type 1-4 tx
    // that is not a parsed version 1/2 ProTx (version 3, shared registrations
    // included, and any payload that does not parse; mempool.hpp
    // is_v24_opt_out_protx) out of selection, while version 1/2 ProTx and
    // type 7 still ride. A ProDisTx then never reaches the body,
    // so its collateral-spend exemption below never applies. true (default)
    // => byte-identical to the template before this parameter existed.
    bool include_v24_provider_txs = true)
{
    DashWorkData w;
    w.m_height          = prev_height + 1;
    w.m_previous_block  = prev_hash;
    w.m_bits            = bits_for_next;
    // Step 8: real median-time-past from header_chain. dashcore
    // requires curtime > MTP for the candidate block to be valid;
    // GBT returns MTP+1 as mintime so miners don't accidentally
    // produce stale-time blocks.
    w.m_mintime         = mtp_at_tip + 1;
    // curtime is never below mintime: Dash Core's miner sets
    // nTime = max(MTP(prev) + 1, adjusted time) (node/miner.cpp
    // UpdateTime). A clock behind the tip MTP would otherwise give a
    // time-too-old header. A clock at or past mintime is unchanged.
    w.m_curtime         = std::max(curtime, w.m_mintime);
    w.m_version         = version;              // seam: default 0x20000000 (BIP9 baseline)

    // Subsidy + tx selection.
    int64_t reward = compute_dash_block_reward_post_v20(w.m_height);

    // ── UNIFIED SIZE BUDGET (block 2517855) ────────────────────────────────
    // Every component of the block competes for ONE budget. Before this, the
    // mempool selection was handed the WHOLE cap as if it were alone, and the
    // consensus-required qc set plus any pinned transactions were appended on
    // top of it. Worst case that overshoots the 2 MB block limit outright, and
    // an oversize block is INVALID, not merely large — dashd rejects it with
    // bad-blk-length and the height goes to another miner.
    //
    // dashd does the same accounting in the other direction: node/miner.cpp
    // starts nBlockSize at a 1000-byte coinbase reserve, adds each qcTx's
    // GetTotalSize(), and packages the rest against nBlockMaxSize minus that
    // reserve. We mirror the ORDER — reserve, then consensus-required qc, then
    // pins, then selection gets the remainder — so the component that can be
    // dropped safely (mempool txs, worth fees) yields to the ones that cannot
    // (coinbase and qc, required for validity).
    //
    // We size qc and pins BEFORE selection rather than after, because a budget
    // discovered after the fact is not a budget. The pin figure here is an
    // UPPER BOUND (every configured pin, before the admission gate runs); the
    // gate can only shrink it, so deducting the bound is conservative and can
    // never let the block exceed the cap.
    // DELIBERATE ~9 KB conservative divergence from dashd (audited, kept):
    // dashd's effective ceiling is nBlockMaxSize = MaxBlockSize(2,000,000) -
    // 1000 = 1,999,000 (miner.cpp:212) against a 1000-byte coinbase reserve —
    // its coinbase pays ONE output. OURS pays the whole PPLNS window (dozens
    // to hundreds of miner outputs, kilobytes), so the extra headroom is
    // load-bearing against bad-blk-length on a won block (the block-2517855
    // loss class). Cost: byte-parity with dashd can break ONLY when the
    // mempool backlog fills blocks to within ~9 KB of the cap — set/merkle
    // divergence in the consensus-safe (smaller) direction. Do NOT raise this
    // to 1,999,000 without sizing the REAL coinbase into reserved_bytes.
    constexpr uint32_t MAX_BLOCK_BYTES   = 1'990'000;
    constexpr uint32_t kCoinbaseReserve  = 1'000;      // dashd node/miner.cpp:115
    uint64_t reserved_bytes = kCoinbaseReserve;
    if (qc_commitments != nullptr) {
        for (const auto& c : *qc_commitments)
            reserved_bytes += ::pack(build_qc_tx(w.m_height, c)).get_span().size();
    }
    if (pinned_local_txs != nullptr) {
        for (const auto& t : *pinned_local_txs)
            reserved_bytes += ::pack(t).get_span().size();
    }
    // #143: admitted type-9 unlocks are byte-budgeted like the pins —
    // BEFORE selection gets the remainder (a budget discovered after the
    // fact is not a budget). nullptr/empty (flag OFF / fail-closed) adds 0.
    if (admitted_asset_unlocks != nullptr) {
        for (const auto& t : admitted_asset_unlocks->txs)
            reserved_bytes += ::pack(t).get_span().size();
    }
    // Selection gets what is left. If the required set alone has eaten the
    // budget, selection gets ZERO rather than a negative number wrapping to a
    // huge unsigned cap — the underflow face is the one that would silently
    // restore the old behaviour.
    const uint32_t selection_budget =
        reserved_bytes >= MAX_BLOCK_BYTES
            ? 0u
            : static_cast<uint32_t>(MAX_BLOCK_BYTES - reserved_bytes);
    // ── PER-TYPE SPECIAL-TX ADMISSION MASK ────────────────────────────────
    // dashd's BlockAssembler makes NO ordering distinction for special txs and
    // recomputes the CbTx roots + creditPool by APPLYING the block's own
    // special txs. So the embedded template is a SUPERSET/parity of dashd only
    // when it INCLUDES the special txs dashd would include AND folds their
    // effect into the CbTx. The mask below is that per-type gate:
    //   * types 1-4 (ProReg/ProUpServ/ProUpReg/ProUpRev): admitted only when
    //     the caller armed --embedded-include-mn-special-txs AND the SML fold
    //     input is present (sml != nullptr) — the builder then folds them over
    //     a projected-SML COPY and commits the resulting merkleRootMNList
    //     (sml_special_fold.hpp, dashd BuildNewListFromBlock parity);
    //   * type 8 (AssetLock): admitted only when accrue_pending_asset_locks is
    //     armed — the credit-pool lock term is then derived from the SELECTED
    //     BODY (not the mempool snapshot), matching dashd's
    //     GetCreditPoolDiffForBlock over the block's own txs;
    //   * types 5/6/7/9: never selected. Type-5 is the coinbase; type-6 quorum
    //     commitments are builder-generated (dkg_commitments — a mempool copy
    //     would duplicate the mandatory commitment, exactly as dashd's miner
    //     injects its own); type-9 AssetUnlock is admission-path-only
    //     (admitted_asset_unlocks / credit_pool_idx.hpp, because validity needs
    //     the index follower).
    // PER-TYPE DEGRADE: a missing leg masks ONLY its own type — a stale
    // creditpool seed excludes type-8 while types 1-4 still ride, and a missing
    // SML fold excludes types 1-4 while type-8 still rides. Default (all legs
    // off) => admits() rejects every type!=0, byte-identical to the historical
    // special-tx-free template.
    // Dash Core v24 (DEPLOYMENT_V24 active for this block): the shared-
    // masternode provider types 10-12 ride the same lever and the same fold as
    // types 1-4 (the fold then runs the v24 transitions for all of them), and
    // the selection applies Core v24's type list. MNHF signals (type 7) ride
    // the lever when their checks are wired (mnhf_check.hpp); they change no
    // CbTx root. include_v24_provider_txs=false (operator opt-out) masks types
    // 10-12 and every type 1-4 tx that is not a parsed version 1/2 ProTx
    // alone: version 1/2 ProTx and type 7 are unaffected.
    Mempool::SpecialTxSelectMask special_mask;
    special_mask.allow_all_special = false;                 // never the general path here
    special_mask.allow_mn_types    = include_mn_special_txs && (sml != nullptr);
    special_mask.allow_locks       = accrue_pending_asset_locks;
    special_mask.allow_v24_provider = special_mask.allow_mn_types && v24_active
                                      && include_v24_provider_txs;
    // The opt-out also holds every type 1-4 tx unless its payload parses with
    // ProTx version 1 or 2: version 3 (only valid under v24; shared
    // registrations included) and, failing closed, a payload that does not
    // parse. Set only under v24.
    special_mask.hold_non_legacy_protx = v24_active && !include_v24_provider_txs;
    special_mask.allow_mnhf        = include_mn_special_txs && mnhf_check_env != nullptr;
    special_mask.v24_rules         = v24_active;
    // suppress_mempool_txs: coinbase-only body, total_fees == 0 exactly. The
    // mempool is not even consulted for selection (only, below, for the forgone-
    // fee report), so no partially-warm UTXO view can price anything into this
    // template.
    // next_height threads the G3 coinbase-maturity check into selection: a
    // vin spending a UTXO coinbase younger than 100 confs AT THIS HEIGHT is
    // refused (bad-txns-premature-spend-of-coinbase). Selection is also
    // topological (G1) and sigop-capped (G2) — see mempool.hpp.
    // lock_time_cutoff=mtp_at_tip threads dashd's TestPackageTransactions
    // finality re-check (IsFinalTx at nHeight/MTP(prev), miner.cpp:377) into
    // selection — the reorg-edge closure of the bad-txns-nonfinal
    // N-A-by-invariant row. The IS mining-safety hold (WAIT_FOR_ISLOCK_
    // TIMEOUT) also runs inside selection; its arming is pushed separately
    // (Mempool::set_instantsend_mining_hold + the isdlock feed liveness).
    auto [selected, total_fees] =
        suppress_mempool_txs
            ? std::pair<std::vector<Mempool::SelectedTx>, uint64_t>{{}, 0ull}
            : mempool.get_sorted_txs_with_fees(selection_budget,
                                               special_mask,
                                               /*next_height=*/w.m_height,
                                               /*lock_time_cutoff=*/mtp_at_tip);
    // MN-collateral spend filter (sml_projection.hpp, FINDING-2). The per-type
    // selection mask is NOT sufficient on its own: dashd's verifier removes a
    // masternode from the list when ANY block tx — special or not — spends
    // its collateral outpoint (specialtxman.cpp:457-464, no type guard), and
    // that removal changes the merkleRootMNList the CbTx must commit. A plain
    // type-0 collateral spend selected here would poison EVERY template built
    // while it sits in the mempool (bad-cbtx-mnmerkleroot on a winning share
    // = a silently lost block). No tx is ever mandatory, so EXCLUDING it is
    // consensus-clean — dashd's own miner folds the removal instead, but the
    // exclusion needs no second root computation. Fee follows the tx out of
    // the template so block_value / mn_payment below stay exact. (Kept even
    // when the types-1-4 fold below is armed: a collateral spend has no ProTx
    // effect the fold applies, so excluding it stays the simplest safe route —
    // subsuming it into the fold is a later step, per the frozen design.)
    // An excluded tx takes its in-body descendants with it, fees included:
    // selection is topological (mempool.hpp G1), so a child (or grandchild)
    // of the spend was packed after it and, left behind, would spend an
    // output the block does not create (bad-txns-inputs-missingorspent).
    // The excluded txs are also KEPT (in selection order) so the fold below
    // can compute the root dashd's miner commits when it takes them — a
    // GBT-xcheck LABEL aid only (rpc_data.hpp m_xcheck_collateral_*).
    std::vector<MutableTransaction> excluded_collateral_txs;
    {
        std::set<uint256> excluded;
        size_t kept = 0;
        for (size_t i = 0; i < selected.size(); ++i) {
            uint256 protx;
            const uint256 id = dash::coin::dash_txid(selected[i].tx);
            if (spends_earlier_in_set(selected[i].tx, excluded)) {
                total_fees -= selected[i].fee;
                excluded.insert(id);
                excluded_collateral_txs.push_back(selected[i].tx);
                LOG_WARNING << "[GBT-EMB] excluding tx " << id.GetHex().substr(0, 16)
                            << " from template h=" << (prev_height + 1)
                            << ": it spends an output of an excluded"
                               " collateral-spending tx";
                continue;
            }
            // Dash Core v24: a ProDisTx dissolves a shared masternode by
            // spending its collateral. With the v24 fold armed it stays: the
            // fold checks it (CheckProDisTx) and removes the masternode in the
            // collateral-spend pass, so the committed root carries the removal.
            // Under the v24 provider opt-out allow_v24_provider is false, so
            // selection never hands a ProDisTx to this loop (the mask refuses
            // type 10 and the shared-collateral input), and no exemption is
            // taken.
            const bool v24_dissolve = special_mask.allow_v24_provider
                && tx_is_special_version(selected[i].tx.version)
                && selected[i].tx.type == tx_type::PROVIDER_DISSOLVE;
            if (!v24_dissolve && tx_spends_mn_collateral(mnstates, selected[i].tx, &protx)) {
                total_fees -= selected[i].fee;
                excluded.insert(id);
                excluded_collateral_txs.push_back(selected[i].tx);
                LOG_WARNING << "[GBT-EMB] excluding tx "
                            << id.GetHex().substr(0, 16)
                            << " from template h=" << (prev_height + 1)
                            << ": spends collateral of MN "
                            << protx.GetHex().substr(0, 16)
                            << " (verifier would remove the MN and expect a "
                            << "different merkleRootMNList)";
                continue;
            }
            if (kept != i) selected[kept] = std::move(selected[i]);
            ++kept;
        }
        selected.resize(kept);
    }
    // ── MNHF SIGNALS (type 7, mnhf_check.hpp) ────────────────────────────
    // Dash Core's miner takes every valid signal (CheckMNHFTx in
    // TestPackageTransactions) and skips a second one for a bit already in the
    // block (node/miner.cpp:728-735). Selection admits a signal only with no
    // inputs and no outputs (mempool.hpp), so dropping one moves no fee and
    // orphans nothing; should a signal with an output ever get here, the
    // topology pass right below takes its in-body descendants out. This runs
    // before that pass and before the MN-list fold because a signal commits
    // nothing to the CbTx and no ordering moves it, while a descendant dropped
    // after the fold could be a provider tx the fold already applied.
    if (special_mask.allow_mnhf
        && std::any_of(selected.begin(), selected.end(), [](const Mempool::SelectedTx& s) {
               return s.tx.type == vendor::MNHFTxPayload::SPECIALTX_TYPE;
           })) {
        std::vector<MutableTransaction> body;
        body.reserve(selected.size());
        for (const auto& s : selected) body.push_back(s.tx);
        const auto why = mnhf_select(body, mnhf_check_env, prev_height, mtp_at_tip);
        size_t kept = 0;
        for (size_t i = 0; i < selected.size(); ++i) {
            if (!why[i].empty()) {
                total_fees -= selected[i].fee;
                LOG_WARNING << "[GBT-EMB] excluding MNHF signal "
                            << dash::coin::dash_txid(selected[i].tx).GetHex().substr(0, 16)
                            << " from template h=" << (prev_height + 1) << ": " << why[i];
                continue;
            }
            if (selected[i].tx.type == vendor::MNHFTxPayload::SPECIALTX_TYPE)
                LOG_INFO << "[GBT-EMB] MNHF signal "
                         << dash::coin::dash_txid(selected[i].tx).GetHex().substr(0, 16)
                         << " rides template h=" << (prev_height + 1);
            if (kept != i) selected[kept] = std::move(selected[i]);
            ++kept;
        }
        selected.resize(kept);
    }
    // Topology, defence in depth: whatever a filter above dropped (the
    // collateral filter, the MNHF screen), no selected tx may spend an output
    // of a mempool tx the template does not carry. Every later stage that
    // drops a tx takes its in-body descendants with it (the MN-list fold loop
    // and its degrade branch, service-update ordering), and running here,
    // before the MN-list fold, keeps the committed merkleRootMNList the root
    // of the body actually served. The pre-emit gate re-checks the final body.
    // The txs placed before the mempool range count as served: the type-6
    // commitments, the pins the pin gate admits at this height (judged once
    // here and spliced below from the same verdicts) and the type-9 unlocks.
    std::vector<PinVerdict> pin_verdicts;
    std::set<uint256> placed_before;
    if (qc_commitments != nullptr)
        for (const auto& c : *qc_commitments)
            placed_before.insert(dash::coin::dash_txid(build_qc_tx(w.m_height, c)));
    if (pinned_local_txs != nullptr) {
        pin_verdicts.reserve(pinned_local_txs->size());
        for (const auto& pin : *pinned_local_txs) {
            pin_verdicts.push_back(pin_gate_verdict(pin, mempool, mnstates, w.m_height));
            if (pin_verdicts.back().ok) placed_before.insert(dash::coin::dash_txid(pin));
        }
    }
    if (admitted_asset_unlocks != nullptr)
        for (const auto& t : admitted_asset_unlocks->txs)
            placed_before.insert(dash::coin::dash_txid(t));
    drop_txs_spending_unserved_mempool_parents(selected, total_fees, mempool, prev_height + 1,
                                               placed_before);
    // S2: is each admitted inject in this body? One RIDES / HELD line per
    // inject per height (telemetry only; the body is untouched).
    log_inject_rides(mempool, selected, prev_height + 1, suppress_mempool_txs);
    // ── TYPES 1-4 MN-LIST FOLD (merkleRootMNList parity) ──────────────────
    // When the mask admitted provider special txs (types 1-4), fold their
    // effect over a COPY of the projected SML now, BEFORE body assembly, so
    // (a) a tx the fold cannot apply exactly is DROPPED from `selected` (its
    // fee follows it out, exactly like the collateral filter), and (b) the
    // resulting list's CalcMerkleRoot() is the merkleRootMNList the CbTx below
    // commits — dashd BuildNewListFromBlock + CalcCbTxMerkleRootMNList parity.
    // Never mutates any follower state: the fold runs on a projected COPY. When
    // the mask did not admit types 1-4 (default), this whole block is skipped
    // and the template is byte-identical to before.
    //
    // ── PoSe PASS over the body's REAL type-6 commitments (sml_pose_fold.hpp)
    // dashd's list rebuild runs confirmedHash pass -> DecreaseScores -> vtx in
    // block order (specialtxman.cpp:206-229, :232-453), and every type-6 tx of
    // this body sits directly after the coinbase, ahead of every provider tx.
    // So the PoSe pass is decided ONCE here and applied to each projected
    // copy BEFORE the types 1-4 fold and before the CbTx root: a ProUpServTx
    // later in the same body must see (and revive) a ban this pass applies.
    // Decided on the TIP list — the pass reads only presence, isValid and the
    // entry count, which the confirmation projection never changes. A pass
    // that cannot be decided exactly bans nothing here (the unfolded root is
    // committed, exactly as before this pass existed) and the NodeCoinState
    // viability + pre-emit gates refuse the template — never a guessed ban.
    std::vector<uint256> qc_pose_bans;
    if (sml != nullptr && qc_commitments != nullptr && !qc_commitments->empty()) {
        static const QcMembersFn kNoMemberSource;
        const QcPoseDecision pose = decide_qc_pose(
            *sml, *qc_commitments,
            qc_pose_members != nullptr ? *qc_pose_members : kNoMemberSource,
            qc_pose_oracle, prev_height, prev_hash);
        if (!pose.ok()) {
            LOG_WARNING << "[GBT-EMB] PoSe pass UNDECIDABLE at h="
                        << (prev_height + 1) << ": qc[" << pose.qc_index
                        << "] type=" << static_cast<int>(pose.llmq_type)
                        << " qi=" << pose.quorum_index
                        << " stage=" << qc_pose_stage_name(pose.stage)
                        << " — committed merkleRootMNList carries no PoSe ban"
                        << " (emit gate refuses this template)";
        } else {
            qc_pose_bans = pose.bans;
            if (!qc_pose_bans.empty())
                LOG_INFO << "[GBT-EMB] PoSe pass h=" << (prev_height + 1)
                         << " punished=" << pose.punished
                         << " banned=" << qc_pose_bans.size()
                         << " — committing the post-ban merkleRootMNList";
        }
    }
    std::optional<vendor::CSimplifiedMNList> mn_folded_sml;
    if (special_mask.allow_mn_types && sml != nullptr) {
        // Dash Core's miner never puts a ProUpServTx after a key change of
        // its masternode in one block (service_update_order.hpp): it pulls
        // the update in front, or leaves it out. Before the fold, so the
        // root is the root of the order served.
        order_template_service_updates(selected, total_fees, mnstates, prev_height + 1);
        auto proj_for_fold = project_sml_confirmations(
            *sml, prev_height, prev_hash, mnstates, mn_min_confirmations);
        // dashd order: the type-6 PoSe pass precedes the provider txs.
        apply_qc_pose_bans(proj_for_fold.sml, qc_pose_bans);
        if (proj_for_fold.ok) {
            // The SAME context the emit gate folds with (B10 parity).
            const MnFoldContext fold_ctx =
                make_template_fold_context(mnstates, mempool, protx_sig_verifier,
                                           protx_check_env, w.m_height, v24_active);
            // Fold, drop what it refused (fee follows the tx out), and repeat
            // while a drop also takes an in-body DESCENDANT with it: a child of
            // a dropped tx would spend an output the block no longer creates
            // (bad-txns-inputs-missingorspent), and a dropped child that the
            // fold had applied changes the list, so the body is re-folded.
            // Every pass removes at least one tx, so this terminates.
            CollateralOwnerIndex fold_owners;   // filled only for the xcheck aid
            for (;;) {
                std::vector<MutableTransaction> body_for_fold;
                body_for_fold.reserve(selected.size());
                for (const auto& s : selected) body_for_fold.push_back(s.tx);
                auto fold = fold_mn_special_txs(
                    proj_for_fold.sml, body_for_fold,
                    [](const MutableTransaction& t) {
                        return dash::coin::dash_txid(t);
                    },
                    fold_ctx, want_xcheck_aid ? &fold_owners : nullptr);
                bool dropped_descendant = false;
                if (!fold.refused_ids.empty()) {
                    std::map<uint256, std::string> why;
                    for (size_t k = 0; k < fold.refused_ids.size(); ++k)
                        why.emplace(fold.refused_ids[k], fold.refused_reasons[k]);
                    std::set<uint256> drop(fold.refused_ids.begin(),
                                           fold.refused_ids.end());
                    size_t kept = 0;
                    for (size_t i = 0; i < selected.size(); ++i) {
                        const uint256 id = dash::coin::dash_txid(selected[i].tx);
                        bool child_of_dropped = false;
                        for (const auto& in : selected[i].tx.vin)
                            if (drop.count(in.prevout.hash)) { child_of_dropped = true; break; }
                        if (drop.count(id) || child_of_dropped) {
                            total_fees -= selected[i].fee;
                            if (!drop.count(id)) {
                                drop.insert(id);
                                dropped_descendant = true;
                                LOG_WARNING << "[GBT-EMB] excluding tx "
                                            << id.GetHex().substr(0, 16)
                                            << " from template h=" << (prev_height + 1)
                                            << ": it spends an output of an excluded"
                                               " provider special tx";
                            } else {
                                LOG_WARNING << "[GBT-EMB] excluding provider special tx "
                                            << id.GetHex().substr(0, 16)
                                            << " from template h=" << (prev_height + 1)
                                            << ": MN-list fold refused it ("
                                            << why[id] << ")";
                            }
                            continue;
                        }
                        if (kept != i) selected[kept] = std::move(selected[i]);
                        ++kept;
                    }
                    selected.resize(kept);
                }
                if (dropped_descendant) continue;   // re-fold the reduced body
                // A refused tx never mutated the list and its inputs were not
                // counted as spends, so this fold IS the fold of the body that
                // remains.
                mn_folded_sml = std::move(fold.sml);
                // GBT-xcheck LABEL aid (never served): this committed fold's
                // list and the collateral index the fold resolved for it, for
                // a spend only dashd's template carries
                // (gbt_xcheck_dashd_only_collateral.hpp).
                if (want_xcheck_aid) {
                    auto aid = std::make_shared<XcheckCollateralAid>();
                    aid->folded = *mn_folded_sml;
                    aid->owners = std::move(fold_owners);
                    w.m_xcheck_collateral_aid = std::move(aid);
                }
                if (fold.applied > 0 || fold.collateral_removed > 0)
                    LOG_INFO << "[GBT-EMB] types 1-4 MN-list fold h="
                             << (prev_height + 1) << " applied=" << fold.applied
                             << " refused=" << fold.refused
                             << " replaced=" << fold.replaced
                             << " collateral_removed=" << fold.collateral_removed
                             << " — committing folded merkleRootMNList";
                // GBT-xcheck LABEL aid (never served): the root dashd's miner
                // commits when it ALSO takes the collateral spends excluded
                // above. The SAME fold (same projected list, same context, the
                // body as just folded) with those txs appended: its collateral
                // loop removes their MNs exactly as FinishListForBlock does. Set
                // only when that fold refuses nothing the committed fold did not
                // (a type-0 spend is never refused), so the alternative root
                // differs from the committed one by the removals alone.
                if (!excluded_collateral_txs.empty()) {
                    std::vector<MutableTransaction> body_ext = body_for_fold;
                    body_ext.insert(body_ext.end(), excluded_collateral_txs.begin(),
                                    excluded_collateral_txs.end());
                    const auto ext = fold_mn_special_txs(
                        proj_for_fold.sml, body_ext,
                        [](const MutableTransaction& t) {
                            return dash::coin::dash_txid(t);
                        },
                        fold_ctx);
                    if (ext.refused == fold.refused) {
                        w.m_xcheck_collateral_alt_mnroot = ext.sml.CalcMerkleRoot();
                        for (const auto& t : excluded_collateral_txs)
                            w.m_xcheck_collateral_excluded_txids.push_back(
                                dash::coin::dash_txid(t));
                        LOG_INFO << "[GBT-EMB] xcheck aid h=" << (prev_height + 1)
                                 << ": " << excluded_collateral_txs.size()
                                 << " excluded collateral-spend tx(s) => alternative"
                                    " merkleRootMNList "
                                 << w.m_xcheck_collateral_alt_mnroot.GetHex()
                                 << " (label only, never served)";
                    }
                }
                break;
            }
        } else {
            // Projection unavailable ⇒ degrade leg (b): mask the provider
            // types (1-4, and 10-12 under v24) out by dropping them from the
            // body, with every in-body descendant (a child would spend an
            // output the block no longer creates). The credit-pool / type-8
            // leg is independent and unaffected. Fail-closed and loud.
            size_t kept = 0;
            unsigned dropped = 0;
            std::set<uint256> gone;
            for (size_t i = 0; i < selected.size(); ++i) {
                const uint16_t t = selected[i].tx.type;
                bool child_of_dropped = false;
                for (const auto& in : selected[i].tx.vin)
                    if (gone.count(in.prevout.hash)) { child_of_dropped = true; break; }
                if ((t >= 1 && t <= 4) || tx_type_is_v24_provider(t) || child_of_dropped) {
                    total_fees -= selected[i].fee;
                    gone.insert(dash::coin::dash_txid(selected[i].tx));
                    ++dropped;
                    continue;
                }
                if (kept != i) selected[kept] = std::move(selected[i]);
                ++kept;
            }
            selected.resize(kept);
            if (dropped > 0)
                LOG_WARNING << "[GBT-EMB] SML projection unavailable at h="
                            << (prev_height + 1) << " — masked " << dropped
                            << " provider special tx(s) out of the template";
        }
    }
    // #143: the admitted unlocks' payload fees are ordinary miner fees (dashd
    // GetAssetUnlockFee, assetlocktx.cpp:200-212 — the fee reaches the miner
    // through the coinbase). Folded into total_fees BEFORE block_value below,
    // so every downstream value (block_value, mn_payment) is exact through
    // the EXISTING formulas — no new branch in the split math.
    if (admitted_asset_unlocks != nullptr)
        total_fees += static_cast<uint64_t>(admitted_asset_unlocks->total_payload_fees);
    // ── CANDIDATE-SET RECORDING (observe-without-arming) ────────────────
    // When the body is deliberately coinbase-only, run the SAME selection the
    // serving path would run and record only its identities and fees. Nothing
    // here can reach the served template: `selected` and `total_fees` above
    // are untouched, so the coinbase value, the tx vectors and the merkle are
    // byte-identical to a build with this block deleted.
    //
    // The property the original comment asserts — "no partially-warm UTXO view
    // can price anything into this template" — is preserved exactly: a
    // candidate priced from a partial UTXO view lands in m_txset_candidates,
    // which no consensus path reads.
    if (suppress_mempool_txs) {
        auto [cand, cand_fees] =
            // Same budget as the served path. Reporting the forgone set
            // against the FULL cap would overstate it — we could not have
            // served more than selection_budget even with serving enabled.
            mempool.get_sorted_txs_with_fees(selection_budget,
                                             // coverage measurement only: keep
                                             // the conservative special-tx-free
                                             // baseline (admits nothing != type 0)
                                             Mempool::SpecialTxSelectMask{/*exclude_special=*/true},
                                             /*next_height=*/w.m_height,
                                             /*lock_time_cutoff=*/mtp_at_tip);
        (void)cand_fees;
        w.m_txset_candidates.reserve(cand.size());
        w.m_txset_candidate_fees.reserve(cand.size());
        w.m_txset_candidate_data_hex.reserve(cand.size());
        w.m_mempool_probe_depends_in_set.reserve(cand.size());
        // In-set parents, accumulated in SELECTION order: selection is
        // topological (mempool.hpp G1), so a parent that rides this template
        // has already been pushed when its child is considered.
        std::set<uint256> candidate_ids;
        std::set<uint256> candidate_excluded;
        for (const auto& c : cand) {
            // The SAME MN-collateral exclusion the served path applies, in-body
            // descendants included: a candidate set that included them would
            // overstate what we could actually have served and make the
            // coverage gate too generous.
            uint256 protx;
            const uint256 cid = dash::coin::dash_txid(c.tx);
            if (spends_earlier_in_set(c.tx, candidate_excluded)
                || tx_spends_mn_collateral(mnstates, c.tx, &protx)) {
                candidate_excluded.insert(cid);
                continue;
            }
            w.m_mempool_probe_depends_in_set.push_back(
                spends_earlier_in_set(c.tx, candidate_ids) ? 1u : 0u);
            w.m_txset_candidates.push_back(cid);
            w.m_txset_candidate_fees.push_back(c.fee);
            // Wire hex for the MEMPOOL VALIDITY GATE's testmempoolaccept
            // probe. Still NEVER served: this vector is not m_tx_data_hex, no
            // consensus path reads it, and the coinbase value and merkle are
            // byte-identical to a build with this line deleted.
            w.m_txset_candidate_data_hex.push_back(embedded_tx_hex(c.tx));
            candidate_ids.insert(cid);
        }
    }

    int64_t block_value      = reward + static_cast<int64_t>(total_fees);
    int64_t platform_reward  = compute_dash_platform_reward_post_v20_mn_rr(
        w.m_height, mn_rr_height);
    int64_t mn_payment       = compute_dash_mn_payment_post_v20(block_value) - platform_reward;

    w.m_coinbase_value  = static_cast<uint64_t>(block_value);
    w.m_payment_amount  = static_cast<uint64_t>(mn_payment);

    // Selected txs — populate the wire-form fields the existing
    // coinbase_builder.hpp expects.
    w.m_txs.reserve(selected.size()
                    + (qc_commitments ? qc_commitments->size() : 0));
    w.m_tx_hashes.reserve(w.m_txs.capacity());
    w.m_tx_fees.reserve(w.m_txs.capacity());
    w.m_tx_data_hex.reserve(w.m_txs.capacity());
    // Wire-form hex of one tx (the submit-time block body source). The
    // embedded arm previously left m_tx_data_hex EMPTY (only the dashd-GBT
    // parser filled it), so a won embedded block's body could omit txs whose
    // ids were already folded into the job merkle — fill it here for every
    // template tx (E1; additive, the dashd fallback path is untouched).
    auto tx_hex = [](const MutableTransaction& mtx) {
        return embedded_tx_hex(mtx);
    };
    // E1: mandatory type-6 quorum-commitment txs FIRST — dashd's miner
    // places them immediately after the coinbase, before mempool txs
    // (node/miner.cpp CreateNewBlock), and the daemonless template mirrors
    // that for byte parity. Zero fee, zero in/out; consensus-checked via
    // the NodeCoinState emit gate against the same deterministic plan.
    //
    // PoSe punishment on REAL commitments (the #1083 landmine): dashd's
    // verifier PoSe-punishes every !validMembers[i] quorum member when a
    // NON-NULL commitment is in the block (specialtxman.cpp:159-174
    // HandleQuorumCommitment -> PoSePunish(CalcPenalty(66))), and a penalty
    // that crosses the ban threshold flips that MN's isValid IN THE SAME
    // BLOCK's MN list — changing the merkleRootMNList THIS coinbase commits.
    // That pass is folded above (qc_pose_bans, sml_pose_fold.hpp) in dashd's
    // order; whatever it cannot decide exactly is refused by the
    // NodeCoinState gates. Null commitments are exempt (specialtxman.cpp:432
    // IsNull() guard). Moving these txs after any provider tx would break
    // the fold order — keep them directly after the coinbase.
    if (qc_commitments != nullptr) {
        for (const auto& c : *qc_commitments) {
            MutableTransaction qtx = build_qc_tx(w.m_height, c);
            w.m_txs.emplace_back(qtx);
            w.m_tx_hashes.push_back(dash::coin::dash_txid(qtx));
            w.m_tx_fees.push_back(0);
            w.m_tx_data_hex.push_back(tx_hex(qtx));
        }
    }
    // ── PINNED LOCAL TX — after the consensus-required type-6 set, before
    // mempool selection. Gate re-checked on EVERY build: inputs unspent,
    // coinbase-mature at THIS height, fee exactly zero. Exclusion is the
    // only failure mode (see the parameter note); the MN-collateral filter
    // applies here too — a pinned tx spending a collateral would poison the
    // committed merkleRootMNList exactly like a selected one.
    if (pinned_local_txs != nullptr && !pinned_local_txs->empty())
        splice_verdicted_pins(w, *pinned_local_txs, pin_verdicts, "GBT-EMB",
                              /*enforce_block_budget=*/false);
    // ── #143 VERIFIED TYPE-9 UNLOCKS — after the consensus-required type-6
    // set and the pins, BEFORE the mempool-sourced range below (they are not
    // testmempoolaccept-probe material: special txs with no vin). Every tx
    // here already passed the follower's full fail-closed predicate; this
    // site only PLACES them. nullptr/empty = today's template, byte-identical.
    if (admitted_asset_unlocks != nullptr) {
        for (const auto& utx : admitted_asset_unlocks->txs) {
            w.m_txs.emplace_back(utx);
            w.m_tx_hashes.push_back(dash::coin::dash_txid(utx));
            // The unlock's miner fee is carried in its payload, not derivable
            // from vin (it has none) — record it so per-tx fee accounting sums
            // to the total_fees fold above.
            vendor::CAssetUnlockPayload upl;
            const uint64_t ufee =
                vendor::parse_assetunlock_payload(utx.extra_payload, upl)
                    ? upl.fee : 0;
            w.m_tx_fees.push_back(ufee);
            w.m_tx_data_hex.push_back(tx_hex(utx));
        }
        if (!admitted_asset_unlocks->txs.empty()) {
            LOG_INFO << "[GBT-EMB] #143 type-9 unlocks in template h="
                     << w.m_height << ": " << admitted_asset_unlocks->txs.size()
                     << " tx, gross_unlocked="
                     << admitted_asset_unlocks->gross_unlocked
                     << " payload_fees="
                     << admitted_asset_unlocks->total_payload_fees;
        }
    }
    uint64_t selected_bytes = 0;  // wire bytes packed into this template (underfill guard)
    // ── THE MEMPOOL-SOURCED RANGE (validity-gate probe set) ─────────────
    // Everything appended from here on is mempool-sourced; the type-6
    // commitments and the pinned local txs are already in. Recorded as a
    // RANGE so the gate probes exactly these and does not have to guess which
    // entries relay policy is entitled to refuse.
    w.m_mempool_tx_first_index = static_cast<uint32_t>(w.m_txs.size());
    std::set<uint256> selected_ids;
    for (auto& s : selected) {
        selected_bytes += s.base_size;
        const uint256 sid = dash::coin::dash_txid(s.tx);
        w.m_mempool_probe_depends_in_set.push_back(
            spends_earlier_in_set(s.tx, selected_ids) ? 1u : 0u);
        selected_ids.insert(sid);
        w.m_txs.emplace_back(s.tx);
        w.m_tx_hashes.push_back(sid);
        w.m_tx_fees.push_back(s.fee);
        w.m_tx_data_hex.push_back(tx_hex(s.tx));
    }
    w.m_mempool_tx_count = static_cast<uint32_t>(selected.size());

    // -- INTERNAL-CONSISTENCY STAMP for the serve-time tx-serve referee ----
    // armed iff the mempool-serving path actually ran (--embedded-serve-
    // mempool-txs ON and the UTXO lane mature). suppress_mempool_txs already
    // encodes exactly that inverse (node_coin_state.hpp make_embedded_work_
    // inputs). When suppressed the body is coinbase-only, the referee stays
    // dormant, and this template is byte-identical to before this line.
    //
    // all_mempool_fee_fold_proven: EVERY entry `selected` returned above came
    // through the selector's exclusion-discipline -- get_sorted_txs_with_fees
    // takes only fee_fold_proven entries (mempool.hpp: `if(!e.fee_fold_proven)
    // continue;`), so every tx in the mempool-sourced range has each vin
    // present-and-unspent in our UTXO view with in_sum>=out_sum. Recording the
    // guarantee (rather than trusting the call site) lets the referee fail-
    // close if a future selection path ever admits an unproven tx.
    w.m_tx_serve_stamp.armed = !suppress_mempool_txs;
    w.m_tx_serve_stamp.all_mempool_fee_fold_proven = true;

    // ── Underfill guard ─────────────────────────────────────────────
    // Do not silently treat a near-empty DASH template as healthy when the
    // DASH mempool held fee-paying backlog that should have filled it. We
    // cannot fabricate transactions, so surface loudly (WARNING) for
    // contabo-prod-watch / the operator rather than shipping a false-empty
    // block as normal. Genuinely empty mempools never trip. Mirrors the
    // LTC/DOGE TemplateBuilder guard; additive only — masternode payment /
    // CbTx / superblock projection below is untouched either way.
    if (!suppress_mempool_txs) {
        const uint64_t mempool_bytes = static_cast<uint64_t>(mempool.byte_size());
        const uint64_t mempool_fees  = mempool.total_known_fees();
        const bool tripped = underfill_guard_trips(selected_bytes,
                                                   mempool_bytes,
                                                   mempool_fees);
        if (underfill_tripped) *underfill_tripped = tripped;
        if (tripped) {
            LOG_WARNING << "[GBT-EMB] UNDERFILL: selected "
                        << selected.size() << " tx / " << selected_bytes
                        << "B into template while mempool holds " << mempool.size()
                        << " tx / " << mempool_bytes << "B (" << mempool_fees
                        << " sat fees) — near-empty block on a non-empty "
                        << "mempool; template-fill regression, gates cutover.";
        }
    } else {
        // ── NAME THE STATE ───────────────────────────────────────────────────
        // The underfill guard is DELIBERATELY not consulted here: it exists to
        // catch an UNEXPLAINED near-empty template, and this one is explained.
        // Letting it fire would train operators to ignore the one line that is
        // supposed to mean "template-fill regression".
        //
        // Instead the mode says its own name, on the template itself and in the
        // log, with the price attached. A soak greps this to answer both "how
        // long did the node run coinbase-only" and "what did that cost".
        const uint64_t mempool_fees = mempool.total_known_fees();
        w.m_txset_empty_cause  = txset_empty_cause;
        w.m_txset_forgone_fees = mempool_fees;
        if (underfill_tripped) *underfill_tripped = false;
        LOG_INFO << "[GBT-EMB] arm=EMBEDDED txset=empty"
                 << " cause=" << txset_empty_cause
                 << " h=" << w.m_height
                 << " mempool_tx=" << mempool.size()
                 << " forgone_fees<=" << mempool_fees
                 << " sat (coinbase-only body: subsidy exact, no fee to"
                    " overstate; a valid block beats no block)";
    }

    // MN payee → packed_payment(s). dashcore GBT returns "payee" as a
    // base58 address. We use script_to_address() to produce the same
    // wire form for standard P2PKH/P2SH scripts. Unrecognized script
    // types fall back to the c2pool "!hex" raw-script convention from
    // share_check.hpp::decode_payee_script — preserves bytes for
    // share_check verification while keeping the GBT API clean.
    auto script_to_payee_token = [&](const std::vector<unsigned char>& script) {
        // Dash mainnet has no bech32 (P2WPKH/P2WSH inactive); pass
        // empty hrp so script_to_address() falls through cleanly.
        std::string addr = ::core::script_to_address(
            script, /*bech32_hrp=*/"",
            address_version, address_p2sh_version);
        if (!addr.empty()) return addr;
        // Non-standard script: fall back to !hex.
        std::string hex_script;
        hex_script.reserve(script.size() * 2 + 1);
        hex_script.push_back('!');
        static const char* digits = "0123456789abcdef";
        for (uint8_t b : script) {
            hex_script.push_back(digits[(b >> 4) & 0xF]);
            hex_script.push_back(digits[b & 0xF]);
        }
        return hex_script;
    };
    // dashd masternode/payments.cpp CMNPaymentsProcessor::GetBlockTxOuts,
    // through the verbatim Core v24.0.0 port (vendor/masternode_payments.hpp
    // GetBlockTxOutsForPayee): the platform credit-pool burn (DIP-0027)
    // OP_RETURN FIRST in the EvoReward era, then the scheduled payee's owner
    // payouts -- a v3 payout list, a shared masternode's share split, or
    // scriptPayout below v3 -- then the operator output (incident
    // h=2516595: the operator share is dashd's own truncation; do NOT "fix"
    // the rounding). Each output only when > 0, one packed payment each,
    // never merged: from v24 every expected output consumes a distinct
    // coinbase output. Payee SELECTION is the projection's (GetMNPayee is
    // unchanged in v24). For a v1/v2 payee this is byte for byte the
    // burn/owner/operator list emitted before v24.
    {
        std::optional<vendor::payments::DmnPayee> dmn_payee;
        if (auto expected = mnstates.find_expected_payee()) {
            auto it = mnstates.entries().find(*expected);
            if (it != mnstates.entries().end())
                dmn_payee = vendor::payments::dmn_payee_of(it->second);
        }
        std::vector<vendor::payments::CTxOut> vout;
        vendor::payments::GetBlockTxOutsForPayee(
            dmn_payee ? &*dmn_payee : nullptr,
            /*masternodeReward=*/mn_payment + platform_reward,   // GetMasternodePayment(h, subsidy + fees)
            /*platformReward=*/platform_reward,                   // PlatformShare(GetMasternodePayment(h, subsidy))
            /*evo_reward_era=*/platform_reward > 0,
            vout);
        for (const auto& out : vout) {
            if (out.nValue <= 0) continue;
            PackedPayment pp;
            pp.payee  = script_to_payee_token(out.scriptPubKey);   // OP_RETURN -> "!6a"
            pp.amount = static_cast<uint64_t>(out.nValue);
            w.m_packed_payments.push_back(std::move(pp));
        }
    }

    // ── Daemonless superblock (governance treasury) outputs (E-SUPERBLOCK) ──
    // At a FUNDED superblock height dashd's coinbase pays the governance-
    // determined treasury payees IN ADDITION to the masternode payment +
    // platform burn, and augments coinbasevalue by their total. We mirror that:
    // append each (script, amount) as a packed payment (via script_to_address
    // for standard scripts, "!hex" fallback for non-standard — same convention
    // as the MN payee above) and add the total to m_coinbase_value. The payee
    // vector is the winning trigger's schedule, already budget-validated by
    // superblock.hpp::get_superblock_payments. When nullptr/empty this is a
    // normal block (unfunded superblock or non-superblock height) — no-op.
    if (superblock_payments != nullptr && !superblock_payments->empty()) {
        int64_t superblock_total = 0;
        for (const auto& sp : *superblock_payments) {
            std::string addr = ::core::script_to_address(
                sp.script, /*bech32_hrp=*/"", address_version, address_p2sh_version);
            PackedPayment pp;
            if (!addr.empty()) {
                pp.payee = std::move(addr);
            } else {
                std::string hex_script;
                hex_script.reserve(sp.script.size() * 2);
                static const char* digits = "0123456789abcdef";
                for (uint8_t b : sp.script) {
                    hex_script.push_back(digits[(b >> 4) & 0xF]);
                    hex_script.push_back(digits[b & 0xF]);
                }
                pp.payee = "!" + hex_script;
            }
            pp.amount = static_cast<uint64_t>(sp.amount);
            w.m_superblock_payments.push_back(pp);
            w.m_packed_payments.push_back(std::move(pp));
            superblock_total += sp.amount;
        }
        // dashd augments coinbasevalue by the superblock total (the accrued
        // treasury slice released this block).
        w.m_coinbase_value += static_cast<uint64_t>(superblock_total);
        // Referee reconstructs m_coinbase_value from subsidy + Sum(fees) +
        // this treasury slice; 0 on every non-superblock height.
        w.m_tx_serve_stamp.superblock_total =
            static_cast<uint64_t>(superblock_total);
    }

    // E2d: fold the DIP-0004 type-5 CCbTx extra_payload so the block is
    // consensus-valid. Minimal cut -- version/height/merkleRootMNList/
    // merkleRootQuorums (+ bestCL when known); the v3+ asset-lock/DIP-0027
    // credit-pool state machine is still deferred and seeded from
    // last_observed_credit_pool. When the SML/quorum inputs are not
    // supplied (legacy callers) fall back to an empty payload.
    if (sml != nullptr && qmgr != nullptr) {
        // H-4 creditPool accrual. dashd commits, for block N, the credit-pool
        // balance AFTER block N's activity (evo/creditpool.cpp DiffFromBlock):
        //   creditPoolBalance(N) = creditPoolBalance(N-1)
        //                          + platformReward(N)              (locked this block)
        //                          + Σ assetLocks(N) − Σ assetUnlocks(N)
        // last_observed_credit_pool is creditPoolBalance(N-1) (the freshness gate
        // guarantees the SML/CCbTx seed is current at the tip we build on). When
        // no special txs ride the body (the default posture) the asset-lock and
        // asset-unlock terms are exactly zero and the accrual reduces to the
        // platform-reward burn locked this block — verified byte-exact against a
        // real testnet dashd getblocktemplate (creditPoolBalance stepped by
        // exactly 66966830 duff each block, test_dash_embedded_cbtx_byte_parity).
        //
        // THE STRUCTURAL CHOICE (frozen design creditpool_accounting): the lock
        // term is derived from the SELECTED BODY, not the mempool snapshot —
        // exactly dashd's GetCreditPoolDiffForBlock(*pblock,...), which folds
        // ProcessLockUnlockTransaction over the block's OWN txs. A type-8 lock
        // that was pending but did NOT win selection (budget / ancestor / IS
        // hold) therefore accrues ZERO here, so a won block cannot commit a
        // creditPoolBalance the validator's re-derivation from the served body
        // would reject (bad-cbtx-assetlocked-amount). We fold ONLY the type-8
        // locks actually in `selected`, with the SAME first-OP_RETURN
        // arithmetic (asset_lock_fold.hpp), each re-validated by
        // check_asset_lock_tx so only would-be-valid block members count. When
        // selection admitted no type-8 (mask leg off, or none pending), the
        // fold is empty and the accrual is byte-identical to the platform-reward
        // term. The emit gate (node_coin_state.hpp embedded_template_emit_ok)
        // re-derives this SAME term over the SAME served body, so a fresh build
        // cannot trip emit-creditpool-value-drift.
        int64_t asset_lock_accrual = 0;
        {
            std::vector<MutableTransaction> body_locks;
            for (const auto& s : selected)
                if (s.tx.type == vendor::CAssetLockPayload::SPECIALTX_TYPE)
                    body_locks.push_back(s.tx);
            const AssetLockFold f = pending_asset_lock_fold(body_locks);
            asset_lock_accrual = f.accrued;
            if (f.count > 0 || f.rejected > 0) {
                LOG_INFO << "[GBT-EMB] asset-lock accrual (from SELECTED body) h="
                         << (prev_height + 1) << " folded=" << f.count
                         << " rejected=" << f.rejected
                         << " accrual=" << asset_lock_accrual
                         << " duff (creditPoolBalance INCLUDES the type-8 locks that"
                            " ride THIS body — dashd GetCreditPoolDiffForBlock parity)";
            }
        }
        // #143: the admitted unlocks' GROSS amount (Σ vout + fee) LEAVES the
        // pool — dashd's sessionUnlocked term in GetTotalLocked
        // (creditpool.h:98-100). The validator re-derives this from the
        // block's OWN type-9 txs (which ride this template's body above), so
        // committing the deduction is what MAKES the block valid; nullptr /
        // empty deducts 0 and the accrual is byte-identical to today.
        const int64_t asset_unlock_deduction =
            admitted_asset_unlocks != nullptr
                ? admitted_asset_unlocks->gross_unlocked : 0;
        const int64_t accrued_credit_pool =
            last_observed_credit_pool + platform_reward + asset_lock_accrual
            - asset_unlock_deduction;
        // confirmedHash rollover (sml_projection.hpp, FINDING-1): the tip SML
        // is the verifier's PREV list, not the list for the block being
        // templated — dashd's rebuild starts with a purely height-driven
        // confirmation pass (specialtxman.cpp:206-215) that flips a
        // registered MN's confirmedHash at the crossing height with NO tx
        // causing it. Commit the PROJECTED root, not the tip root. When the
        // projection is unprojectable (a null-confirmedHash entry with no
        // known registration height) the root below may be stale; the
        // NodeCoinState viability + pre-emit gates fail closed on exactly
        // that condition ("mn-confirm-rollover-pending"), so this build can
        // never be SERVED — the warning is for callers outside that gate.
        auto proj = project_sml_confirmations(
            *sml, prev_height, prev_hash, mnstates, mn_min_confirmations);
        if (!proj.ok) {
            LOG_WARNING << "[GBT-EMB] confirmedHash rollover UNPROJECTABLE at h="
                        << (prev_height + 1) << ": SML entry "
                        << proj.unprojectable_protx.GetHex().substr(0, 16)
                        << " has null confirmedHash but no known registration "
                        << "height — committed merkleRootMNList may be stale "
                        << "(emit gate refuses this template)";
        } else if (proj.confirmed > 0) {
            LOG_INFO << "[GBT-EMB] confirmedHash rollover: " << proj.confirmed
                     << " MN(s) cross nMasternodeMinimumConfirmations at h="
                     << (prev_height + 1)
                     << " — committing projected merkleRootMNList";
        }
        // The type-6 PoSe pass (decided above, before the types 1-4 fold):
        // a proven ban flips that leaf's isValid in the list this block
        // commits (PoSePunish -> BanIfNotBanned, deterministicmns.cpp:319-321).
        // Empty (no real commitment / no punishment crosses max / undecidable)
        // => the projection is untouched.
        apply_qc_pose_bans(proj.sml, qc_pose_bans);
        // merkleRootMNList source: the types-1-4 fold above (when armed and the
        // projection was available) has already applied the PoSe bans and the
        // body's provider special txs to a projected COPY — commit THAT list's
        // root so the CbTx matches the list the block's own txs produce (dashd
        // BuildNewListFromBlock). Otherwise commit the projected root.
        const vendor::CSimplifiedMNList& cbtx_sml =
            mn_folded_sml.has_value() ? *mn_folded_sml : proj.sml;
        // Dash Core v24 CalcCbTxMerkleRootAssetUnlocks over the body this
        // template carries (null until a stable-txid unlock rides it, which
        // selection does not admit today).
        const uint256 asset_unlock_root = compute_merkle_root_asset_unlocks(w.m_txs);
        vendor::CCbTx cb = build_embedded_cbtx(
            prev_height, cbtx_sml, *qmgr, best_cl_height, best_cl_sig,
            accrued_credit_pool, quorum_root_override,
            v24_active, asset_unlock_root);
        w.m_coinbase_payload = encode_cbtx(cb);
    } else {
        w.m_coinbase_payload.clear();
    }

    return w;
}

/// Cross-check a built WorkData against dashd's GBT response (when
/// available). Compares the fields we currently produce. Logs as
/// [GBT-XCHECK] match / [GBT-XCHECK] MISMATCH. Returns true on full
/// match of the compared fields.
inline bool gbt_xcheck(const DashWorkData& embedded,
                       const DashWorkData& rpc)
{
    bool ok = true;
    auto report = [&](const char* field, const auto& a, const auto& b) {
        if (a != b) {
            ok = false;
            LOG_WARNING << "[GBT-XCHECK] field " << field
                        << " differs: embedded=" << a
                        << " rpc=" << b;
        }
    };
    report("height",          embedded.m_height,         rpc.m_height);
    report("coinbase_value",  embedded.m_coinbase_value, rpc.m_coinbase_value);
    report("payment_amount",  embedded.m_payment_amount, rpc.m_payment_amount);
    report("bits",            embedded.m_bits,           rpc.m_bits);
    report("mintime",         embedded.m_mintime,        rpc.m_mintime);
    // Step 10: version. We always emit 0x20000000 (BIP9 default,
    // top-bit set, no signaling). On Dash mainnet steady-state this
    // matches because V19/V20/MN_RR all activated long ago. A
    // mismatch flags either (a) testnet/devnet with an active BIP9
    // deployment we don't model, or (b) a new mainnet softfork
    // window we need to wire up.
    report("version",         embedded.m_version,        rpc.m_version);
    report("previous_block",
        embedded.m_previous_block.GetHex(),
        rpc.m_previous_block.GetHex());
    if (embedded.m_packed_payments.size() != rpc.m_packed_payments.size()) {
        ok = false;
        LOG_WARNING << "[GBT-XCHECK] packed_payments size differs: "
                    << "embedded=" << embedded.m_packed_payments.size()
                    << " rpc=" << rpc.m_packed_payments.size();
    } else {
        for (size_t i = 0; i < embedded.m_packed_payments.size(); ++i) {
            // Step 12: both sides emit base58 for standard P2PKH/P2SH
            // scripts now, so payee compares strictly. Non-standard
            // scripts still fall back to "!hex" on our side; if dashd
            // also returns the script-hex form for the same input,
            // strings still match. Mismatches on the payee field now
            // surface real wire-form drift.
            if (embedded.m_packed_payments[i].amount
                != rpc.m_packed_payments[i].amount) {
                ok = false;
                LOG_WARNING << "[GBT-XCHECK] payment[" << i << "].amount "
                            << "embedded=" << embedded.m_packed_payments[i].amount
                            << " rpc=" << rpc.m_packed_payments[i].amount;
            }
            if (embedded.m_packed_payments[i].payee
                != rpc.m_packed_payments[i].payee) {
                ok = false;
                LOG_WARNING << "[GBT-XCHECK] payment[" << i << "].payee "
                            << "embedded=" << embedded.m_packed_payments[i].payee.substr(0, 40)
                            << " rpc=" << rpc.m_packed_payments[i].payee.substr(0, 40);
            }
        }
    }
    if (ok) {
        LOG_INFO << "[GBT-XCHECK] match h=" << embedded.m_height
                 << " coinbase_value=" << embedded.m_coinbase_value
                 << " mn_payment=" << embedded.m_payment_amount
                 << " mempool_txs=" << embedded.m_txs.size();
    }
    return ok;
}

/// Phase C-TEMPLATE step 6/7: build a CCbTx struct (extra_payload
/// of the coinbase tx) from local SML + QuorumManager state.
///
/// We populate the fields we can compute now:
///   - nVersion = VERSION_CLSIG_AND_BALANCE (3) — Dash mainnet has
///     been on v3 since DEPLOYMENT_V20 activated at h=1,987,776.
///   - nHeight = prev_height + 1
///   - merkleRootMNList   = sml.CalcMerkleRoot()  [Phase C-SML]
///   - merkleRootQuorums  = compute_merkle_root_quorums(qmgr)
///                          [Phase C-TEMPLATE step 4c]
///   - bestCLHeightDiff / bestCLSignature: from the Phase C-TEMPLATE
///     step 7 best-CLSIG tracker. dashcore's CalcCbTxBestChainlock
///     formula: bestCLHeightDiff = (cb_height - 1) - bestCLHeight.
///     If best_cl_height == 0 (we haven't observed a CLSIG since
///     restart), we leave the fields zero — same wire shape dashd
///     uses for "no chainlock for the window".
///
/// The field we CANNOT YET compute (left seeded — known shadow
/// MISMATCH at INFO when asset-lock activity occurs):
///   - creditPoolBalance: requires the asset-lock state machine
///     (DIP-0027) which tracks deposits/withdrawals across cycles.
///     Not built yet; seeded from the last observed CCbTx.
inline vendor::CCbTx build_embedded_cbtx(
    uint32_t prev_height,
    const vendor::CSimplifiedMNList& sml,
    const QuorumManager& qmgr,
    int32_t  best_cl_height,
    const std::array<uint8_t, 96>& best_cl_sig,
    int64_t  last_observed_credit_pool,
    // E1: the with-block merkleRootQuorums (fold of the template's own
    // type-6 commitments over the active set). nullptr (default) => the
    // plain PROVEN active-set root — byte-identical for every pre-E1 caller
    // AND for all-null commitment sets.
    const uint256* quorum_root_override = nullptr,
    // Dash Core v24 (CheckCbTx): version 4 exactly when DEPLOYMENT_V24 is
    // active for the block (V20 is active for every block we build), with
    // merkleRootAssetUnlocks (CalcCbTxMerkleRootAssetUnlocks over the body).
    // false => version 3, byte-identical.
    bool v24_active = false,
    const uint256& asset_unlock_root = uint256::ZERO)
{
    vendor::CCbTx c;
    c.nVersion           = required_cbtx_version(/*v20_active=*/true, v24_active);
    if (v24_active) c.merkleRootAssetUnlocks = asset_unlock_root;
    c.nHeight            = static_cast<int32_t>(prev_height + 1);
    // CalcMerkleRoot() is const and does NOT cache — every call hashes the
    // full list (~2000 x SHA256d on mainnet). A prior comment here claimed
    // "CalcMerkleRoot() caches upstream" and budgeted the ~450 KB copy it
    // took to call it "per 5s shadow tick"; BOTH clauses were false — this
    // builder runs on the live serve path, and that assumed-cheap root
    // recompute is the class behind the 2026-08-07/08 production freeze (26
    // rigs -> 0, twice). The serve-time re-derivations are memoized at
    // NodeCoinState level (root-memo epoch); this build-time call runs once
    // per template build, directly on the caller's list, no copy.
    c.merkleRootMNList   = sml.CalcMerkleRoot();
    c.merkleRootQuorums  = quorum_root_override
        ? *quorum_root_override
        : compute_merkle_root_quorums(qmgr);

    // bestCL fields: only set when we have an actual best.
    // dashcore's formula is heightDiff = (cb_height - 1) - bestCLHeight.
    // best_cl_height == 0 ⇒ no CLSIG seen ⇒ leave both zero, matching
    // the pre-V20 / no-CL wire shape.
    if (best_cl_height > 0
        && best_cl_height <= static_cast<int32_t>(prev_height)) {
        c.bestCLHeightDiff = static_cast<uint32_t>(
            static_cast<int32_t>(prev_height) - best_cl_height);
        c.bestCLSignature  = best_cl_sig;
    } else {
        c.bestCLHeightDiff = 0;
        c.bestCLSignature  = {};
    }

    // creditPoolBalance: the caller (build_embedded_workdata) supplies the
    // ALREADY-ACCRUED balance for THIS block — i.e. creditPoolBalance(N-1) +
    // platformReward(N) + Σ type-8 locks − Σ type-9 unlocks OVER THE SELECTED
    // BODY (zero when no asset-lock/unlock tx rode this template — the default
    // posture). We commit it verbatim. See the H-4 accrual note in
    // build_embedded_workdata and the byte-parity KAT.
    c.creditPoolBalance  = last_observed_credit_pool;
    return c;
}

/// Encode a CCbTx struct to wire bytes. Equivalent to dashcore's
/// SetTxPayload(coinbase, ccbtx) — produces what would go into the
/// coinbase tx's extra_payload field.
inline std::vector<unsigned char> encode_cbtx(const vendor::CCbTx& c)
{
    auto stream = ::pack(c);
    auto sp = stream.get_span();
    return std::vector<unsigned char>(
        reinterpret_cast<const unsigned char*>(sp.data()),
        reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
}

/// Cross-check our embedded CCbTx against the RPC's coinbase_payload.
/// Parses the RPC bytes back into a CCbTx and compares field-by-field.
/// The two roots are the high-value comparison: a match here proves
/// our SML and QuorumManager are in lockstep with dashd. Mismatches
/// on bestCL* / creditPool are EXPECTED until we wire those phases —
/// they're logged at INFO (not WARNING) so they don't pollute alerts.
inline bool cbtx_xcheck(const vendor::CCbTx& embedded,
                        const std::vector<unsigned char>& rpc_payload)
{
    vendor::CCbTx rpc_cbtx;
    if (!vendor::parse_cbtx(rpc_payload, rpc_cbtx)) {
        LOG_WARNING << "[CBTX-XCHECK] could not parse RPC payload ("
                    << rpc_payload.size() << " B) — skipping shadow";
        return false;
    }

    bool roots_ok = true;
    if (embedded.nVersion != rpc_cbtx.nVersion) {
        LOG_WARNING << "[CBTX-XCHECK] nVersion differs: embedded="
                    << embedded.nVersion << " rpc=" << rpc_cbtx.nVersion;
        roots_ok = false;
    }
    if (embedded.nHeight != rpc_cbtx.nHeight) {
        LOG_WARNING << "[CBTX-XCHECK] nHeight differs: embedded="
                    << embedded.nHeight << " rpc=" << rpc_cbtx.nHeight;
        roots_ok = false;
    }
    if (embedded.merkleRootMNList != rpc_cbtx.merkleRootMNList) {
        LOG_WARNING << "[CBTX-XCHECK] merkleRootMNList MISMATCH "
                    << "embedded=" << embedded.merkleRootMNList.GetHex().substr(0, 16)
                    << " rpc="     << rpc_cbtx.merkleRootMNList.GetHex().substr(0, 16);
        roots_ok = false;
    }
    if (embedded.merkleRootQuorums != rpc_cbtx.merkleRootQuorums) {
        LOG_WARNING << "[CBTX-XCHECK] merkleRootQuorums MISMATCH "
                    << "embedded=" << embedded.merkleRootQuorums.GetHex().substr(0, 16)
                    << " rpc="     << rpc_cbtx.merkleRootQuorums.GetHex().substr(0, 16);
        roots_ok = false;
    }

    // Dash Core v24 (CbTx version 4): the asset-unlock root is derived from
    // the block's own txs, so any difference is real drift.
    if (embedded.nVersion >= vendor::CCbTx::VERSION_MERKLE_ROOT_ASSETUNLOCKS
        && rpc_cbtx.nVersion >= vendor::CCbTx::VERSION_MERKLE_ROOT_ASSETUNLOCKS
        && embedded.merkleRootAssetUnlocks != rpc_cbtx.merkleRootAssetUnlocks) {
        LOG_WARNING << "[CBTX-XCHECK] merkleRootAssetUnlocks MISMATCH "
                    << "embedded=" << embedded.merkleRootAssetUnlocks.GetHex().substr(0, 16)
                    << " rpc="     << rpc_cbtx.merkleRootAssetUnlocks.GetHex().substr(0, 16);
        roots_ok = false;
    }

    // bestCL* comparison: severity depends on whether we have a
    // best yet. If our best_cl_height==0 (no CLSIG observed since
    // restart), mismatch is EXPECTED — log at INFO. Once we have
    // a best, mismatches become real drift signals — log at WARNING.
    if (rpc_cbtx.nVersion >= vendor::CCbTx::VERSION_CLSIG_AND_BALANCE) {
        bool we_have_best = (embedded.bestCLSignature != std::array<uint8_t, 96>{});
        if (embedded.bestCLHeightDiff != rpc_cbtx.bestCLHeightDiff
            || embedded.bestCLSignature != rpc_cbtx.bestCLSignature) {
            if (!we_have_best) {
                LOG_INFO << "[CBTX-XCHECK] bestCL* differs (expected — "
                            "no verified CLSIG observed since restart): "
                         << "embedded.diff=" << embedded.bestCLHeightDiff
                         << " rpc.diff="     << rpc_cbtx.bestCLHeightDiff
                         << " rpc.sig="      << (rpc_cbtx.has_best_cl_signature() ? "set" : "null");
            } else {
                LOG_WARNING << "[CBTX-XCHECK] bestCL* MISMATCH "
                            << "embedded.diff=" << embedded.bestCLHeightDiff
                            << " rpc.diff="     << rpc_cbtx.bestCLHeightDiff
                            << " sigs_match="
                            << (embedded.bestCLSignature == rpc_cbtx.bestCLSignature
                                ? "yes" : "no");
                roots_ok = false;
            }
        }
        // creditPoolBalance: step 11 seeds this from the most
        // recently observed CCbTx. Mismatches after step 11 mean
        // asset-lock OR asset-unlock activity occurred in the
        // candidate block we're templating, and the embedded path
        // needs the (not-yet-built) DIP-0027 state machine to catch
        // up. INFO until the state machine ships.
        if (embedded.creditPoolBalance != rpc_cbtx.creditPoolBalance) {
            int64_t delta = rpc_cbtx.creditPoolBalance - embedded.creditPoolBalance;
            LOG_INFO << "[CBTX-XCHECK] creditPoolBalance differs "
                        "(expected — asset-lock activity not yet "
                        "tracked): embedded=" << embedded.creditPoolBalance
                     << " rpc=" << rpc_cbtx.creditPoolBalance
                     << " delta=" << delta;
        }
    }

    if (roots_ok) {
        LOG_INFO << "[CBTX-XCHECK] roots match h=" << embedded.nHeight
                 << " mnlist=" << embedded.merkleRootMNList.GetHex().substr(0, 16)
                 << " quorums=" << embedded.merkleRootQuorums.GetHex().substr(0, 16);
    }
    return roots_ok;
}

} // namespace coin
} // namespace dash