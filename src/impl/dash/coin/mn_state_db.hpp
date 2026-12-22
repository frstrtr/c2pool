// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase C-PAY step 2: per-MN state store.
///
/// Holds the EFFECTIVE state of every masternode we know about, derived
/// by the per-block state machine (Phase C-PAY step 3) from observed
/// ProTx records + coinbase outputs. The `MNState` struct is our pruned
/// internal version of dashcore's `CDeterministicMNState`
/// (evo/dmnstate.h) — same field semantics for the bits we use, but
/// reduced to what GetProjectedMNPayees actually needs:
///
///   - nLastPaidHeight, nPoSeRevivedHeight, nRegisteredHeight
///     → CompareByLastPaid_GetHeight (the sort key)
///   - proRegTxHash → tiebreaker
///   - nType → Regular vs Evo (Evo bonus path)
///   - nConsecutivePayments → Evo "paid 4 in a row" bonus tracking
///   - isValid → eligibility filter
///   - scriptPayout → for "[PAY] match/mismatch" verification
///
/// We persist the FULL state-relevant subset (including keyIDOwner /
/// pubKeyOperator / nOperatorReward / collateralOutpoint / Evo platform
/// fields) so future state-machine work can consume them without a
/// schema migration.
///
/// The store mirrors SMLDb + QuorumDb: open at
/// `~/.c2pool/<coin>/mn_state_db/`, atomic batch full-rewrite per-block
/// state advance, BEST sentinel for tip tracking + cross-check with
/// SMLDb/QuorumDb (divergence → wipe all three).
///
/// Key schema:
///   'M' + proRegTxHash(32B)  →  pack(MNState)
///   'B'                       →  best_hash(32B) + best_height(4B LE)
///
/// Persistence wire format is INTERNAL-ONLY — never shared on the
/// network — so we use pack.hpp's SERIALIZE_METHODS macros directly
/// without worrying about bit-exact match against dashcore's
/// CDeterministicMNState wire layout.

#include <impl/dash/coin/vendor/providertx.hpp>
#include <impl/dash/coin/v24_state.hpp>

#include <core/leveldb_store.hpp>
#include <core/uint256.hpp>
#include <core/log.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>
#include <core/pack_types.hpp>
#include <impl/bitcoin_family/coin/base_transaction.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>

namespace dash {
namespace coin {

struct MNState
{
    // From CProRegTx (registration — immutable per MN unless a later
    // ProUpRegTx rewrites them)
    uint16_t                                       nVersion{vendor::ProTxVersion::BASIC_BLS};
    uint8_t                                        nType{vendor::MnType::REGULAR};
    bitcoin_family::coin::TxPrevOut                collateralOutpoint;
    uint160                                        keyIDOwner;
    std::array<uint8_t, vendor::BLS_PUBKEY_SIZE>   pubKeyOperator{};
    uint160                                        keyIDVoting;
    uint16_t                                       nOperatorReward{0};
    OPScript                                       scriptPayout;

    // From CProUpServTx
    vendor::LegacyNetService                       netInfo;
    OPScript                                       scriptOperatorPayout;

    // Per-block state-machine outputs
    uint32_t                                       nRegisteredHeight{0};
    uint32_t                                       nLastPaidHeight{0};
    uint32_t                                       nPoSeRevivedHeight{0};
    uint32_t                                       nPoSeBanHeight{0};
    uint32_t                                       nConsecutivePayments{0};
    uint16_t                                       nRevocationReason{vendor::CProUpRevTx::REASON_NOT_SPECIFIED};
    bool                                           isValid{true};

    // Evo-only platform fields (gated on nType == EVO)
    uint160                                        platformNodeID;
    uint16_t                                       platformP2PPort{0};
    uint16_t                                       platformHTTPPort{0};

    // Dash Core v24 (nVersion >= 3): payout list, share table, early-exit
    // terms and the ExtNetInfo that replaces `netInfo`. Empty below v3.
    MnStateV24Ext                                  v24;

    // ── Payout-split provenance (incident h=2516595 bad-cb-payee) ──────
    // dashd's coinbase pays the MN share as a SET: owner scriptPayout plus,
    // when nOperatorReward>0 AND scriptOperatorPayout is set, an operator
    // output of floor(mnShare * nOperatorReward / 10000) duffs
    // (masternode/payments.cpp GetBlockTxOuts). CheckMasternodePayments
    // validates the FULL set — scripts AND amounts — so building from a
    // state whose split fields are not PROVEN correct is a deterministic
    // bad-cb-payee rejection of a WON block. The SML wire can never prove
    // them (CSimplifiedMNListEntry keeps scriptPayout/scriptOperatorPayout
    // "mem-only", evo/simplifiedmns.h), so provenance is tracked per entry:
    //
    //   SPLIT_UNKNOWN — no ingest path has proven the split fields. The
    //       serve gate REFUSES to serve a height whose scheduled payee
    //       carries this (cause=mn-payout-split-unprovable); fallback
    //       serves. Entries land here only via a seed that omitted the
    //       operator fields (filtered/legacy source) or an observed
    //       canonical payout that CONTRADICTED our fields (demotion —
    //       the chain is authoritative, our knowledge was stale).
    //   SPLIT_KNOWN — fields are authoritative: checkpoint row (format
    //       carries bps + operator script explicitly), dashd protx-list
    //       seed row with the operatorReward key present, a ProRegTx we
    //       parsed from a block body (bps is immutable after
    //       registration; the operator script may only be set later by a
    //       ProUpServTx, which we also parse), or an observed canonical
    //       coinbase whose 2-output MN payment uniquely determines bps
    //       (interval width 10000/mnShare << 1).
    //
    // NOTE: (nOperatorReward>0, scriptOperatorPayout empty, SPLIT_KNOWN)
    // is a VALID single-output state — consensus (bad-protx-operator-payee)
    // only admits setting the operator script when a reward share exists,
    // and dashd pays a single owner output while it is unset.
    static constexpr uint8_t SPLIT_UNKNOWN = 0;
    static constexpr uint8_t SPLIT_KNOWN   = 1;
    uint8_t                                        payoutSplitProvenance{SPLIT_UNKNOWN};

    /// Later places in the payment queue that are still possible for this
    /// masternode, as ascending heights. The place it stands at now is always
    /// the earliest possible one (MnStateMachine::payee_score).
    ///
    /// A ProUpServTx revives a masternode only if it was PoSe-banned at that
    /// moment, and a ban is never a transaction. Without the list of the block
    /// before, both outcomes stay possible: the place it had, or the height of
    /// the update. Paid blocks settle it (MnStateMachine::settle_payment).
    ///
    /// Memory only: not part of the row codec below. It travels with the entry
    /// from the replay to the live set, and the bridge cursor record keeps it
    /// as (proTxHash, height) pairs.
    std::vector<uint32_t>                          laterPlaces;

    /// False while more than one place in the queue is possible.
    bool place_certain() const { return laterPlaces.empty(); }

    bool payout_split_provable() const
    {
        return payoutSplitProvenance == SPLIT_KNOWN;
    }

    /// dashd masternode/payments.cpp GetBlockTxOuts, bit-exact:
    ///   operatorReward = (masternodeReward * nOperatorReward) / 10000
    ///   masternodeReward -= operatorReward   (owner keeps the remainder)
    /// gated on nOperatorReward != 0 && scriptOperatorPayout non-empty;
    /// the operator output is only emitted when its amount > 0.
    int64_t operator_payment_of(int64_t mn_payment) const
    {
        if (nOperatorReward == 0 || nOperatorReward > 10000) return 0;
        if (scriptOperatorPayout.m_data.empty()) return 0;
        if (mn_payment <= 0) return 0;
        return (mn_payment * static_cast<int64_t>(nOperatorReward)) / 10000;
    }

    /// The script dashd's coinbase is GUARANTEED to pay this masternode at,
    /// i.e. the one output every block that pays it must carry. dashd
    /// masternode/payments.cpp:65-79 (GetBlockTxOuts): with
    /// nOperatorReward == 10000 and an operator script set, the operator
    /// takes the whole share, the owner remainder is exactly 0 and
    /// `if (masternodeReward > 0)` emits NO owner output — the only MN
    /// output goes to scriptOperatorPayout. For every other state the owner
    /// output (scriptPayout) is always present: floor(x*bps/10000) < x for
    /// bps < 10000, and no operator script means no split at all.
    ///
    /// Every payee cross-check ("does this coinbase pay the masternode we
    /// projected?") must test THIS script, never scriptPayout alone and never
    /// "any script of this masternode". Mainnet, 2026-10-28: four anchor rows
    /// carry bps=10000 with the operator script equal to the owner script.
    /// Dash Core v24: a v3 state pays its payout list (the first entry is the
    /// guaranteed one) and a shared state its shares (v24::guaranteed_payout_script).
    const std::vector<unsigned char>& first_payout_script() const
    {
        return v24::guaranteed_payout_script(*this);
    }

    // Row codec (format 3). The pre-v24 fields keep their exact format-2
    // layout; a state with nVersion >= 3 appends its MnStateV24Ext. A v1/v2
    // state therefore encodes exactly as in format 2.
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        Base::Write(s, *this);
        if (v24::state_has_ext(nVersion)) s << v24;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        Base::Read(s, *this);
        if (v24::state_has_ext(nVersion)) s >> v24;
    }
    /// Pre-v24 (format 3) reading: the pre-v24 fields only.
    template <typename Stream>
    void unserialize_pre_v24(Stream& s) { Base::Read(s, *this); }

    struct Base {
    FORMAT_METHODS(MNState)
    {
        READWRITE(obj.nVersion,
                  obj.nType,
                  obj.collateralOutpoint,
                  obj.keyIDOwner,
                  Using<vendor::RawBytesFormat<vendor::BLS_PUBKEY_SIZE>>(obj.pubKeyOperator),
                  obj.keyIDVoting,
                  obj.nOperatorReward,
                  obj.scriptPayout,
                  obj.netInfo,
                  obj.scriptOperatorPayout,
                  obj.nRegisteredHeight,
                  obj.nLastPaidHeight,
                  obj.nPoSeRevivedHeight,
                  obj.nPoSeBanHeight,
                  obj.nConsecutivePayments,
                  obj.nRevocationReason,
                  obj.isValid,
                  obj.platformNodeID,
                  obj.platformP2PPort,
                  obj.platformHTTPPort,
                  obj.payoutSplitProvenance);
    }
    };

    bool operator==(const MNState& r) const
    {
        return nVersion == r.nVersion
            && nType == r.nType
            && nRegisteredHeight == r.nRegisteredHeight
            && nLastPaidHeight == r.nLastPaidHeight
            && nPoSeRevivedHeight == r.nPoSeRevivedHeight
            && nPoSeBanHeight == r.nPoSeBanHeight
            && nConsecutivePayments == r.nConsecutivePayments
            && nRevocationReason == r.nRevocationReason
            && isValid == r.isValid
            && nOperatorReward == r.nOperatorReward
            && keyIDOwner == r.keyIDOwner
            && pubKeyOperator == r.pubKeyOperator
            && keyIDVoting == r.keyIDVoting
            && scriptPayout.m_data == r.scriptPayout.m_data
            && scriptOperatorPayout.m_data == r.scriptOperatorPayout.m_data
            && platformNodeID == r.platformNodeID
            && platformP2PPort == r.platformP2PPort
            && platformHTTPPort == r.platformHTTPPort
            && payoutSplitProvenance == r.payoutSplitProvenance
            && laterPlaces == r.laterPlaces
            && v24 == r.v24;
    }
};

class MnStateDb
{
public:
    explicit MnStateDb(const std::string& db_path,
                       const ::core::LevelDBOptions& opts = {})
        : m_store(db_path, opts) {}

    // Store format version. v2 appended MNState.payoutSplitProvenance
    // (incident h=2516595 bad-cb-payee). A v1 store's entries would fail
    // to deserialize one by one and be silently SKIPPED by load_all —
    // leaving a partial set under a believed best_height cursor. Make the
    // migration explicit instead: on format mismatch wipe the store and
    // let the normal checkpoint/seed reseed rebuild it (the same
    // fail-closed path a payee desync takes).
    // v3 (P-3): every operator key is canonical BASIC bytes. A v2 store
    // mixes dashd-seeded LEGACY bytes with projection-written basic ones,
    // which no byte rule can tell apart; it is cleared and reseeded through
    // the canonicalizing seed paths (a one-time cold start).
    //
    // v4 (Dash Core v24) appends the v24 state block to rows whose nVersion
    // is 3 or more; v1/v2 rows are byte-identical to v3. A v3 store is
    // therefore read in place: its rows are decoded with the v3 layout, and
    // only if one of them already claims nVersion >= 3 (a v24 state an older
    // binary stored without its payout list) is the store cleared and
    // reseeded, because that state cannot be completed. A v2 store is
    // cleared (above).
    static constexpr uint32_t kFormatVersion = 4;
    static constexpr uint32_t kFormatVersionPreV24 = 3;

    bool open()
    {
        if (!m_store.open()) return false;
        uint32_t stored = load_format_version();
        if (stored == kFormatVersionPreV24) {
            if (pre_v24_store_has_v24_rows()) {
                LOG_INFO << "[MNS-DB] format v3 store holds a v24 (nVersion>=3) state"
                            " without its payout list: clearing; the"
                            " checkpoint/seed reseed rebuilds it";
                if (!clear()) return false;
            } else {
                LOG_INFO << "[MNS-DB] format v3 -> v4: rows read in place"
                            " (identical encoding below nVersion 3)";
            }
            store_format_version();
            stored = kFormatVersion;
        }
        if (stored != kFormatVersion) {
            const bool had_rows =
                !m_store.list_keys(std::string(1, 'M'), /*limit=*/1).empty();
            if (had_rows || stored != 0) {
                LOG_INFO << "[MNS-DB] format v" << stored << " -> v"
                         << kFormatVersion
                         << " migration: clearing store (v2: payout-split "
                            "provenance; v3: canonical operator keys; v4: Dash "
                            "Core v24 states); the checkpoint/seed reseed "
                            "rebuilds it";
                if (!clear()) return false;
            }
            store_format_version();
        }
        load_best_state();
        LOG_INFO << "[MNS-DB] opened best_height=" << m_best_height
                 << " best_hash=" << m_best_hash.GetHex().substr(0, 16);
        return true;
    }

    void close() { m_store.close(); }
    bool is_open() const { return m_store.is_open(); }

    uint256  get_best_hash() const   { return m_best_hash; }
    uint32_t get_best_height() const { return m_best_height; }

    // Load every persisted MNState into `out` keyed by proRegTxHash.
    // Returns true if at least one entry loaded OR the BEST sentinel
    // exists (warm restart with empty set is technically valid).
    bool load_all(std::vector<std::pair<uint256, MNState>>& out)
    {
        out.clear();
        auto keys = m_store.list_keys(std::string(1, 'M'),
                                      /*limit=*/100000);
        out.reserve(keys.size());
        size_t bad = 0;
        for (const auto& key : keys) {
            if (key.size() != 33 || key[0] != 'M') continue;
            std::vector<uint8_t> data;
            if (!m_store.get(key, data)) { ++bad; continue; }
            try {
                MNState s;
                ::PackStream ps(data);
                ps >> s;
                uint256 h;
                std::memcpy(h.data(), key.data() + 1, 32);
                out.emplace_back(h, std::move(s));
            } catch (const std::exception& ex) {
                ++bad;
                LOG_WARNING << "[MNS-DB] entry deserialize failed: "
                            << ex.what();
            }
        }
        if (bad > 0) {
            LOG_WARNING << "[MNS-DB] " << bad
                        << " entries failed to load (skipped)";
        }
        bool warm = !out.empty() || !m_best_hash.IsNull();
        if (warm) {
            LOG_INFO << "[MNS-DB] loaded " << out.size()
                     << " entries best_height=" << m_best_height;
        }
        return warm;
    }

    // Atomic full-rewrite of the entire MN state set + BEST sentinel.
    // Same pattern as SMLDb::write_sml. ~3000 MNs × ~220 B avg ≈
    // 660 KB per-block rewrite. Fine — LevelDB compaction handles
    // the churn on the same order as SML rewrites.
    bool write_all(const std::vector<std::pair<uint256, MNState>>& entries,
                   const uint256& best_hash,
                   uint32_t best_height)
    {
        // Monotonic-advance: best_height only ever increases. Required so
        // that bootstrap drain (replaying h=snapshot+1 .. tip in chain
        // order, AFTER a tip block at top-of-handler may have already
        // bumped best_height to tip-height) does not roll back the
        // persisted high-watermark. Snapshot ENTRIES still need to be
        // written, so we always persist `entries`; only the best_hash /
        // best_height update is gated.
        const bool advance = (best_height >= m_best_height);

        auto batch = m_store.create_batch();

        auto existing = m_store.list_keys(std::string(1, 'M'),
                                          /*limit=*/100000);
        for (const auto& k : existing) batch.remove(k);

        for (const auto& [hash, state] : entries) {
            auto key = make_entry_key(hash);
            auto stream = ::pack(state);
            auto sp = stream.get_span();
            std::vector<uint8_t> data(
                reinterpret_cast<const uint8_t*>(sp.data()),
                reinterpret_cast<const uint8_t*>(sp.data()) + sp.size());
            batch.put(key, data);
        }

        if (advance) {
            batch.put(make_state_key(),
                      encode_best_state(best_hash, best_height));
        }

        if (!batch.commit()) {
            LOG_WARNING << "[MNS-DB] write_all batch commit failed";
            return false;
        }
        if (advance) {
            m_best_hash   = best_hash;
            m_best_height = best_height;
        }
        return true;
    }

    bool clear()
    {
        auto batch = m_store.create_batch();
        for (auto& k : m_store.list_keys(std::string(1, 'M'), 100000))
            batch.remove(k);
        batch.remove(make_state_key());
        if (!batch.commit()) return false;
        m_best_hash = uint256{};
        m_best_height = 0;
        LOG_INFO << "[MNS-DB] cleared";
        return true;
    }

private:
    ::core::LevelDBStore m_store;
    uint256              m_best_hash;
    uint32_t             m_best_height{0};

    static std::string make_entry_key(const uint256& proRegTxHash)
    {
        std::string k;
        k.reserve(33);
        k.push_back('M');
        k.append(reinterpret_cast<const char*>(proRegTxHash.data()), 32);
        return k;
    }

    static std::string make_state_key() { return std::string(1, 'B'); }

    static std::string make_format_key() { return std::string(1, 'F'); }

    bool pre_v24_store_has_v24_rows()
    {
        for (const auto& key : m_store.list_keys(std::string(1, 'M'), /*limit=*/100000)) {
            std::vector<uint8_t> data;
            if (key.size() != 33 || !m_store.get(key, data)) continue;
            try {
                MNState st;
                ::PackStream ps(data);
                st.unserialize_pre_v24(ps);
                if (v24::state_has_ext(st.nVersion)) return true;
            } catch (const std::exception&) {
                // load_all reports undecodable rows as before
            }
        }
        return false;
    }

    // 0 = no format key (a v1 store, or a fresh directory).
    uint32_t load_format_version()
    {
        std::vector<uint8_t> data;
        if (!m_store.get(make_format_key(), data) || data.size() < 4) return 0;
        return uint32_t(data[0])
             | (uint32_t(data[1]) <<  8)
             | (uint32_t(data[2]) << 16)
             | (uint32_t(data[3]) << 24);
    }

    void store_format_version()
    {
        std::vector<uint8_t> out(4);
        out[0] = static_cast<uint8_t>( kFormatVersion        & 0xFF);
        out[1] = static_cast<uint8_t>((kFormatVersion >>  8) & 0xFF);
        out[2] = static_cast<uint8_t>((kFormatVersion >> 16) & 0xFF);
        out[3] = static_cast<uint8_t>((kFormatVersion >> 24) & 0xFF);
        m_store.put(make_format_key(), out);
    }

    static std::vector<uint8_t> encode_best_state(const uint256& hash,
                                                  uint32_t height)
    {
        std::vector<uint8_t> out(36);
        std::memcpy(out.data(), hash.data(), 32);
        out[32] = static_cast<uint8_t>( height        & 0xFF);
        out[33] = static_cast<uint8_t>((height >>  8) & 0xFF);
        out[34] = static_cast<uint8_t>((height >> 16) & 0xFF);
        out[35] = static_cast<uint8_t>((height >> 24) & 0xFF);
        return out;
    }

    void load_best_state()
    {
        std::vector<uint8_t> data;
        if (!m_store.get(make_state_key(), data) || data.size() < 36) {
            return;
        }
        std::memcpy(m_best_hash.data(), data.data(), 32);
        m_best_height = uint32_t(data[32])
                      | (uint32_t(data[33]) <<  8)
                      | (uint32_t(data[34]) << 16)
                      | (uint32_t(data[35]) << 24);
    }
};

} // namespace coin
} // namespace dash