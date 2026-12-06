// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// InstantSend lock store of the embedded mempool, with Dash Core v24.0.5's
/// lock lifetime.
///
/// Dash Core keeps a lock until the block that confirmed its tx is ChainLocked
/// (instantsend/net_instantsend.cpp:589-593 NotifyChainLock ->
/// HandleFullyConfirmedBlock :667+ -> CInstantSendManager::
/// RemoveConfirmedInstantSendLocks, instantsend/instantsend.cpp:537-563), or a
/// tx spending one of its inputs is in a ChainLocked block (ConnectBlock
/// validation.cpp:2829-2846 -> RemoveConflictingLock, instantsend.cpp:361-371,
/// which also removes the locks built on it). A lock does not depend on its tx
/// being in the mempool (instantsend.cpp:133-144 TransactionIsRemoved). The
/// block a locked tx is mined in is recorded on connect and forgotten on
/// disconnect (net_instantsend.cpp:543-587, WriteBlockISLocks /
/// RemoveBlockISLocks). With ChainLocks off, locks are pruned
/// nInstantSendKeepLock blocks after confirmation (net_instantsend.cpp:520-535
/// UpdatedBlockTip).
///
/// One IslockStore holds one lane's locks: per locked txid the inputs it holds,
/// where it was confirmed (`mined`: a block holding the locked tx) and where
/// one of its inputs was spent by another tx (`conflict`), and its adoption
/// order. An outpoint index answers "which txid is this outpoint locked to"
/// (the template guard G4 and the emit gate). Positions are indexed by block,
/// so a ChainLock or a chain switch touches only the blocks it concerns.
///
/// A lock may be EXCLUSION-ONLY: its outpoint claims stay (owner() answers
/// for them) but its txid is not locked (is_locked() is false, so it gives no
/// mining-hold short-circuit). The relay-lane store marks a lock so when its
/// signing quorum is not held (Mempool::keep_unverifiable_islock); such locks
/// are ordered by when they were marked, for the sub-cap and the expiry.
///
/// An outpoint may be CONTESTED: besides its owner, other locks claim it
/// (co-claims, in their input sets too). The mark stays until the last lock
/// claiming the outpoint leaves; when the owner leaves first, a co-claimant
/// takes the index entry.
///
/// Not thread-safe: the Mempool calls it under its own mutex.

#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

namespace dash::coin {

/// Where a block sits: its height and identity hash, so a chain switch can
/// tell the blocks it disconnected from the ones still on the chain.
struct ChainPos {
    uint32_t height{0};
    uint256  hash;
};
inline bool operator==(const ChainPos& a, const ChainPos& b)
{
    return a.height == b.height && a.hash == b.hash;
}
inline bool operator!=(const ChainPos& a, const ChainPos& b) { return !(a == b); }

/// Per-network lock lifetime parameters (Dash Core chainparams.cpp@v24.0.5:
/// consensus.nInstantSendKeepLock and consensus.DIP0008Height).
struct IslockLifetimeParams {
    uint32_t keep_lock{24};             ///< mainnet 24, testnet / devnet / regtest 6
    uint32_t dip0008_height{1088640};   ///< mainnet 1088640, testnet 78800
};
inline IslockLifetimeParams islock_lifetime_params(bool testnet)
{
    return testnet ? IslockLifetimeParams{6, 78800} : IslockLifetimeParams{24, 1088640};
}

/// What a newly connected tip does to the lock store (Dash Core
/// NetInstantSend::UpdatedBlockTip, net_instantsend.cpp:520-535@v24.0.5):
/// with ChainLocks enabled (spork 19) and DIP0008 active at the tip's parent,
/// nothing (locks wait for a ChainLock); otherwise the locks confirmed at or
/// below tip - nInstantSendKeepLock are pruned. Returns that height, or
/// nullopt when nothing is pruned (the tip is not that deep yet).
inline std::optional<uint32_t> islock_prune_height_on_tip(bool chainlocks_enabled,
                                                          uint32_t tip_height,
                                                          const IslockLifetimeParams& p)
{
    const bool dip0008_active = tip_height >= 1 && tip_height - 1 >= p.dip0008_height;
    if (chainlocks_enabled && dip0008_active) return std::nullopt;
    if (tip_height < p.keep_lock) return std::nullopt;   // GetAncestor(< 0) is null
    return tip_height - p.keep_lock;
}

class IslockStore {
public:
    using Outpoint = std::pair<uint256, uint32_t>;
    using BlockKey = std::pair<uint32_t, uint256>;   // (height, block hash)

    /// Estimated heap bytes one lock and one of its inputs cost here (map and
    /// set nodes with their keys and values, rounded up; 64-bit libstdc++).
    /// A lock: its record (~192), its eviction-order entry (~80) and a
    /// position-index entry (~80). An input: its index node (~112) and its
    /// node in the lock's input set (~80).
    static constexpr size_t kLockBytes  = 352;
    static constexpr size_t kInputBytes = 192;

    struct Lock {
        std::set<Outpoint>      inputs;     ///< outpoints the index points at this lock
        std::optional<ChainPos> mined;      ///< a block holding the locked tx
        std::optional<ChainPos> conflict;   ///< a block spending an input with another tx
        uint64_t                seq{0};     ///< adoption order
        /// Its tx may be asked of peers when it is missing; false for a lock
        /// that only guards its outpoints (a drained one).
        bool                    ask_for_tx{true};
        bool awaiting_chainlock() const { return mined.has_value() || conflict.has_value(); }
        /// The lowest height among its positions (awaiting_chainlock() only).
        uint32_t position_height() const
        {
            if (mined && conflict) return std::min(mined->height, conflict->height);
            return mined ? mined->height : conflict->height;
        }
    };

    /// A lock holding a position in one block.
    struct AtBlock {
        uint256 txid;
        bool    mined{false};
        bool    conflict{false};
    };

    /// An exclusion-only lock and when it was marked (seconds).
    struct ExclusionOnly {
        uint256 txid;
        int64_t marked_at{0};
    };

    // ── reads ───────────────────────────────────────────────────────────
    bool has(const uint256& txid) const { return m_locks.count(txid) > 0; }
    /// The store locks `txid` (Dash Core IsLocked): held and not exclusion-only.
    bool is_locked(const uint256& txid) const
    {
        return m_locks.count(txid) > 0 && m_excl_marked.count(txid) == 0;
    }
    bool   exclusion_only(const uint256& txid) const { return m_excl_marked.count(txid) > 0; }
    /// When the exclusion-only lock `txid` was marked; nullopt when it is not one.
    std::optional<int64_t> exclusion_marked_at(const uint256& txid) const
    {
        const auto it = m_excl_marked.find(txid);
        if (it == m_excl_marked.end()) return std::nullopt;
        return it->second;
    }
    /// Visit every lock: f(txid, lock).
    template <typename F>
    void for_each(F&& f) const
    {
        for (const auto& [txid, l] : m_locks) f(txid, l);
    }
    size_t exclusion_only_count()              const { return m_excl_marked.size(); }
    /// Outpoints the exclusion-only locks claim, in all.
    size_t exclusion_only_outpoints()          const { return m_excl_inputs; }
    /// The exclusion-only lock marked first (ties by adoption order).
    std::optional<ExclusionOnly> oldest_exclusion_only() const
    {
        if (m_excl_order.empty()) return std::nullopt;
        const ExclKey& k = *m_excl_order.begin();
        return ExclusionOnly{std::get<2>(k), std::get<0>(k)};
    }
    /// The exclusion-only lock marked first among those not pinned
    /// (pin_exclusion_only; ties by adoption order).
    std::optional<ExclusionOnly> oldest_unpinned_exclusion_only() const
    {
        if (m_excl_unpinned.empty()) return std::nullopt;
        const ExclKey& k = *m_excl_unpinned.begin();
        return ExclusionOnly{std::get<2>(k), std::get<0>(k)};
    }
    /// Pin the exclusion-only lock `txid` (true) or unpin it (false): a
    /// pinned one is passed over by oldest_unpinned_exclusion_only. The pin
    /// belongs to this hold: it leaves with it, and a later hold of the txid
    /// starts unpinned. Returns false when `txid` is not exclusion-only.
    /// The exclusion-only lock `txid` is pinned.
    bool pinned(const uint256& txid) const
    {
        const auto it = m_excl_marked.find(txid);
        const auto lit = m_locks.find(txid);
        if (it == m_excl_marked.end() || lit == m_locks.end()) return false;
        return m_excl_unpinned.count(ExclKey{it->second, lit->second.seq, txid}) == 0;
    }
    /// Locks that left the store, in all (erase, clear).
    uint64_t erased() const { return m_erased; }
    bool pin_exclusion_only(const uint256& txid, bool pin)
    {
        const auto it = m_excl_marked.find(txid);
        const auto lit = m_locks.find(txid);
        if (it == m_excl_marked.end() || lit == m_locks.end()) return false;
        const ExclKey key{it->second, lit->second.seq, txid};
        if (pin) m_excl_unpinned.erase(key);
        else     m_excl_unpinned.insert(key);
        return true;
    }
    const Lock* find(const uint256& txid) const
    {
        const auto it = m_locks.find(txid);
        return it == m_locks.end() ? nullptr : &it->second;
    }
    const uint256* owner(const Outpoint& op) const
    {
        const auto it = m_by_outpoint.find(op);
        return it == m_by_outpoint.end() ? nullptr : &it->second;
    }
    bool   contested(const Outpoint& op) const { return m_contested.count(op) > 0; }
    size_t contested_count()             const { return m_contested.size(); }
    /// The locks claiming `op`: its owner, then its co-claimants.
    std::vector<uint256> claimants(const Outpoint& op) const
    {
        std::vector<uint256> out;
        const auto it = m_by_outpoint.find(op);
        if (it == m_by_outpoint.end()) return out;
        out.push_back(it->second);
        if (const auto cit = m_contested.find(op); cit != m_contested.end())
            out.insert(out.end(), cit->second.begin(), cit->second.end());
        return out;
    }
    bool   empty()                     const { return m_locks.empty(); }
    size_t lock_count()                const { return m_locks.size(); }
    size_t outpoint_count()            const { return m_by_outpoint.size(); }
    size_t bytes()                     const { return m_bytes; }
    size_t awaiting_chainlock_count()  const { return m_awaiting.size(); }
    /// Input-set elements visited by input removals, in all: one per removed
    /// input (removal of a lock input is O(log n), whole-lock removal one pass).
    uint64_t input_steps()             const { return m_input_steps; }

    // ── writes ──────────────────────────────────────────────────────────
    /// Hold lock `txid`; a no-op when it is held. Returns true when new.
    bool add(const uint256& txid)
    {
        auto [it, inserted] = m_locks.try_emplace(txid);
        if (!inserted) return false;
        it->second.seq = m_next_seq++;
        order(txid, it->second);
        m_bytes += kLockBytes;
        return true;
    }

    /// Point `op` at the held lock `txid`. A lock `op` pointed at before loses
    /// it from its input set. Returns that previous lock (nullopt: none, or
    /// `txid` itself).
    /// On a contested `op`, `txid` becomes the owner and every other claim
    /// stays (nullopt).
    std::optional<uint256> claim(const uint256& txid, const Outpoint& op)
    {
        auto lit = m_locks.find(txid);
        if (lit == m_locks.end()) return std::nullopt;
        std::optional<uint256> prev;
        auto [it, inserted] = m_by_outpoint.try_emplace(op, txid);
        if (!inserted) {
            if (it->second == txid) return std::nullopt;
            if (const auto cit = m_contested.find(op); cit != m_contested.end()) {
                cit->second.erase(txid);
                cit->second.insert(it->second);
            } else {
                prev = it->second;
                drop_input(*prev, op);
            }
            it->second = txid;
        }
        add_input(txid, lit->second, op);
        return prev;
    }

    /// Lock `txid` claims `op` beside its owner (another lock): `op` is
    /// contested from now on. False when `txid` is not held or `op` has no
    /// owner other than `txid`.
    bool co_claim(const uint256& txid, const Outpoint& op)
    {
        auto lit = m_locks.find(txid);
        const auto it = m_by_outpoint.find(op);
        if (lit == m_locks.end() || it == m_by_outpoint.end() || it->second == txid) return false;
        m_contested[op].insert(txid);
        add_input(txid, lit->second, op);
        return true;
    }

    /// Drop `op`'s contested mark once no co-claimant is left (a verified
    /// lock took the outpoint over).
    void settle(const Outpoint& op)
    {
        const auto cit = m_contested.find(op);
        if (cit != m_contested.end() && cit->second.empty()) m_contested.erase(cit);
    }

    /// Drop `txid`'s claim on `op` (owner or co-claim).
    bool release(const Outpoint& op, const uint256& txid)
    {
        if (!unclaim(op, txid)) return false;
        drop_input(txid, op);
        return true;
    }

    /// Remove lock `txid` and every index entry pointing at it, in one pass
    /// over its inputs.
    bool erase(const uint256& txid)
    {
        auto it = m_locks.find(txid);
        if (it == m_locks.end()) return false;
        Lock& l = it->second;
        for (const auto& op : l.inputs) {
            ++m_input_steps;
            unclaim(op, txid);
        }
        m_bytes -= std::min(m_bytes, kLockBytes + l.inputs.size() * kInputBytes);
        if (l.mined) unindex_block(*l.mined, txid);
        if (l.conflict && (!l.mined || *l.conflict != *l.mined)) unindex_block(*l.conflict, txid);
        unmark_exclusion_only(txid, l);
        unorder(txid, l);
        m_locks.erase(it);
        ++m_erased;
        return true;
    }

    /// Make the held lock `txid` exclusion-only, marked at `at` (seconds): its
    /// claims stay, is_locked() turns false. Returns true when newly marked (a
    /// lock marked already keeps its first mark).
    bool set_exclusion_only(const uint256& txid, int64_t at)
    {
        const auto lit = m_locks.find(txid);
        if (lit == m_locks.end()) return false;
        if (!m_excl_marked.emplace(txid, at).second) return false;
        m_excl_order.emplace(at, lit->second.seq, txid);
        m_excl_unpinned.emplace(at, lit->second.seq, txid);
        m_excl_inputs += lit->second.inputs.size();
        return true;
    }

    /// Whether the tx of lock `txid` may be asked of peers when missing.
    void set_ask_for_tx(const uint256& txid, bool ask)
    {
        if (const auto it = m_locks.find(txid); it != m_locks.end()) it->second.ask_for_tx = ask;
    }

    /// Lock `txid` again (a verified copy of an exclusion-only lock).
    bool clear_exclusion_only(const uint256& txid)
    {
        const auto lit = m_locks.find(txid);
        if (lit == m_locks.end()) return false;
        return unmark_exclusion_only(txid, lit->second);
    }

    /// The lock a byte or count bound evicts first: among the locks awaiting a
    /// ChainLock (their tx, or a conflicting spend, is already in a block) the
    /// deepest, i.e. the lowest position height, ties by adoption order; then
    /// the oldest of the rest. `keep` is never chosen.
    std::optional<uint256> eviction_candidate(const uint256& keep) const
    {
        for (const auto& [height, seq, txid] : m_awaiting)
            if (txid != keep) return txid;
        for (const auto& [seq, txid] : m_unconfirmed)
            if (txid != keep) return txid;
        return std::nullopt;
    }

    // ── positions ───────────────────────────────────────────────────────
    void set_mined(const uint256& txid, const ChainPos& at)     { set_pos(txid, at, /*mined=*/true); }
    void set_conflict(const uint256& txid, const ChainPos& at)  { set_pos(txid, at, /*mined=*/false); }

    /// Blocks holding a position, ascending; `max_height` bounds them.
    std::vector<BlockKey> blocks(std::optional<uint32_t> max_height = std::nullopt) const
    {
        std::vector<BlockKey> out;
        for (const auto& [k, txids] : m_by_block) {
            if (max_height && k.first > *max_height) break;
            out.push_back(k);
        }
        return out;
    }

    /// The locks holding a position in block `b`.
    std::vector<AtBlock> at_block(const BlockKey& b) const
    {
        std::vector<AtBlock> out;
        const auto it = m_by_block.find(b);
        if (it == m_by_block.end()) return out;
        const ChainPos at{b.first, b.second};
        for (const auto& txid : it->second) {
            const Lock* l = find(txid);
            if (!l) continue;
            out.push_back(AtBlock{txid, l->mined && *l->mined == at,
                                  l->conflict && *l->conflict == at});
        }
        return out;
    }

    /// Forget every position naming block `b`. Returns the locks whose
    /// `mined` position was cleared.
    std::vector<uint256> clear_block(const BlockKey& b)
    {
        std::vector<uint256> cleared;
        const auto it = m_by_block.find(b);
        if (it == m_by_block.end()) return cleared;
        const std::set<uint256> txids = std::move(it->second);
        m_by_block.erase(it);
        const ChainPos at{b.first, b.second};
        for (const auto& txid : txids) {
            auto lit = m_locks.find(txid);
            if (lit == m_locks.end()) continue;
            Lock& l = lit->second;
            unorder(txid, l);
            if (l.mined && *l.mined == at) {
                l.mined.reset();
                cleared.push_back(txid);
            }
            if (l.conflict && *l.conflict == at) l.conflict.reset();
            order(txid, l);
        }
        return cleared;
    }

    /// Locks holding an input that spends an output of `parent` (Dash Core
    /// CInstantSendDb::GetInstantSendLocksByParent, instantsend/db.cpp:
    /// 318-346@v24.0.5).
    std::vector<uint256> children_of(const uint256& parent) const
    {
        std::vector<uint256> out;
        std::set<uint256> seen;
        for (auto it = m_by_outpoint.lower_bound(Outpoint{parent, 0});
             it != m_by_outpoint.end() && it->first.first == parent; ++it)
            for (const auto& c : claimants(it->first))
                if (seen.insert(c).second) out.push_back(c);
        return out;
    }

    void clear()
    {
        ++m_erased;
        m_locks.clear();
        m_by_outpoint.clear();
        m_by_block.clear();
        m_awaiting.clear();
        m_unconfirmed.clear();
        m_excl_marked.clear();
        m_excl_order.clear();
        m_excl_unpinned.clear();
        m_excl_inputs = 0;
        m_contested.clear();
        m_bytes = 0;
    }

private:
    using AwaitKey = std::tuple<uint32_t, uint64_t, uint256>;   // (position height, seq, txid)
    using ExclKey  = std::tuple<int64_t, uint64_t, uint256>;    // (marked at, seq, txid)

    /// Remove `op` from lock `txid`'s input set: O(log n).
    void drop_input(const uint256& txid, const Outpoint& op)
    {
        auto lit = m_locks.find(txid);
        if (lit == m_locks.end()) return;
        ++m_input_steps;
        if (lit->second.inputs.erase(op) > 0) {
            m_bytes -= std::min(m_bytes, kInputBytes);
            if (m_excl_marked.count(txid) && m_excl_inputs > 0) --m_excl_inputs;
        }
    }

    void add_input(const uint256& txid, Lock& l, const Outpoint& op)
    {
        if (!l.inputs.insert(op).second) return;
        m_bytes += kInputBytes;
        if (m_excl_marked.count(txid)) ++m_excl_inputs;
    }

    /// Remove `txid`'s claim on `op` from the indexes (not its input set). An
    /// owner leaving hands the entry to a co-claimant; the contested mark goes
    /// with the last claim.
    bool unclaim(const Outpoint& op, const uint256& txid)
    {
        const auto it = m_by_outpoint.find(op);
        if (it == m_by_outpoint.end()) return false;
        const auto cit = m_contested.find(op);
        if (it->second != txid) {
            return cit != m_contested.end() && cit->second.erase(txid) > 0;
        }
        if (cit != m_contested.end() && !cit->second.empty()) {
            it->second = *cit->second.begin();
            cit->second.erase(cit->second.begin());
            return true;
        }
        m_by_outpoint.erase(it);
        if (cit != m_contested.end()) m_contested.erase(cit);
        return true;
    }

    bool unmark_exclusion_only(const uint256& txid, const Lock& l)
    {
        const auto it = m_excl_marked.find(txid);
        if (it == m_excl_marked.end()) return false;
        m_excl_order.erase(ExclKey{it->second, l.seq, txid});
        m_excl_unpinned.erase(ExclKey{it->second, l.seq, txid});
        m_excl_inputs -= std::min(m_excl_inputs, l.inputs.size());
        m_excl_marked.erase(it);
        return true;
    }

    void set_pos(const uint256& txid, const ChainPos& at, bool mined)
    {
        auto lit = m_locks.find(txid);
        if (lit == m_locks.end()) return;
        Lock& l = lit->second;
        auto& slot  = mined ? l.mined : l.conflict;
        auto& other = mined ? l.conflict : l.mined;
        if (slot && *slot == at) return;
        unorder(txid, l);
        if (slot && (!other || *other != *slot)) unindex_block(*slot, txid);
        slot = at;
        m_by_block[BlockKey{at.height, at.hash}].insert(txid);
        order(txid, l);
    }

    void unindex_block(const ChainPos& at, const uint256& txid)
    {
        const auto it = m_by_block.find(BlockKey{at.height, at.hash});
        if (it == m_by_block.end()) return;
        it->second.erase(txid);
        if (it->second.empty()) m_by_block.erase(it);
    }

    // The eviction order: m_awaiting by (lowest position height, seq),
    // m_unconfirmed by seq.
    void order(const uint256& txid, const Lock& l)
    {
        if (l.awaiting_chainlock()) m_awaiting.emplace(l.position_height(), l.seq, txid);
        else                        m_unconfirmed.emplace(l.seq, txid);
    }
    void unorder(const uint256& txid, const Lock& l)
    {
        if (l.awaiting_chainlock()) m_awaiting.erase(AwaitKey{l.position_height(), l.seq, txid});
        else                        m_unconfirmed.erase({l.seq, txid});
    }

    std::map<uint256, Lock>                 m_locks;
    std::map<Outpoint, uint256>             m_by_outpoint;
    std::map<BlockKey, std::set<uint256>>   m_by_block;
    std::set<AwaitKey>                      m_awaiting;      // has a position
    std::set<std::pair<uint64_t, uint256>>  m_unconfirmed;   // (seq, txid): no position
    std::map<uint256, int64_t>              m_excl_marked;   // exclusion-only locks: txid -> marked at
    std::set<ExclKey>                       m_excl_order;    // the same, oldest mark first
    std::set<ExclKey>                       m_excl_unpinned; // the same, less the pinned ones
    size_t                                  m_excl_inputs{0};
    std::map<Outpoint, std::set<uint256>>   m_contested;     // contested outpoint -> co-claimants
    uint64_t                                m_next_seq{0};
    uint64_t                                m_erased{0};
    uint64_t                                m_input_steps{0};
    size_t                                  m_bytes{0};
};

/// The G4 template guard for one input: whether a tx `txid` spending `op`
/// stays out of templates. A VERIFIED lock on `op` decides alone: its tx
/// stays eligible and every other spender is refused, whatever the
/// unverified claims on `op` are. Otherwise a contested outpoint refuses every
/// spender, and an unverified owner refuses the other txids.
inline bool islock_g4_refuses(const IslockStore& verified, const IslockStore& relay,
                              const IslockStore::Outpoint& op, const uint256& txid)
{
    if (const uint256* v = verified.owner(op)) return *v != txid;
    if (relay.contested(op)) return true;
    const uint256* r = relay.owner(op);
    return r != nullptr && *r != txid;
}

} // namespace dash::coin
