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

    // ── reads ───────────────────────────────────────────────────────────
    bool has(const uint256& txid) const { return m_locks.count(txid) > 0; }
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
    std::optional<uint256> claim(const uint256& txid, const Outpoint& op)
    {
        auto lit = m_locks.find(txid);
        if (lit == m_locks.end()) return std::nullopt;
        std::optional<uint256> prev;
        auto [it, inserted] = m_by_outpoint.try_emplace(op, txid);
        if (!inserted) {
            if (it->second == txid) return std::nullopt;
            prev = it->second;
            drop_input(*prev, op);
            it->second = txid;
        }
        if (lit->second.inputs.insert(op).second) m_bytes += kInputBytes;
        return prev;
    }

    /// Drop `op`'s index entry when it points at `txid`.
    bool release(const Outpoint& op, const uint256& txid)
    {
        const auto it = m_by_outpoint.find(op);
        if (it == m_by_outpoint.end() || it->second != txid) return false;
        m_by_outpoint.erase(it);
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
            const auto oit = m_by_outpoint.find(op);
            if (oit != m_by_outpoint.end() && oit->second == txid) m_by_outpoint.erase(oit);
        }
        m_bytes -= std::min(m_bytes, kLockBytes + l.inputs.size() * kInputBytes);
        if (l.mined) unindex_block(*l.mined, txid);
        if (l.conflict && (!l.mined || *l.conflict != *l.mined)) unindex_block(*l.conflict, txid);
        unorder(txid, l);
        m_locks.erase(it);
        return true;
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
            if (seen.insert(it->second).second) out.push_back(it->second);
        return out;
    }

    void clear()
    {
        m_locks.clear();
        m_by_outpoint.clear();
        m_by_block.clear();
        m_awaiting.clear();
        m_unconfirmed.clear();
        m_bytes = 0;
    }

private:
    using AwaitKey = std::tuple<uint32_t, uint64_t, uint256>;   // (position height, seq, txid)

    /// Remove `op` from lock `txid`'s input set: O(log n).
    void drop_input(const uint256& txid, const Outpoint& op)
    {
        auto lit = m_locks.find(txid);
        if (lit == m_locks.end()) return;
        ++m_input_steps;
        if (lit->second.inputs.erase(op) > 0) m_bytes -= std::min(m_bytes, kInputBytes);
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
    uint64_t                                m_next_seq{0};
    uint64_t                                m_input_steps{0};
    size_t                                  m_bytes{0};
};

} // namespace dash::coin
