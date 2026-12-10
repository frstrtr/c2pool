// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "skip_list.hpp"
#include "tracker_view.hpp"
#include <atomic>
#include <unordered_map>
#include <unordered_set>
#include <set>
#include <vector>
#include <cstdint>
#include <chrono>
#include <cstdio>
#include <stdexcept>

#include <sharechain/share.hpp>

namespace chain
{

// Base for ShareIndexType.
// Stores per-share metadata only (no accumulated prefix-sums).
// Navigation is via hash lookup in m_shares[tail], matching p2pool's
// items[previous_hash] approach.  No prev pointers — eliminates
// dangling pointer crashes and new_fork segment issues entirely.
template <typename HashType, typename VarShareType, typename HasherType, typename HighIndex>
class ShareIndex
{
protected:
    using base_index = ShareIndex<HashType, VarShareType, HasherType, HighIndex>;
public:
    using hash_t = HashType;
    using share_t = VarShareType;
    using hasher_t = HasherType;
    using high_index_t = HighIndex;

    hash_t head;    // this share's own hash
    hash_t tail;    // this share's prev_hash (navigation key)

public:
    ShareIndex() : head{} {}
    template <typename ShareT>
    ShareIndex(ShareT* share) : head{share->m_hash}, tail{share->m_prev_hash} {}
};

template <typename ShareIndexType>
class ShareChain
{
    using index_t = ShareIndexType;
    using hash_t = typename index_t::hash_t;
    using share_t = typename index_t::share_t;
    using hasher_t = typename index_t::hasher_t;

    struct chain_data
    {
        index_t* index;
        share_t share;

        chain_data() {}
        chain_data(index_t* _index, share_t& _share) : index(_index), share(std::move(_share)) {}
    };

public:
    ShareChain()
    {
        // Subscribe to ALL 3 removal signals.
        // TrackerView uses all 3 for precise delta cache invalidation.
        // SkipList only needs 'removed'.
        on_removed([this](const hash_t& hash) {
            m_skip_list.forget_item(hash);
            m_view.handle_removed(hash);
        });
        on_remove_special([this](const hash_t& hash) {
            m_view.handle_remove_special(hash);
        });
        on_remove_special2([this](const hash_t& hash) {
            m_view.handle_remove_special2(hash);
        });

        auto contains_fn = [this](const hash_t& h) -> bool {
            return m_shares.contains(h);
        };
        auto prev_fn = [this](const hash_t& h) -> hash_t {
            auto it = m_shares.find(h);
            return it != m_shares.end() ? it->second.index->tail : hash_t();
        };

        // Init skip list (O(log n) get_nth_parent — p2pool DistanceSkipList)
        m_skip_list.init(prev_fn);

        // Init TrackerView (cached get_height/get_work/get_last)
        m_view.init(
            contains_fn,
            prev_fn,
            [this](const hash_t& h) -> uint288 {
                auto it = m_shares.find(h);
                return it != m_shares.end() ? it->second.index->work : uint288();
            },
            [this](const hash_t& h) -> uint288 {
                auto it = m_shares.find(h);
                return it != m_shares.end() ? it->second.index->min_work : uint288();
            }
        );
    }

    ~ShareChain()
    {
        for (auto& [h, cd] : m_shares)
        {
            cd.share.destroy();
            delete cd.index;
        }
    }

    /// Release indexes and clear maps without freeing share data.
    /// Use when this chain borrows raw share pointers owned by another chain.
    void clear_unowned()
    {
        for (auto& [h, cd] : m_shares)
            delete cd.index;
        m_shares.clear();
        m_reverse.clear();
        m_heads.clear();
        m_tails.clear();
        m_skip_list.clear();
        m_view.clear();
        bump_generation();
    }

public:
    // Reverse map: prev_hash → set of children hashes.
    // Equivalent to p2pool's tracker.reverse child map.
    // Enables O(1) child lookup instead of O(N) scan.
    const auto& get_reverse() const { return m_reverse; }

private:
    std::unordered_map<hash_t, chain_data, hasher_t> m_shares;
    std::unordered_map<hash_t, std::set<hash_t>, hasher_t> m_reverse;

    std::unordered_map<hash_t, hash_t, hasher_t> m_heads;
    std::unordered_map<hash_t, std::set<hash_t>, hasher_t> m_tails;

    // ─── Signal system (matches p2pool Twisted Event pattern) ──────────
    // Three removal signals (as in p2pool's Tracker):
    //   removed         — fired for ALL removals
    //   remove_special  — tail with ≤1 child removed
    //   remove_special2 — tail with >1 child removed
    //         TrackerSkipList subscribes: removed.watch_weakref(self, lambda self, item: self.forget_item(item.hash))
    //         On remove: removed.happened(item) → forget_item clears only that hash from skips{}
    //
    // c2pool: ShareChain fires signals, AccWorkCache subscribes.
    // Signals use std::function callbacks (equivalent to Twisted Event.watch).
public:
    using signal_fn = std::function<void(const hash_t&)>;

    // Register a callback for share removal events.
    // Returns an ID for unwatch (matches Event.watch → id pattern).
    uint64_t on_removed(signal_fn fn) {
        auto id = m_signal_id_gen++;
        m_removed_watchers[id] = std::move(fn);
        return id;
    }
    uint64_t on_remove_special(signal_fn fn) {
        auto id = m_signal_id_gen++;
        m_remove_special_watchers[id] = std::move(fn);
        return id;
    }
    uint64_t on_remove_special2(signal_fn fn) {
        auto id = m_signal_id_gen++;
        m_remove_special2_watchers[id] = std::move(fn);
        return id;
    }

private:
    uint64_t m_signal_id_gen{0};
    std::unordered_map<uint64_t, signal_fn> m_removed_watchers;
    std::unordered_map<uint64_t, signal_fn> m_remove_special_watchers;
    std::unordered_map<uint64_t, signal_fn> m_remove_special2_watchers;

    void fire_removed(const hash_t& hash) {
        for (auto& [id, fn] : m_removed_watchers) {
            try { fn(hash); } catch (...) {}
        }
    }
    void fire_remove_special(const hash_t& hash) {
        for (auto& [id, fn] : m_remove_special_watchers) {
            try { fn(hash); } catch (...) {}
        }
    }
    void fire_remove_special2(const hash_t& hash) {
        for (auto& [id, fn] : m_remove_special2_watchers) {
            try { fn(hash); } catch (...) {}
        }
    }

    // ─── Skip list for O(log n) get_nth_parent (p2pool DistanceSkipList) ──
    chain::DistanceSkipList<hash_t, hasher_t> m_skip_list;
    // Pointer to parent chain's skip list (SubsetTracker pattern).
    // If set, get_nth_parent uses parent's skip list (shared navigation).
    // get_nth_parent_hash is delegated to the parent skip list (p2pool SubsetTracker design).
    chain::DistanceSkipList<hash_t, hasher_t>* m_parent_skip_list{nullptr};

    // ─── TrackerView for cached get_height/get_work/get_last ──────────
    // TrackerView: caches forward-walk deltas (p2pool tracker-view design).
    // Height is MUTABLE — cache updated when shares are removed.
    chain::TrackerView<hash_t, uint288, hasher_t> m_view;

    // Test-only: get_chain's bounds check by a full get_height walk, as before
    // has_depth (set_legacy_get_chain_bound_for_test).
    bool m_legacy_get_chain_bound{false};

    // Structural generation (generation()). Every member that changes
    // m_shares, m_reverse, m_heads or m_tails calls bump_generation() (pinned
    // by chain_generation_test.cpp).
    std::atomic<uint64_t> m_generation{0};
    void bump_generation() { m_generation.fetch_add(1, std::memory_order_release); }

    void calculate_head_tail(hash_t head, hash_t tail, index_t* /*index*/)
    {
        // C++ implementation of the p2pool sharechain add() logic.
        // Two independent resolutions + uniform map update.
        // The old 4-case if/elif pattern failed when tail (prev_hash) was a
        // mid-chain share (not a head): it fell to NEW_FORK, creating a
        // spurious disconnected tail.  p2pool resolves through mid-chain
        // shares via get_last(), keeping all forks rooted at a common tail.
        //
        // head = new share's hash, tail = new share's prev_hash

        // Step 1 (p2pool lines 257-260): If head was already a tail
        // (children arrived before parent), gather all heads above it.
        std::set<hash_t> heads_set;
        if (m_tails.contains(head))
        {
            heads_set = m_tails[head];
            m_tails.erase(head);
        }
        else
        {
            heads_set.insert(head);
        }

        // Step 2 (p2pool lines 262-265): Resolve the actual tail.
        // If prev_hash is a current head → use its deep tail.
        // Otherwise → walk the chain to find the real root.
        hash_t resolved_tail;
        if (m_heads.contains(tail))
        {
            resolved_tail = m_heads[tail];
            m_heads.erase(tail);
        }
        else
        {
            // get_last() walks m_shares via prev_hash until a hash NOT in
            // the tracker is reached.  If tail is mid-chain → finds real
            // root.  If tail is not in tracker → returns tail itself.
            resolved_tail = get_last(tail);
        }

        // Step 3 (p2pool lines 270-272): Update tails map.
        m_tails[resolved_tail].insert(heads_set.begin(), heads_set.end());
        if (m_tails[resolved_tail].contains(tail))
            m_tails[resolved_tail].erase(tail);

        // Step 4 (p2pool lines 274-275): Update heads map.
        for (auto& h : heads_set)
            m_heads[h] = resolved_tail;
        bump_generation();

        // Diagnostic: log first 200 additions to verify case distribution.
        static int add_log_count = 0;
        if (add_log_count++ < 200) {
            std::fprintf(stderr, "[forest-add] hash=%.16s prev=%.16s resolved_tail=%.16s heads=%zu tails=%zu\n",
                         head.GetHex().c_str(), tail.GetHex().c_str(),
                         resolved_tail.GetHex().c_str(),
                         m_heads.size(), m_tails.size());
        }
    }

public:
    template <typename ShareT>
    void add(ShareT* share)
    {
        static_assert(is_share_type<ShareT>, "In ShareChain can be added only BaseShare types!");

        // index
        auto index = new index_t(share);
        // share_variants
        share_t share_var; share_var = share;

        calculate_head_tail(share->m_hash, share->m_prev_hash, index);
        m_shares[share->m_hash] = chain_data{index, share_var};
        // Maintain reverse map (prev → children).
        // p2pool adds unconditionally (including None/null prev_hash).
        // The null key is needed for tail pruning: clean_tracker Step 3 calls
        // reverse.find(tail) where tail may be the genesis share's null prev_hash.
        m_reverse[share->m_prev_hash].insert(share->m_hash);
        bump_generation();

        // p2pool DistanceSkipList: no explicit build needed at add time.
        // Skip pointers are built lazily during get_nth_parent queries.
        // forget_item is called on removal (via removed signal in constructor).
    }

    void add(share_t share)
    {
        share.USE(add);
    }

    chain_data& get(const hash_t& hash)
    {
        if (m_shares.contains(hash))
            return m_shares[hash];
        else
            throw std::out_of_range("Hash out of chain!");
    }

    index_t* get_index(const hash_t& hash)
    {
        return get(hash).index;
    }

    share_t& get_share(const hash_t& hash)
    {
        return get(hash).share;
    }
    
    bool contains(hash_t&& hash)
    {
        return m_shares.contains(hash);
    }

    bool contains(const hash_t& hash) const
    {
        return m_shares.contains(hash);
    }

    const auto& get_heads() const { return m_heads; }
    const auto& get_tails() const { return m_tails; }

    // ─── Serializable chain-topology surface (p2pool /web/*heads,*tails parity) ──
    // Read-only, additive projections of the existing forest maps into a flat,
    // serializable list of hashes. Used by the /web/heads, /web/tails,
    // /web/verified_heads, /web/verified_tails transparency endpoints (the same
    // ShareChain instance is `chain` for the raw sets and `verified` for the
    // verified sets). These derive purely from m_heads/m_tails — they rename or
    // remove nothing and touch no selection, weighting, or money path.

    /// Head hashes: the set of chain-tip hashes (keys of m_heads).
    std::vector<hash_t> head_hashes() const
    {
        std::vector<hash_t> out;
        out.reserve(m_heads.size());
        for (const auto& kv : m_heads)
            out.push_back(kv.first);
        return out;
    }

    /// Tail hashes: the set of chain-root anchors — the missing-parent hash each
    /// fork descends from (keys of m_tails).
    std::vector<hash_t> tail_hashes() const
    {
        std::vector<hash_t> out;
        out.reserve(m_tails.size());
        for (const auto& kv : m_tails)
            out.push_back(kv.first);
        return out;
    }
    size_t size() const { return m_shares.size(); }

    int32_t get_height(const hash_t& hash)
    {
        // Walk via m_shares[tail] hash lookup — matches p2pool's
        // get_delta_to_last(). O(n) but n ≤ 2*CHAIN_LENGTH.
        int32_t h = 0;
        hash_t cur = hash;
        while (!cur.IsNull() && m_shares.contains(cur))
        {
            ++h;
            cur = m_shares[cur].index->tail;
            if (h > static_cast<int32_t>(m_shares.size())) {
                // Cycle detected — walk exceeded total share count
                std::fprintf(stderr, "[get_height] CYCLE at h=%d shares=%zu hash=%.16s\n",
                             h, m_shares.size(), hash.GetHex().c_str());
                break;
            }
        }
        return h;
    }

    hash_t get_last(const hash_t& hash)
    {
        // Walk via tail until we reach a hash NOT in the chain.
        hash_t cur = hash;
        int steps = 0;
        while (!cur.IsNull() && m_shares.contains(cur))
        {
            cur = m_shares[cur].index->tail;
            if (++steps > 100000)
                break; // cycle guard
        }
        return cur;
    }

    struct height_and_last
    {
        int32_t height;
        hash_t last;
    };

    height_and_last get_height_and_last(const hash_t& item)
    {
        return {get_height(item), get_last(item)};
    }

    hash_t get_nth_parent_key(const hash_t& hash, int32_t n) const
    {
        // Walk n steps via tail (prev_hash) lookup. O(n) fallback.
        hash_t cur = hash;
        for (int i = 0; i < n; i++)
        {
            if (cur.IsNull())
                throw std::invalid_argument("get_nth_parent_key: chain too short");
            auto it = m_shares.find(cur);
            if (it == m_shares.end())
                throw std::invalid_argument("get_nth_parent_key: chain too short");
            cur = it->second.index->tail;
        }
        return cur;
    }

    bool is_child_of(const hash_t& item, const hash_t& possible_child)
    {
        if (item == possible_child)
            return true;
        
        auto [height, last] = get_height_and_last(item);
        auto [child_height, child_last] = get_height_and_last(possible_child);

        if (last != child_last)
            return false;

        auto height_up = child_height - height;
        return height_up >= 0 && get_nth_parent_key(possible_child, height_up) == item;
    }

    // ─── Navigation via Bitcoin Core skip list ──────────────────────
    // O(log n) ancestor lookup. O(1) height lookup.
    // Matches p2pool's SubsetTracker + DistanceSkipList pattern.

    /// Current chain depth — O(n) walk from hash to chain end.
    // ─── Navigation via TrackerView + Skip List ──────────────────────
    // TrackerView: cached get_height/get_work/get_last.
    // Skip list: O(log n) get_nth_parent (Bitcoin Core chain.cpp)

    /// Height via TrackerView — cached, MUTABLE after pruning.
    /// Matches p2pool: tracker.get_height() → get_delta_to_last().height
    int32_t get_acc_height(const hash_t& hash)
    {
        if (!m_shares.contains(hash)) return 0;
        return m_view.get_height(hash);
    }

    /// Work via TrackerView — cached.
    /// Matches p2pool: tracker.get_work() → get_delta_to_last().work
    uint288 get_work(const hash_t& hash)
    {
        if (!m_shares.contains(hash)) return uint288();
        return m_view.get_work(hash);
    }

    /// Min work via TrackerView — cached.
    uint288 get_min_work(const hash_t& hash)
    {
        if (!m_shares.contains(hash)) return uint288();
        return m_view.get_min_work(hash);
    }

    /// Delta work between two shares.
    uint288 get_delta_work(const hash_t& newer, const hash_t& older)
    {
        return get_work(newer) - get_work(older);
    }

    /// Full delta between two shares via TrackerView.
    /// Matches p2pool: tracker.get_delta(item, ancestor)
    /// = get_delta_to_last(item) - get_delta_to_last(ancestor)
    auto get_delta(const hash_t& item, const hash_t& ancestor)
    {
        return m_view.get_delta(item, ancestor);
    }

    /// Delta from share to chain end via TrackerView.
    /// Matches p2pool: tracker.get_delta_to_last(hash)
    auto get_delta_to_last(const hash_t& hash)
    {
        return m_view.get_delta_to_last(hash);
    }

    /// O(log n) ancestor lookup via p2pool DistanceSkipList.
    /// Matches p2pool: tracker.get_nth_parent_hash(hash, n)
    /// If parent chain is set (SubsetTracker pattern), uses parent's skip list.
    /// p2pool: SubsetTracker.get_nth_parent_hash = subset_of.get_nth_parent_hash
    hash_t get_nth_parent_via_skip(const hash_t& hash, int32_t n) const
    {
        if (m_parent_skip_list)
            return m_parent_skip_list->get_nth_parent(hash, n);
        return m_skip_list.get_nth_parent(hash, n);
    }

    /// Set parent chain for SubsetTracker pattern.
    /// p2pool: SubsetTracker.get_nth_parent_hash = subset_of.get_nth_parent_hash
    /// The verified chain shares the main chain's skip list for navigation.
    void set_parent_chain(ShareChain* parent) {
        if (parent)
            m_parent_skip_list = &parent->m_skip_list;
    }

    /// A counter that changes whenever the chain's structure changes: a share
    /// added (add), removed (remove, trim) or all dropped (clear_unowned).
    /// Equal values read under one lock discipline mean the same shares with
    /// the same links. Read with acquire; changed with release, under the
    /// owner's exclusive lock.
    uint64_t generation() const { return m_generation.load(std::memory_order_acquire); }

    
    class Iterator
    {
        using data_t = std::unordered_map<hash_t, chain_data, hasher_t>;
    private:
        typename data_t::iterator m_it;
        ShareChain& m_chain;

    public:
        auto& operator*() 
        {
            return *m_it;
        }

        Iterator& operator++() 
        {
            m_it = m_chain.m_shares.find(m_it->second.index->tail);
            return *this;
        }

        bool operator!=(const Iterator& other) const 
        {
            return m_it != other.m_it;
        }

        Iterator(ShareChain& chain, typename data_t::iterator it) : m_chain(chain), m_it(it) { }
    };

    class ChainView
    {
    private:
        using data_t = std::unordered_map<hash_t, chain_data, hasher_t>;

        ShareChain& m_chain;
        hash_t m_start;
        size_t m_count;

    public:
        ChainView(ShareChain& chain, hash_t start, size_t n) : m_chain(chain), m_start(start), m_count(n) { }

        // Counter-based iterator: O(1) construction, O(1) per step.
        // Replaces old end() which was O(n) — walked the entire chain.
        class CIterator
        {
            ShareChain& m_chain;
            typename data_t::iterator m_it;
            size_t m_remaining;
        public:
            CIterator(ShareChain& chain, typename data_t::iterator it, size_t rem)
                : m_chain(chain), m_it(it), m_remaining(rem) { }

            std::pair<hash_t, chain_data&> operator*()
            {
                return {m_it->first, m_it->second};
            }

            CIterator& operator++()
            {
                if (m_remaining > 0) {
                    --m_remaining;
                }
                if (m_remaining == 0) {
                    m_it = m_chain.m_shares.end();
                } else if (m_it != m_chain.m_shares.end()) {
                    // Follow tail (= prev_hash) to the next share.
                    // Works across new_fork segment boundaries: even when
                    // index->prev is null, tail is still the share's prev_hash.
                    auto tail = m_it->second.index->tail;
                    if (!tail.IsNull())
                        m_it = m_chain.m_shares.find(tail);
                    else {
                        m_it = m_chain.m_shares.end();
                        m_remaining = 0;
                    }
                } else {
                    m_it = m_chain.m_shares.end();
                    m_remaining = 0;
                }
                return *this;
            }

            bool operator!=(const CIterator& other) const
            {
                return m_it != other.m_it;
            }
        };

        CIterator begin()
        {
            return CIterator(m_chain, m_chain.m_shares.find(m_start), m_count);
        }

        CIterator end()
        {
            return CIterator(m_chain, m_chain.m_shares.end(), 0);
        }
    };

    /// True iff the walk from `hash` along prev links passes at least n shares
    /// that are present: the predicate `!(n > get_height(hash))`, computed by
    /// walking at most n steps instead of the whole chain.
    ///
    /// Same value for every input. get_height(hash) is min(L, size()+1), where
    /// L is the number of leading positions of the walk that are non-null and
    /// present (L is unbounded only on a prev-link cycle, where get_height's
    /// guard stops at size()+1). For n <= size() the predicate is n <= L, which
    /// is exactly "the first n positions are non-null and present". For
    /// n > size() the old expression is evaluated as it was (a full walk, its
    /// cycle guard and stderr line included): no acyclic walk is that long.
    bool has_depth(const hash_t& hash, uint64_t n)
    {
        if (n > static_cast<uint64_t>(m_shares.size()))
            return !(n > static_cast<uint64_t>(get_height(hash)));
        hash_t cur = hash;
        for (uint64_t i = 0; i < n; ++i)
        {
            if (cur.IsNull())
                return false;
            auto it = m_shares.find(cur);
            if (it == m_shares.end())
                return false;
            cur = it->second.index->tail;
        }
        return true;
    }

    /// The previous bounds check, kept for the differential tests (old against
    /// new code in one process). Production never sets it.
    void set_legacy_get_chain_bound_for_test(bool on) { m_legacy_get_chain_bound = on; }

    ChainView get_chain(const hash_t& hash, uint64_t n)
    {
        const bool too_short = m_legacy_get_chain_bound
            ? (n > static_cast<uint64_t>(get_height(hash)))
            : !has_depth(hash, n);
        if (too_short)
        {
            throw std::invalid_argument("n > height for this hash in get_chain!");
        }

        return ChainView(*this, hash, n);
    }

    /// Remove all shares beyond max_size from the chain starting at head.
    /// Walks the prev-pointer chain, cuts at the boundary, subtracts the
    /// evicted accumulated index data, and frees the removed shares.
    /// Returns the number of shares removed.
    /// @param owns_data When true (default) the evicted share data is
    ///        destroyed.  Set to false for chains that borrow share
    ///        pointers from another chain (e.g. verified borrows from chain).
    /// @param evicted_hashes If non-null, hashes of removed shares are appended here.
    /// @param deferred_destroy If non-null, share variants are moved here instead of
    ///        destroyed. Caller must call destroy() on each after cascade cleanup.
    size_t trim(const hash_t& head, size_t max_size, bool owns_data = true,
                std::vector<hash_t>* evicted_hashes = nullptr,
                std::vector<share_t>* deferred_destroy = nullptr)
    {
        if (!m_shares.contains(head) || max_size == 0)
            return 0;

        // Walk from head toward tail via hash lookup, collect all hashes
        std::vector<hash_t> chain_hashes;
        hash_t cur = head;
        while (!cur.IsNull() && m_shares.contains(cur))
        {
            chain_hashes.push_back(cur);
            cur = m_shares[cur].index->tail;
        }

        if (chain_hashes.size() <= max_size)
            return 0;

        // chain_hashes[max_size-1] = boundary (kept, new deepest share)
        hash_t boundary_hash = chain_hashes[max_size - 1];
        hash_t new_tail_ref = m_shares[boundary_hash].index->tail;

        // Update head/tail tracking
        hash_t old_tail_ref = m_heads[head];
        m_heads[head] = new_tail_ref;
        if (m_tails.contains(old_tail_ref))
        {
            m_tails[old_tail_ref].erase(head);
            if (m_tails[old_tail_ref].empty())
                m_tails.erase(old_tail_ref);
        }
        m_tails[new_tail_ref].insert(head);

        // Remove evicted shares (from max_size onward)
        std::vector<hash_t> to_remove(chain_hashes.begin() + max_size, chain_hashes.end());
        for (auto& h : to_remove)
        {
            m_heads.erase(h);
            m_tails.erase(h);
            auto it = m_shares.find(h);
            if (it != m_shares.end())
            {
                // Remove h from its parent's reverse entry
                auto& t = it->second.index->tail;
                if (!t.IsNull()) {
                    auto pr = m_reverse.find(t);
                    if (pr != m_reverse.end()) {
                        pr->second.erase(h);
                        if (pr->second.empty()) m_reverse.erase(pr);
                    }
                }
                // Fire removed signal while share is still in m_shares
                // (handlers call make_element_delta which needs m_get_prev_fn)
                fire_removed(h);
                // Do NOT erase m_reverse[h] — kept children (e.g. boundary)
                // still have prev_hash = h and need this entry. The first
                // evicted item's reverse entry points to boundary_hash.
                if (deferred_destroy && owns_data)
                    deferred_destroy->push_back(std::move(it->second.share));
                else if (owns_data)
                    it->second.share.destroy();
                delete it->second.index;
                m_shares.erase(it);
            }
        }
        bump_generation();

        if (evicted_hashes)
            evicted_hashes->insert(evicted_hashes->end(), to_remove.begin(), to_remove.end());

        return to_remove.size();
    }

    /// Remove a single share from the chain.
    /// C++ implementation of the p2pool sharechain remove() logic:
    /// a 4-branch structure with removal signals fired at the branch points.
    bool remove(const hash_t& hash, bool owns_data = true)
    {
        // ── DIAG: bucket-chain capture at entry ──
        // Purpose: on a future clean_tracker freeze (contabo 2026-04-21 hit a
        // 40s spin inside unordered_map::_M_find_before_node at bucket 2332),
        // we need to see the hashtable's shape at each remove attempt. If a
        // bucket starts with a very long chain, it is suspect for either a
        // cycle or pathological clustering. Cheap (O(1)) and only fires inside
        // clean_tracker so volume is low.
        auto _t0_ns = std::chrono::steady_clock::now();
        const auto _bucket = m_shares.bucket(hash);
        const auto _bucket_sz = m_shares.bucket_size(_bucket);
        const auto _total = m_shares.size();
        const auto _nbuckets = m_shares.bucket_count();
        if (_bucket_sz > 50 || _total > 100000 || m_shares.load_factor() > 2.0f) {
            std::fprintf(stderr,
                "[forest::remove ENTRY] hash=%.16s bucket=%zu bucket_sz=%zu "
                "total=%zu buckets=%zu load_factor=%.3f\n",
                hash.GetHex().c_str(), _bucket, _bucket_sz,
                _total, _nbuckets, m_shares.load_factor());
        }

        auto it = m_shares.find(hash);
        if (it == m_shares.end())
            return false;

        index_t* idx = it->second.index;
        hash_t share_tail = idx->tail; // delta.tail = prev_hash

        // p2pool line 289: children = self.reverse.get(delta.head, set())
        // Only used in branch 4 (is_child_of), but read upfront like p2pool.
        // Note: if hash is a head, children is empty (adding a child removes head status).

        bool is_head = m_heads.contains(hash);
        bool tail_in_tails = m_tails.contains(share_tail);

        // ── 4-branch logic ──
        // Reverse map is NOT modified yet — sibling counts are accurate.
        static int remove_log = 0;
        int branch = 0;

        if (is_head && tail_in_tails)
        {
            // Branch 1 (p2pool line 291-295): head in heads AND tail in tails
            // Item bridges two segment boundaries — just disconnect.
            hash_t tail = m_heads[hash];        // deep tail of head's chain segment
            m_heads.erase(hash);
            m_tails[tail].erase(hash);
            if (m_tails[share_tail].empty())
                m_tails.erase(share_tail);
            branch = 1;
        }
        else if (is_head)
        {
            // Branch 2 (p2pool line 296-303): head in heads (but tail NOT in tails)
            // Head removal — promote parent if this was the only child.
            hash_t tail = m_heads[hash];        // deep tail
            m_heads.erase(hash);
            m_tails[tail].erase(hash);

            // p2pool line 299: if self.reverse[delta.tail] != set([delta.head]):
            //     pass  # has sibling
            // else: promote parent to head
            auto rev_it = m_reverse.find(share_tail);
            bool only_child = (rev_it != m_reverse.end()
                               && rev_it->second.size() == 1
                               && rev_it->second.count(hash) == 1);

            if (only_child) {
                // p2pool line 302-303: parent becomes new head
                m_tails[tail].insert(share_tail);
                m_heads[share_tail] = tail;
            } else {
                // Has siblings — clean up empty tail entry.
                // p2pool ignores empty sets (falsy in Python); C++ keeps them.
                if (m_tails[tail].empty())
                    m_tails.erase(tail);
            }
            branch = only_child ? 22 : 21; // 22=promoted, 21=has siblings
        }
        else if (tail_in_tails)
        {
            // Branches 3 & 4 (p2pool line 304-321): tail in tails (tail-child removal)
            // Reverse map NOT yet modified — sibling count is accurate.
            auto rev_it = m_reverse.find(share_tail);
            size_t sibling_count = (rev_it != m_reverse.end()) ? rev_it->second.size() : 0;

            if (sibling_count <= 1)
            {
                // Branch 3 (p2pool line 304-310): sole child
                auto heads_above = m_tails[share_tail];
                m_tails.erase(share_tail);
                for (auto& h : heads_above)
                    m_heads[h] = hash;              // p2pool: self.heads[head] = delta.head
                m_tails[hash] = std::move(heads_above);

                fire_remove_special(hash);          // p2pool line 310
                branch = 3;
            }
            else
            {
                // Branch 4 (p2pool line 311-321): multiple siblings
                // Find heads that pass through this item.
                // p2pool: heads = [x for x in self.tails[delta.tail]
                //                  if self.is_child_of(delta.head, x)]
                std::set<hash_t> my_heads;
                for (auto& h : m_tails[share_tail]) {
                    if (is_child_of(hash, h))
                        my_heads.insert(h);
                }

                // p2pool line 313-315: remove my heads from parent's tail entry
                for (auto& h : my_heads)
                    m_tails[share_tail].erase(h);
                if (m_tails[share_tail].empty())
                    m_tails.erase(share_tail);

                // p2pool line 316-317: reassign my heads to point through me
                for (auto& h : my_heads)
                    m_heads[h] = hash;
                // p2pool line 319: self.tails[delta.head] = set(heads)
                m_tails[hash] = std::move(my_heads);

                fire_remove_special2(hash);         // p2pool line 321
                branch = 4;
            }
        }
        else
        {
            // p2pool line 323: raise NotImplementedError()
            // Share doesn't match any safe removal pattern — it still has
            // children that depend on it.  p2pool aborts the removal here;
            // c2pool must do the same to keep the parent chain intact for
            // the skip list and TrackerView.
            std::fprintf(stderr, "[forest::remove] ABORT — share has dependents (p2pool NotImplementedError) hash=%.16s\n",
                         hash.GetHex().c_str());
            return false;
        }

        if (remove_log++ < 50 || branch == 99) {
            // Diagnostic: log first 50 removals + all unexpected states
            auto heads_sz = m_heads.size();
            auto tails_sz = m_tails.size();
            auto items_sz = m_shares.size();
            std::fprintf(stderr, "[forest::remove] hash=%.16s branch=%d heads=%zu tails=%zu items=%zu\n",
                         hash.GetHex().c_str(), branch, heads_sz, tails_sz, items_sz);
        }

        // ── Cleanup ──

        // Remove hash from parent's reverse entry — AFTER branch logic.
        {
            auto pr = m_reverse.find(share_tail);
            if (pr != m_reverse.end()) {
                pr->second.erase(hash);
                if (pr->second.empty()) m_reverse.erase(pr);
            }
        }
        // NOTE: Do NOT erase m_reverse[hash] — hash may now be a tail boundary
        // (branches 3/4) and its children still need reverse[hash] entries.

        // p2pool line 330: self.removed.happened(item)
        // Must fire while share is still in m_shares (c2pool handlers call
        // make_element_delta which looks up prev_hash via m_shares).
        fire_removed(hash);

        // Free share data and index (p2pool line 325: self.items.pop)
        if (owns_data)
            it->second.share.destroy();
        delete idx;
        m_shares.erase(it);
        bump_generation();

        // ── DIAG: remove wall time. Anything over 50 ms inside a single
        // remove() on a healthy chain is suspect and worth capturing.
        const auto _elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - _t0_ns).count();
        if (_elapsed_us > 50000) {
            std::fprintf(stderr,
                "[forest::remove SLOW] hash=%.16s branch=%d elapsed_ms=%.3f "
                "bucket=%zu bucket_sz=%zu total=%zu load=%.3f\n",
                hash.GetHex().c_str(), branch, _elapsed_us / 1000.0,
                _bucket, _bucket_sz, m_shares.size(), m_shares.load_factor());
        }
        return true;
    }

    void debug()
    {
        std::cout << "m_heads: {";
        for (auto& [hash, value] : m_heads)
        {
            std::cout << " " << hash << ":" << value << "; ";
        }

        std::cout << "}, m_tails: {";
        for (auto& [hash, values] : m_tails)
        {
            std::cout << " " << hash << ": [ ";
            for (auto& value : values)
                std::cout << value << " ";
            std::cout << "]; ";
        }
        std::cout << "}\n";
    }

    /*
    
    [~]void remove(hash_t&& key);
        [+]sum_to_last get_sum_to_last(hash_t hash);
        [-]sum_element get_sum_for_element(const hash_t& hash);
        [+]int32_t get_height(hash_t&& hash);
        [+]hash_type get_last(hash_t&& hash);
        [+]height_and_last get_height_and_last(hash_t&& item);
        [+]bool is_child_of(hash_t&& item, hash_t&& possible_child);
        [+]hash_type get_nth_parent_key(hash_t&& hash, int32_t n) const;
        [+]std::function<bool(hash_type&)> get_chain(hash_t&& hash, uint64_t n)
        [+]sum_element get_sum(hash_type item, hash_type ancestor)
    */
};

} // namespace chain