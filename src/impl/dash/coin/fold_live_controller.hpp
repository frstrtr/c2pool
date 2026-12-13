// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// DASH daemonless — LIVE tip-tracking controller for the full-history replay
// UTXO fold (PR-C1, --embedded-fold-live).
//
// The replay UTXO fold (replay_utxo_fold.hpp) is a strict left fold of the
// whole chain into a dashd-equivalent coin set, gate-proven byte-equal to
// dashd's `gettxoutsetinfo hash_serialized_2`. Opened alone it is a SNAPSHOT
// frozen at its resume cursor R: a coin unspent at R but spent on-chain in
// (R, tip] would still read UNSPENT, which — if that stale answer priced a
// mempool tx — could select a double-spend of an already-confirmed input and
// lose a block. dashd never has this problem because its CCoinsViewCache is
// kept AT the tip: ConnectBlock applies each connected block (spending inputs,
// adding outputs) and DisconnectBlock undoes on a reorg.
//
// This controller ports exactly those two halves onto the fold so it becomes a
// true tip-tracking view, and adds a fail-closed serving guard:
//
//   * ADVANCE (dashd ConnectBlock): on_block_connected() applies each block of
//     the served chain to the fold in ascending, no-gap order, advancing R
//     toward the tip.
//     It also retains the block body in a bounded ring so the undo half can key
//     the spent-coin restore, exactly like dashd hands DisconnectBlock the block
//     it is undoing.
//
//   * UNDO (dashd DisconnectBlock): handle_reorg() walks the fold cursor down
//     over every orphaned tip block — using the retained body — until the fork
//     point (the first height whose switched-chain hash already matches the
//     fold's block there). A reorg deeper than the retained window fails closed
//     (marks the view stranded) rather than leaving a wrong coin unspent. This
//     mirrors PR-B's MinedCommitmentIndex connect+undo halves.
//
//   * AT-TIP SERVING GUARD (belt-and-suspenders): at_tip() answers true ONLY
//     when the fold is caught up to the serve tip AND its tip block is the one
//     on the served chain at that height. The mempool consults the fold for
//     pricing/viability ONLY when this holds; behind tip (cold start, a gap in
//     the live feed, mid-reorg, or a stranded view) it withholds, which is
//     byte-identical to master's fee-unknown exclusion — never a bad block.
//
// One std::mutex serialises every fold touch (advance / undo / serve-path read)
// so the io-thread block feed and any serve-path reader cannot tear the fold's
// in-memory overlay. Constructed only under --embedded-fold-live; absent, the
// fold is never opened and this class is never instantiated — the fee path and
// pin gate are byte-identical to master.

#include "block.hpp"                 // BlockType / BlockHeaderType
#include "replay_utxo_fold.hpp"      // dash::coin::replay::ReplayUtxoFold

#include <impl/dash/crypto/hash_x11.hpp>

#include <core/coin/utxo.hpp>        // core::coin::Coin / Outpoint
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

namespace dash {
namespace coin {

class FoldLiveController {
public:
    using Coin       = ::core::coin::Coin;
    using Outpoint   = ::core::coin::Outpoint;
    using ReplayFold = ::dash::coin::replay::ReplayUtxoFold;
    // Canonical (served-chain) block hash at a height — supplied by the caller
    // from the header chain. std::nullopt when the height is not indexed.
    using HashAtFn   = std::function<std::optional<uint256>(uint32_t)>;

    explicit FoldLiveController(std::shared_ptr<ReplayFold> fold)
        : m_fold(std::move(fold))
    {
        // Retain at most one undo window of block bodies (bounded, same window
        // the fold keeps its undo records over): a reorg deeper than this is
        // handled fail-closed, not by unbounded body retention.
        if (m_fold) m_body_ring_cap = m_fold->undo_window();
    }

    // ── ADVANCE (dashd ConnectBlock) ───────────────────────────────────────
    // Apply one connected block to the fold, tracking the tip. Idempotent
    // redelivery and out-of-order/gap deliveries are handled by the fold's own
    // strict in-order contract (a gap is REFUSED and the fold simply stays
    // behind tip, which the serving guard treats as "not caught up"). Returns
    // whatever the fold returned (true = advanced or idempotently acked).
    bool on_block_connected(const BlockType& block, uint32_t height)
    {
        std::lock_guard<std::mutex> lk(m_mu);
        if (!m_fold) return false;
        const uint256 hash = block_identity(block);
        // Every body is kept in the roll-forward cache first: a body the gate
        // declines now (its branch is not served yet) or the fold refuses as a
        // gap (it arrived before its parent) is folded later by drain_locked,
        // after a reorg back or once the missing parent lands. block_connected
        // fires once per body, so the cache is the only copy of such a body.
        // A body already folded (held in the undo ring under the same
        // identity) is a redelivery: full_block fires on every body that binds
        // to its header, with no dedupe. It is not cached again, so each body
        // is in one place and does not crowd out a body the drain still needs.
        auto folded = m_bodies.find(height);
        if (folded == m_bodies.end() || !(block_identity(folded->second) == hash))
            stash_locked(height, hash, block);
        // The fold folds only the served chain's block at each height:
        // block_connected also fires for side-branch bodies whose header is
        // known, and those are not folded.
        bool ok = false;
        bool served = true;
        if (m_canonical_hash_at) {
            const auto want = m_canonical_hash_at(height);
            if (!want || !(*want == hash)) {
                ++m_gate_drops;
                m_last_drop_height = height;
                served = false;
            }
        }
        if (served) {
            ok = m_fold->on_replay_block(height, hash, block);
            if (!ok) {
                ++m_refusals;
                m_last_refusal = m_fold->refusal();
            }
            // Retain the body only when it is the block the fold now sits on,
            // so the undo half has exactly the block it must disconnect. A
            // redelivery of a different block at the tip height is acked by
            // the fold but must not replace the retained body.
            if (ok && m_fold->have_cursor() && m_fold->best_height() == height &&
                m_fold->best_hash() == hash)
                retain_folded_locked(height, hash, &block);
        }
        // Drain whatever happened to this body: a declined or refused body can
        // still unblock a cached parent that the served chain now names (for
        // example after a reorg that reached the controller without a
        // handle_reorg). One map lookup when nothing is cached at tip+1.
        drain_locked(m_canonical_hash_at);
        return ok;
    }

    /// The served chain's hash at a height (from the header chain). When set,
    /// on_block_connected folds and retains only blocks of that chain.
    void set_canonical_hash_fn(HashAtFn fn)
    {
        std::lock_guard<std::mutex> lk(m_mu);
        m_canonical_hash_at = std::move(fn);
    }

    // ── UNDO (dashd DisconnectBlock) ───────────────────────────────────────
    // Roll the fold cursor down over the orphaned tail to the fork point.
    // `canonical_hash_at` returns the switched chain's hash at a height. Returns
    // true when the fold tip is consistent with the switched chain afterwards;
    // false (and latches "stranded") when a body outside the retained window
    // would be needed — the serving guard then withholds until a restart /
    // fresh contiguous fold re-establishes chain identity. Never leaves a coin
    // wrongly unspent (fail-closed, the over-withholding direction).
    bool handle_reorg(const HashAtFn& canonical_hash_at)
    {
        std::lock_guard<std::mutex> lk(m_mu);
        if (!m_fold || !m_fold->have_cursor()) return false;
        while (m_fold->best_height() > 0) {
            const uint32_t h = m_fold->best_height();
            const auto want = canonical_hash_at(h);
            if (want && *want == m_fold->best_hash()) {
                drain_locked(canonical_hash_at);  // roll forward on the new chain
                return true;  // fold tip already on the switched chain
            }
            auto it = m_bodies.find(h);
            if (it == m_bodies.end() ||
                !m_fold->disconnect_tip(it->second, block_identity(it->second))) {
                m_reorg_stranded = true;  // fail-closed
                return false;
            }
            // The disconnected body goes back to the roll-forward cache: a
            // reorg back onto it (the flip-and-back pattern) needs it again,
            // and block_connected will not deliver it a second time.
            const uint256 undone = block_identity(it->second);
            stash_locked(h, undone, std::move(it->second));
            m_bodies.erase(it);
        }
        drain_locked(canonical_hash_at);
        return true;
    }

    // ── AT-TIP SERVING GUARD (remediation B) ───────────────────────────────
    // The fold may feed a pricing/viability decision ONLY when it is caught up
    // to `serve_tip` AND its tip block is the served chain's block at that
    // height. Any other state (behind tip, mid-reorg, stranded) => false.
    bool at_tip(uint32_t serve_tip, const HashAtFn& canonical_hash_at) const
    {
        std::lock_guard<std::mutex> lk(m_mu);
        return at_tip_locked(serve_tip, canonical_hash_at);
    }

    // Serve-path coin lookup, self-guarded by at_tip. Returns true and fills
    // `out` only when the fold is at tip AND holds the coin unspent. This is
    // the function handed to the mempool (fold-input pricing) and, at tip, to
    // the pin gate. Off-tip it returns false, which the mempool reads as
    // fee-unknown (byte-identical to master).
    bool resolve_for_serve(const Outpoint& op, Coin& out,
                           uint32_t serve_tip,
                           const HashAtFn& canonical_hash_at) const
    {
        std::lock_guard<std::mutex> lk(m_mu);
        if (!at_tip_locked(serve_tip, canonical_hash_at)) return false;
        return m_fold->get_coin(op, out) && !out.is_spent();
    }

    std::shared_ptr<ReplayFold> fold() const { return m_fold; }
    /// Bodies the served-chain gate declined (side branch, or a height the
    /// header chain does not index yet). A fold that stops advancing while
    /// this grows is waiting for a body that is not on the served chain.
    uint64_t gate_drops() const
    {
        std::lock_guard<std::mutex> lk(m_mu);
        return m_gate_drops;
    }

    /// Bodies held in the roll-forward cache (bounded by the undo window).
    std::size_t pending_bodies() const
    {
        std::lock_guard<std::mutex> lk(m_mu);
        return m_pending_count;
    }
    /// Whether the roll-forward cache holds any body at `height`.
    bool pending_at(uint32_t height) const
    {
        std::lock_guard<std::mutex> lk(m_mu);
        return m_pending.count(height) != 0;
    }

    bool reorg_stranded() const
    {
        std::lock_guard<std::mutex> lk(m_mu);
        return m_reorg_stranded;
    }

    /// One consistent snapshot for logs and the status surface: why the fold
    /// is not advancing, if it is not.
    struct LiveStats {
        uint64_t gate_drops = 0;        // bodies not on the served chain
        uint32_t last_drop_height = 0;
        uint64_t refusals = 0;          // bodies the fold refused (gap, prev mismatch, ...)
        std::string last_refusal;       // the fold's refusal text for the last one
        uint32_t best_height = 0;       // fold tip height (0 = no cursor)
        bool stranded = false;
    };
    LiveStats stats() const
    {
        std::lock_guard<std::mutex> lk(m_mu);
        LiveStats s;
        s.gate_drops = m_gate_drops;
        s.last_drop_height = m_last_drop_height;
        s.refusals = m_refusals;
        s.last_refusal = m_last_refusal;
        s.best_height = (m_fold && m_fold->have_cursor()) ? m_fold->best_height() : 0;
        s.stranded = m_reorg_stranded;
        return s;
    }
    uint32_t best_height() const
    {
        std::lock_guard<std::mutex> lk(m_mu);
        return (m_fold && m_fold->have_cursor()) ? m_fold->best_height() : 0;
    }

private:
    bool at_tip_locked(uint32_t serve_tip, const HashAtFn& canonical_hash_at) const
    {
        if (!m_fold || !m_fold->have_cursor() || m_reorg_stranded) return false;
        const uint32_t fh = m_fold->best_height();
        if (fh < serve_tip) return false;              // not caught up
        const auto want = canonical_hash_at(fh);
        return want.has_value() && *want == m_fold->best_hash();  // chain identity
    }

    static uint256 block_identity(const BlockType& block)
    {
        auto packed = ::pack(static_cast<const BlockHeaderType&>(block));
        return ::dash::crypto::hash_x11(packed.get_span());
    }

    // Roll-forward cache: bodies not folded, by height, then identity. A body
    // lives either here or (once folded) in m_bodies, never in both. Bounded
    // by the undo window. Forward progress comes first: a cached body at or
    // below the fold tip is not on the served chain (a served one would be
    // folded), so those levels go first, lowest height first; only then the
    // levels above the tip, farthest first, so the bodies right after the
    // fold tip are the last to go. The cost is that, under pressure, a body a
    // reorg back would need can be dropped; that fails closed (the fold
    // withholds until the body comes again or a restart).
    void stash_locked(uint32_t height, const uint256& hash, BlockType block)
    {
        auto& level = m_pending[height];
        if (level.emplace(hash, std::move(block)).second)
            ++m_pending_count;
        if (m_pending_count <= m_body_ring_cap) return;
        const uint32_t tip = (m_fold && m_fold->have_cursor()) ? m_fold->best_height() : 0;
        while (m_pending_count > m_body_ring_cap && !m_pending.empty()) {
            auto lowest = m_pending.begin();
            auto victim = (lowest->first <= tip) ? lowest : std::prev(m_pending.end());
            m_pending_count -= victim->second.size();
            m_pending.erase(victim);
        }
    }

    // Move a body just folded at `height` from the cache into the undo ring.
    // If the cache no longer holds it (evicted on arrival), copy `fallback`,
    // so the undo half always has the tip body.
    void retain_folded_locked(uint32_t height, const uint256& hash,
                              const BlockType* fallback = nullptr)
    {
        auto level = m_pending.find(height);
        if (level != m_pending.end()) {
            auto it = level->second.find(hash);
            if (it != level->second.end()) {
                m_bodies[height] = std::move(it->second);
                level->second.erase(it);
                --m_pending_count;
                if (level->second.empty()) m_pending.erase(level);
                prune_bodies_locked();
                return;
            }
        }
        if (fallback) m_bodies[height] = *fallback;
        prune_bodies_locked();
    }

    // Fold cached bodies forward from the fold tip while the next one is
    // there: with a served-chain hash function, the body whose identity is
    // the served chain's hash at that height; without one, the single cached
    // body that links onto the fold tip. The fold's own checks (linkage,
    // contiguity) still apply; the first refusal stops the drain.
    void drain_locked(const HashAtFn& canonical_hash_at)
    {
        // No served-chain function, no drain: a parent-hash link alone cannot
        // tell a body of the served chain from one a reorg just moved back
        // into the cache (it still links onto the fork point).
        if (!canonical_hash_at) return;
        while (m_fold && m_fold->have_cursor()) {
            const uint32_t h = m_fold->best_height() + 1;
            auto level = m_pending.find(h);
            if (level == m_pending.end()) return;
            // Every step is gated: the body must be the served chain's block
            // at this height AND link onto the fold tip (checked here, so the
            // drain's safety does not depend on the fold's linkage option).
            const auto want = canonical_hash_at(h);
            if (!want) return;
            auto it = level->second.find(*want);
            if (it == level->second.end()) return;
            if (!(it->second.m_previous_block == m_fold->best_hash())) return;
            const uint256 id = it->first;
            // `it` stays valid: neither the fold nor the hash function touches
            // m_pending.
            if (!m_fold->on_replay_block(h, id, it->second)) return;
            retain_folded_locked(h, id);
        }
    }

    void prune_bodies_locked()
    {
        // std::map is height-ordered; drop the lowest heights past the cap.
        while (m_bodies.size() > m_body_ring_cap && !m_bodies.empty())
            m_bodies.erase(m_bodies.begin());
    }

    mutable std::mutex             m_mu;
    std::shared_ptr<ReplayFold>    m_fold;
    std::map<uint32_t, BlockType>  m_bodies;             // retained undo bodies
    std::size_t                    m_body_ring_cap = 100;
    bool                           m_reorg_stranded = false;
    HashAtFn                       m_canonical_hash_at;  // unset: no chain gate
    uint64_t                       m_gate_drops = 0;
    uint32_t                       m_last_drop_height = 0;
    uint64_t                       m_refusals = 0;
    std::string                    m_last_refusal;
    std::map<uint32_t, std::map<uint256, BlockType>> m_pending;  // roll-forward cache
    std::size_t                    m_pending_count = 0;
};

} // namespace coin
} // namespace dash
