// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// bch::coin::AblaBlockFeed -- M5: drives the ABLA size feed from the REAL
// block-connect path. This is the wiring that was missing after M5 slice C:
// AblaTracker.record_block_size() existed but nothing called it; the running
// State was only ever exercised by the out-of-tree roundtrip harness. This
// feed closes that gap by subscribing to the embedded daemon's full_block
// event and folding each best-chain block's actual serialized size into the
// tracker.
//
// WHY HERE (full-block / daemon layer, not the header chain):
//   ABLA advances per block by that block's *actual serialized size*, which
//   the headers-only SPV header_chain structurally does not carry (M4 s3 pin /
//   M5 PINNED acceptance item). The size therefore must be fed as full blocks
//   arrive at the embedded-daemon layer -- exactly where interfaces::Node's
//   full_block event fires (p2p_node block + cmpctblock handlers).
//
// BEST-CHAIN ONLY, IN HEIGHT ORDER. Each block's height comes from the
// best-chain HeaderChain index (header sync precedes full-block download). A
// block whose hash is not the best chain's block at its height (unsolicited
// block, side branch, or one whose header has not been indexed yet) is never
// folded: we cannot assign it a trustworthy height.
//
// Bodies may arrive out of height order (several are in flight at once, and a
// tip block can arrive while older bodies are still being fetched). A body
// above cursor+1 is therefore held in a bounded pending map (height -> hash,
// size) and folded once every height below it has been folded; at fold time
// its hash is checked against the best chain again. So arrival order can
// never make the tracker stale. The tracker itself still enforces:
//   height == cursor+1 -> fold (hot path)
//   height <= cursor   -> idempotent ignore (duplicate / replayed old block)
//
// REORGS. reconcile() compares the cursor's hash with the best chain. A reorg
// below the cursor rewinds the tracker to the newest remembered position still
// on the best chain (AblaTracker::REWIND_DEPTH positions); a deeper one
// reanchors at the base anchor (the operator-approved BCHN record on mainnet)
// and the bodies above it are fetched again. Until the cursor reaches the tip
// the template builder uses the 32 MB floor, which ABLA never goes below, so
// a reorg or a missing body can only ever hold the budget at the safe floor.
//
// p2pool-merged-v36 SURFACE: NONE. Identical to abla.hpp / abla_tracker.hpp,
// this governs only the LOCAL build-time block-size budget. It never touches
// PoW hash, share format, coinbase commitment, or PPLNS math -- zero interop
// risk.
//
// PER-COIN ISOLATION: everything here is src/impl/bch/coin/ only. The block
// accessor (full_block event), the height source (HeaderChain), and the sink
// (AblaTracker) are all bch-owned. No bitcoin_family/ or src/core block
// primitive is reached for -- size comes from this module's own block.hpp
// Serialize via pack(), height from this module's own header index.
//
// Build-INERT / source-only: header-only, no impl_bch CMake registration
// (bch stays skip-green; don't race ci-steward).
// ---------------------------------------------------------------------------

#include "abla_tracker.hpp"
#include "block.hpp"
#include "header_chain.hpp"     // bch::coin::block_hash(), HeaderChain
#include "node_interface.hpp"   // bch::interfaces::Node (full_block event)

#include <core/events.hpp>      // Event, EventDisposable
#include <core/pack.hpp>        // pack() -> serialized span
#include <core/uint256.hpp>
#include <core/log.hpp>

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <memory>
#include <optional>

namespace bch {
namespace coin {

/// Subscribes to interfaces::Node::full_block and folds each best-chain block's
/// real serialized size into an AblaTracker. Single-threaded use from the
/// daemon's block-processing context is assumed (mirrors how the header chain
/// advances and how AblaTracker documents its own threading contract).
class AblaBlockFeed {
public:
    /// @param tracker  the ABLA size tracker to feed (daemon-owned; must outlive this).
    /// @param chain    best-chain header index, the height source for received blocks.
    AblaBlockFeed(AblaTracker& tracker, const HeaderChain& chain)
        : m_tracker(tracker), m_chain(chain) {}

    AblaBlockFeed(const AblaBlockFeed&) = delete;
    AblaBlockFeed& operator=(const AblaBlockFeed&) = delete;

    /// Wire this feed to a node's full_block event. The returned subscription
    /// is retained internally and torn down on destruction (or detach()).
    /// Call once, after the node and header chain exist.
    void attach(bch::interfaces::Node& node) {
        m_sub = node.full_block.subscribe(
            [this](const BlockType& block) { on_full_block(block); });
    }

    /// Drop the subscription early (idempotent). Destruction does this anyway.
    void detach() {
        if (m_sub) {
            m_sub->dispose();
            m_sub.reset();
        }
    }

    /// Fold one received full block into the ABLA tracker. Public so the
    /// out-of-tree harness can drive it without a live Event/socket; in
    /// production it is invoked only by the full_block subscription.
    void on_full_block(const BlockType& block) {
        // Identity: SHA256d of the 80-byte header (the hash used for inv/getdata
        // and the key the header index stores).
        const uint256 hash = block_hash(static_cast<const BlockHeaderType&>(block));

        // Height source: the best-chain header index. Not the best chain's block
        // at its height => never folded.
        const auto entry = m_chain.get_header(hash);
        if (!entry) {
            LOG_DEBUG_COIND << "[EMB-BCH] ABLA feed: block " << hash.GetHex().substr(0, 16)
                            << "... header not indexed -- skipped";
            return;
        }
        if (!on_best_chain(entry->height, hash)) {
            ++m_off_best;
            LOG_DEBUG_COIND << "[EMB-BCH] ABLA feed: block " << hash.GetHex().substr(0, 16)
                            << "... at height " << entry->height
                            << " is not on the best chain -- never folded";
            return;
        }

        // Size: the block's ACTUAL serialized byte length via this module's own
        // legacy (no-witness) block Serialize. This is the consensus serialized
        // size ABLA folds through NextBlockState.
        const uint64_t serialized_size =
            static_cast<uint64_t>(pack(block).size());

        reconcile();
        if (entry->height > m_tracker.cursor_height())
            hold(entry->height, hash, block.m_previous_block, serialized_size);
        drain();

        LOG_DEBUG_COIND << "[EMB-BCH] ABLA feed: height=" << entry->height
                        << " size=" << serialized_size
                        << " cursor=" << m_tracker.cursor_height()
                        << " pending=" << m_pending.size()
                        << " budget=" << m_tracker.budget_for_tip(m_tracker.cursor_height());
    }

    /// The anchor a reorg deeper than the tracker's rewind ring falls back to
    /// (the operator-approved BCHN record on mainnet).
    void set_base_anchor(uint32_t height, const uint256& hash, abla::State state) {
        m_base = AblaTracker::Point{height, hash, state};
    }

    /// Detect a reorg below the cursor and repair the tracker: rewind to the
    /// newest remembered position on the best chain, else reanchor at the base
    /// anchor (the bodies above it are then fetched again). The cursor is off
    /// the best chain when the best chain's block at its height differs, or
    /// when the best chain is now shorter than the cursor. No-op while the
    /// cursor has no hash.
    void reconcile() {
        const uint256 ch = m_tracker.cursor_hash();
        if (ch.IsNull())
            return;
        const auto best = m_chain.get_header_by_height(m_tracker.cursor_height());
        if (best && best->block_hash == ch)
            return;
        const uint32_t old_cursor = m_tracker.cursor_height();
        if (m_tracker.rewind([this](uint32_t h) -> std::optional<uint256> {
                const auto e = m_chain.get_header_by_height(h);
                if (!e) return std::nullopt;
                return e->block_hash;
            })) {
            ++m_rewinds;
            LOG_INFO << "[EMB-BCH] ABLA feed: reorg below the cursor -- rewound "
                     << old_cursor << " -> " << m_tracker.cursor_height();
        } else if (m_base) {
            ++m_fallbacks;
            m_tracker.reanchor(m_base->height, m_base->hash, m_base->state);
            m_pending.clear();
            LOG_WARNING << "[EMB-BCH] ABLA feed: reorg below the cursor deeper than "
                        << AblaTracker::REWIND_DEPTH << " blocks -- reanchored at the base"
                        << " anchor " << m_base->height << " (bodies above it are fetched again)";
        }
        drop_folded();
    }

    /// True when a body for `height` is held, waiting for the heights below it.
    bool has_pending(uint32_t height) const { return m_pending.count(height) != 0; }
    std::size_t pending_count()  const { return m_pending.size(); }
    std::size_t off_best_count() const { return m_off_best; }
    std::size_t rewind_count()   const { return m_rewinds; }
    std::size_t fallback_count() const { return m_fallbacks; }

    /// Bodies held above the cursor at most; past it the highest is dropped
    /// (the backfill fetches it again when the cursor gets there).
    static constexpr std::size_t MAX_PENDING = 4096;

    bool is_attached() const { return static_cast<bool>(m_sub); }

    ~AblaBlockFeed() { detach(); }

private:
    struct Held { uint256 hash; uint256 prev; uint64_t size; };

    bool on_best_chain(uint32_t height, const uint256& hash) const {
        const auto best = m_chain.get_header_by_height(height);
        return best && best->block_hash == hash;
    }

    void hold(uint32_t height, const uint256& hash, const uint256& prev, uint64_t size) {
        m_pending[height] = Held{hash, prev, size};
        while (m_pending.size() > MAX_PENDING)
            m_pending.erase(std::prev(m_pending.end()));
    }

    // Fold every held body that is next in line, still on the best chain, and
    // whose parent is the cursor block (when the cursor has a hash).
    void drain() {
        drop_folded();
        for (;;) {
            const uint32_t next = m_tracker.cursor_height() + 1;
            auto it = m_pending.find(next);
            if (it == m_pending.end())
                break;
            const Held held = it->second;
            m_pending.erase(it);
            if (!on_best_chain(next, held.hash)
                    || (!m_tracker.cursor_hash().IsNull() && held.prev != m_tracker.cursor_hash())) {
                ++m_off_best;   // not on the cursor's chain: fetched again
                break;
            }
            m_tracker.record_block(next, held.hash, held.size);
            if (m_tracker.cursor_height() != next)
                break;          // tracker stale (reanchor pending): stop
        }
    }

    void drop_folded() {
        m_pending.erase(m_pending.begin(),
                        m_pending.upper_bound(m_tracker.cursor_height()));
    }

    AblaTracker&       m_tracker;
    const HeaderChain& m_chain;
    std::shared_ptr<EventDisposable> m_sub;
    std::map<uint32_t, Held> m_pending;              // height -> body above cursor+1
    std::optional<AblaTracker::Point> m_base;        // deep-reorg fallback anchor
    std::size_t m_off_best  = 0;
    std::size_t m_rewinds   = 0;
    std::size_t m_fallbacks = 0;
};

} // namespace coin
} // namespace bch