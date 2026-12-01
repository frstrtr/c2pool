// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// bch::coin::block_download -- M5 full-block body. Windowed headers-first block
// download, factored out of NodeP2P as a PURE, peer-free state machine so the
// in-flight window policy is unit-testable without a live socket.
//
// THE GAP THIS CLOSES: header_sync.hpp drives the *header* chain forward --
// ContinueSync re-issues getheaders so cold-start IBD walks the whole header
// chain to the peer tip. But those headers' BLOCKS were never getdata'd: only
// the tiny BIP130 tip-announce path (RequestBlocks, <= 3 headers) pulled full
// blocks. So IBD synced 2000-header batches forward indefinitely and never
// downloaded a single block body -- and the embedded daemon's ABLA size feed
// (abla_block_feed.hpp) and the full-block -> mempool reconciliation
// (block_connector.hpp) need REAL block data, not just headers. Cold-start IBD
// could never actually complete.
//
// POLICY (mirrors Bitcoin/BCHN headers-first block download, net_processing):
//   * headers learned during IBD are enqueued in chain order;
//   * at most MAX_BLOCKS_IN_FLIGHT getdata(MSG_BLOCK) are outstanding at once
//     (a bounded window -- never blast the whole 2000-header batch as getdata
//     and stall on a slow peer / unbounded memory);
//   * each arriving block frees one window slot, and the window tops up from
//     the front of the queue (oldest-first), so blocks stream in at the peer's
//     pace until the queue drains.
//
// DEDUPE: a hash already queued, in flight, or already received is never
// re-requested, so an overlapping getheaders locator batch or a re-announce
// cannot double-download.
//
// IN-FLIGHT TIMEOUT / EVICTION (expire()): a block getdata'd but never delivered
// by a stalling peer is timed out, requeued oldest-first, and re-issued; an
// evicted block the peer later delivers anyway is flagged via false_evict_count
// and dropped from the queue so it is not re-downloaded. NodeP2P drives this on
// a steady-clock timer (see p2p_node.hpp BLOCK_DL_TIMEOUT_SEC).
//
// p2pool-merged-v36 SURFACE: NONE -- pure SPV/IBD wire-sync plumbing; no PoW
// hash, share format, coinbase commitment, AuxPoW, or PPLNS math. PER-COIN
// ISOLATION: src/impl/bch/coin/ only; header-only, build-INERT (bch stays
// skip-green).
// ---------------------------------------------------------------------------

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <core/uint256.hpp>

namespace bch::coin::block_download {

/// Default cap on outstanding getdata(MSG_BLOCK) requests. 16 matches the
/// Bitcoin/BCHN per-peer MAX_BLOCKS_IN_FLIGHT default -- enough to keep a fast
/// peer's pipe full without unbounded memory on a slow one.
inline constexpr std::size_t DEFAULT_MAX_BLOCKS_IN_FLIGHT = 16;

/// Default cap on re-download attempts for a block whose BODY failed local
/// validation (merkle-root mismatch in emit_full_block). A flaky or malicious
/// peer that repeatedly serves the same bad body must not drive an unbounded
/// re-getdata loop, so after this many rejects the hash is abandoned (left in
/// m_known, never re-queued) and the caller should consider peer demotion.
inline constexpr std::size_t DEFAULT_MAX_BLOCK_REJECTS = 3;

/// Bounded headers-first block-download window. Peer-free + deterministic:
/// callers feed it learned header hashes (enqueue), drain the requests it wants
/// issued now (next_requests), and report arrivals (on_block_received) which
/// free window slots for the next drain.
class BlockDownloadWindow {
    /// Low-64 of a cryptographic hash is already uniform -- no further mixing.
    struct HashHasher {
        std::size_t operator()(const uint256& h) const { return h.GetLow64(); }
    };

public:
    explicit BlockDownloadWindow(std::size_t max_in_flight = DEFAULT_MAX_BLOCKS_IN_FLIGHT)
        : m_max_in_flight(max_in_flight ? max_in_flight : 1) {}

    /// Tip-follow lane: as enqueue(), but the new hashes go AHEAD of
    /// everything already queued, in the given order, so a new tip body is the
    /// next request issued and waits only for bodies already in flight.
    std::size_t enqueue_front(const std::vector<uint256>& hashes)
    {
        std::vector<uint256> fresh;
        for (const auto& h : hashes) {
            if (m_known.count(h)) continue;
            m_known.insert(h);
            fresh.push_back(h);
        }
        m_queue.insert(m_queue.begin(), fresh.begin(), fresh.end());
        return fresh.size();
    }

    /// Backfill lane: as enqueue() (behind everything queued), but a body
    /// received before is requested again -- an ABLA rewind or reanchor needs
    /// bodies it already folded once. Hashes queued or in flight are left alone.
    std::size_t enqueue_again(const std::vector<uint256>& hashes)
    {
        for (const auto& h : hashes) {
            if (m_in_flight.count(h)) continue;
            if (std::find(m_queue.begin(), m_queue.end(), h) != m_queue.end()) continue;
            m_known.erase(h);
            m_rejects.erase(h);
        }
        return enqueue(hashes);
    }

    /// True while `h` is queued or in flight.
    bool is_pending(const uint256& h) const
    {
        if (m_in_flight.count(h)) return true;
        return std::find(m_queue.begin(), m_queue.end(), h) != m_queue.end();
    }

    /// The in-flight hashes (any order). Test/diagnostic view.
    std::vector<uint256> in_flight_hashes() const
    {
        std::vector<uint256> out;
        for (const auto& [h, t] : m_in_flight) { (void)t; out.push_back(h); }
        return out;
    }

    /// The queued (not yet issued) hashes, in the order they will be issued.
    /// Test/diagnostic view.
    std::vector<uint256> queued_order() const
    {
        return std::vector<uint256>(m_queue.begin(), m_queue.end());
    }

    /// Enqueue block hashes learned from a headers batch, in chain order.
    /// Skips any hash already queued, in flight, or already received so a
    /// re-announce / overlapping locator batch never double-requests. Returns
    /// the count newly enqueued.
    std::size_t enqueue(const std::vector<uint256>& hashes)
    {
        std::size_t added = 0;
        for (const auto& h : hashes) {
            if (m_known.count(h)) continue;
            m_known.insert(h);
            m_queue.push_back(h);
            ++added;
        }
        return added;
    }

    /// Pop hashes to request now, up to the free window slots
    /// (max_in_flight - in_flight). Marks them in flight. Oldest-first
    /// (chain order) so block bodies are pulled in the order they were learned.
    std::vector<uint256> next_requests(uint64_t now_tick = 0)
    {
        std::vector<uint256> out;
        while (m_in_flight.size() < m_max_in_flight && !m_queue.empty()) {
            uint256 h = m_queue.front();
            m_queue.pop_front();
            m_in_flight.emplace(h, now_tick);
            out.push_back(h);
        }
        return out;
    }

    /// Report an arrived block. Removes it from the in-flight set (freeing a
    /// window slot) and remembers it so a later re-announce is not re-queued.
    /// Returns true iff it was one we actually had in flight (vs. an
    /// unsolicited / already-handled block).
    bool on_block_received(const uint256& h)
    {
        // False-eviction accounting: a hash we previously expired() now arrived.
        // On a healthy peer with a generous timeout NOTHING expires, so this
        // stays 0 -- a non-zero value means the BLOCK_DL_TIMEOUT_SEC fired on a
        // request the peer was merely slow to answer, not genuinely stalled.
        if (m_evicted.erase(h)) {
            ++m_false_evict_count;
            // expire() requeued this hash to the FRONT when it timed out; the
            // (merely slow) peer has now delivered it, so drop it from the pending
            // queue -- otherwise the next drain would re-getdata a block we already
            // hold. Linear scan is fine: eviction is rare (a healthy sync keeps
            // false_evict at 0). If it was already re-issued it is in m_in_flight,
            // not m_queue, and the scan simply finds nothing.
            for (auto qit = m_queue.begin(); qit != m_queue.end(); ++qit) {
                if (*qit == h) { m_queue.erase(qit); break; }
            }
        }
        m_rejects.erase(h);     // a valid body ends its reject tally
        auto it = m_in_flight.find(h);
        if (it == m_in_flight.end()) {
            // Unsolicited or already handled: still remember it so a later
            // headers batch never queues it, but report not-in-flight.
            m_known.insert(h);
            return false;
        }
        m_in_flight.erase(it);
        return true;
    }

    /// Report an arrived block whose BODY FAILED local validation (a merkle-root
    /// mismatch in emit_full_block). Contrast on_block_received, which remembers
    /// the hash permanently and would thus BLACKHOLE the height -- enqueue()
    /// skips anything in m_known, so a once-rejected block could never be
    /// re-requested and the ABLA feed / block-connector would silently skip that
    /// height forever. This instead frees the window slot and RE-QUEUES the hash
    /// to the FRONT for another download attempt (ideally answered by a healthier
    /// peer). Bounded: after max_rejects attempts the hash is abandoned (left in
    /// m_known, no further re-queue) so a peer that persistently lies cannot
    /// drive an unbounded getdata loop; the caller logs / demotes that peer.
    /// Returns true iff the block was re-queued for another attempt.
    bool on_block_rejected(const uint256& h,
                           std::size_t max_rejects = DEFAULT_MAX_BLOCK_REJECTS)
    {
        // Only a requested hash (in flight, or expired and awaiting re-arrival)
        // is acted on; any other hash leaves the window unchanged.
        if (!m_in_flight.count(h) && !m_evicted.count(h))
            return false;
        m_in_flight.erase(h);   // free the window slot (no-op if not in flight)
        m_evicted.erase(h);     // a rejected body also clears any stale eviction marker
        ++m_reject_count;
        if (++m_rejects[h] > max_rejects) {
            m_rejects.erase(h);  // abandoned: stays deduped in m_known
            return false;
        }
        for (const auto& q : m_queue) if (q == h) return true;
        m_queue.push_front(h);
        return true;
    }

    /// Evict in-flight requests that have gone stale -- a block we getdata'd but a
    /// stalling peer never delivered. now_tick and timeout_ticks are in the caller's
    /// monotonic unit (the same unit passed to next_requests()); any request issued
    /// at issue_tick with now_tick - issue_tick >= timeout_ticks is pushed back to
    /// the FRONT of the queue (retry oldest-first, ahead of not-yet-requested hashes)
    /// and dropped from the in-flight set, freeing its window slot. The hash stays in
    /// m_known (still wanted, still deduped). Returns the evicted hashes so the caller
    /// can log / consider peer demotion. A block that arrives after eviction is handled
    /// normally (on_block_received reports it unsolicited, but emit_full_block still
    /// applies it). Deferred from the windowed-download slice (2cc7de44) until block
    /// bodies actually flowed end-to-end.
    std::vector<uint256> expire(uint64_t now_tick, uint64_t timeout_ticks)
    {
        std::vector<uint256> evicted;
        for (auto it = m_in_flight.begin(); it != m_in_flight.end(); ) {
            if (now_tick - it->second >= timeout_ticks) {
                evicted.push_back(it->first);
                it = m_in_flight.erase(it);
            } else {
                ++it;
            }
        }
        // Re-queue the stalled hashes ahead of not-yet-requested ones so a stuck
        // block is retried before fresh tip blocks.
        for (const auto& h : evicted) m_queue.push_front(h);
        // Cumulative re-issue tally: every evicted hash is requeued and
        // re-issued by the next drain, so eviction count == re-issue count.
        // Surfaced for the read-only IBD writeup (real re-issue metric, not
        // inferred) and for peer-demotion heuristics on a noisy single peer.
        m_reissue_count += evicted.size();
        for (const auto& h : evicted) m_evicted.insert(h);
        return evicted;
    }

    std::size_t in_flight()     const { return m_in_flight.size(); }
    std::size_t queued()        const { return m_queue.size(); }
    std::size_t max_in_flight() const { return m_max_in_flight; }
    /// True when there is window room AND something queued to fill it.
    bool has_capacity() const { return m_in_flight.size() < m_max_in_flight && !m_queue.empty(); }
    /// True when nothing is queued and nothing is outstanding (IBD drained).
    bool idle() const { return m_queue.empty() && m_in_flight.empty(); }
    /// Cumulative count of stalled in-flight requests re-issued over the
    /// window lifetime (== total expire() evictions). Read-only IBD evidence.
    std::size_t reissue_count() const { return m_reissue_count; }

    /// Count of evicted requests whose block later arrived anyway -- a premature
    /// eviction (timeout too aggressive for the peer). 0 on a clean sync.
    /// Read-only IBD evidence alongside reissue_count().
    std::size_t false_evict_count() const { return m_false_evict_count; }

    /// Cumulative count of arrived block bodies that FAILED local validation
    /// (merkle mismatch) and were routed through on_block_rejected. 0 on a clean
    /// sync; non-zero means a peer served a corrupt body. Read-only IBD evidence.
    std::size_t reject_count() const { return m_reject_count; }
    /// Hashes with a pending reject tally (bounded by the requested set).
    std::size_t rejects_tracked() const { return m_rejects.size(); }

private:
    std::size_t m_max_in_flight;
    std::deque<uint256> m_queue;                            // pending, chain order
    std::unordered_map<uint256, uint64_t, HashHasher> m_in_flight; // hash -> tick getdata issued
    std::unordered_set<uint256, HashHasher> m_known;        // queued ∪ inflight ∪ received
    std::size_t m_reissue_count = 0;                       // lifetime re-issues (stall-driven)
    std::unordered_set<uint256, HashHasher> m_evicted;     // expired, awaiting (re-)arrival
    std::size_t m_false_evict_count = 0;                   // evicted-then-arrived (premature)
    std::size_t m_reject_count = 0;                        // arrived-but-invalid (merkle mismatch)
    std::unordered_map<uint256, std::size_t, HashHasher> m_rejects; // hash -> reject attempts
};

} // namespace bch::coin::block_download