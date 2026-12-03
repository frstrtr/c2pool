// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// bch::coin::AblaBackfill -- the rate-limited catch-up of block bodies between
// the ABLA cursor and the header tip.
//
// ABLA folds every block's serialized size, contiguously, from a known-good
// anchor. After a cold start the cursor sits at the operator-approved BCHN
// anchor and the header tip is ~24k blocks above it, so the bodies in between
// have to be fetched once. That catch-up is optional: until the cursor reaches
// the tip the template builder uses the 32 MB floor, which ABLA never goes
// below, so blocks built meanwhile are always consensus-valid. The backfill
// therefore yields to everything else:
//   * it never runs during header IBD (coin::headers_caught_up, header_ibd.hpp);
//   * it covers cursor+1 .. tip-MAX_HEADERS_BEHIND; the top blocks are the
//     tip-follow lane's;
//   * at most MAX_OUTSTANDING backfill bodies are queued or in flight in the
//     download window at once (the window is the source of truth), so a
//     tip-follow body (queued at the front of the window) never waits behind
//     more than that many backfill bodies;
//   * its bytes are capped by a token bucket (--abla-backfill-kbps, 0 = off,
//     at most MAX_KBPS); a body larger than the bucket is allowed and leaves
//     the bucket in debt.
//
// Pure scheduling: no I/O, no clock of its own (the caller passes now_ms), so
// every rule is unit-testable. The daemon maps the planned heights to hashes
// and routes them through the P2P download window.
// p2pool-merged-v36 SURFACE: NONE (local block-size budget only).
// ---------------------------------------------------------------------------

#include "header_ibd.hpp"   // MAX_HEADERS_BEHIND

#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace bch {
namespace coin {

class AblaBackfill {
public:
    static constexpr uint32_t    DEFAULT_KBPS       = 1024;      // 1 MiB/s
    static constexpr uint32_t    MAX_KBPS           = 1048576;   // 1 GiB/s
    static constexpr uint32_t    MAX_HEADERS_BEHIND = coin::MAX_HEADERS_BEHIND;
    static constexpr std::size_t MAX_OUTSTANDING    = 2;         // backfill bodies at once
    static constexpr uint64_t    MAX_REFILL_MS      = 60000;     // refill step bound

    explicit AblaBackfill(uint32_t kbps = DEFAULT_KBPS) { set_rate_kbps(kbps); }

    /// Byte cap in KiB/s, clamped to MAX_KBPS; 0 turns the backfill off.
    void set_rate_kbps(uint32_t kbps) {
        if (kbps > MAX_KBPS) kbps = MAX_KBPS;
        m_kbps   = kbps;
        m_rate   = static_cast<int64_t>(kbps) * 1024;
        m_tokens = burst();
        m_last_refill_ms = 0;
    }
    uint32_t rate_kbps() const { return m_kbps; }
    bool     enabled()   const { return m_rate > 0; }

    /// Heights to request now, oldest first: cursor+1 upward, up to
    /// header_tip - MAX_HEADERS_BEHIND, skipping heights already held
    /// (`held(h)`) or outstanding. An outstanding request the download window
    /// no longer holds (`in_window(hash)` false) is dropped first. Empty while
    /// disabled, before header IBD is over (`caught_up` false), with
    /// MAX_OUTSTANDING requests out, or while the byte bucket is empty. Call
    /// on_requested() for each height actually sent.
    template <typename Held, typename InWindow>
    std::vector<uint32_t> plan(uint64_t now_ms, bool caught_up, uint32_t header_tip,
                               uint32_t cursor, Held&& held, InWindow&& in_window) {
        std::vector<uint32_t> out;
        m_out.erase(std::remove_if(m_out.begin(), m_out.end(),
                                   [&](const Outstanding& o) { return !in_window(o.hash); }),
                    m_out.end());
        refill(now_ms);
        if (!enabled() || !caught_up || header_tip <= MAX_HEADERS_BEHIND)
            return out;
        const uint32_t upper = header_tip - MAX_HEADERS_BEHIND;
        for (uint32_t h = cursor + 1;
             h <= upper && h > cursor
             && m_out.size() + out.size() < MAX_OUTSTANDING && m_tokens > 0;
             ++h) {
            if (held(h) || is_outstanding_height(h))
                continue;
            out.push_back(h);
        }
        return out;
    }

    void on_requested(uint32_t height, const uint256& hash) {
        m_out.push_back(Outstanding{height, hash});
        ++m_requested;
    }

    /// A body arrived. Returns true (and charges its bytes) when it was one of
    /// ours.
    bool on_body(const uint256& hash, uint64_t size) {
        auto it = std::find_if(m_out.begin(), m_out.end(),
                               [&](const Outstanding& o) { return o.hash == hash; });
        if (it == m_out.end())
            return false;
        m_out.erase(it);
        m_tokens -= static_cast<int64_t>(size);
        m_bytes  += size;
        ++m_received;
        return true;
    }

    bool is_outstanding(const uint256& hash) const {
        return std::any_of(m_out.begin(), m_out.end(),
                           [&](const Outstanding& o) { return o.hash == hash; });
    }
    /// Forget every outstanding request (a new P2P peer, or an ABLA reanchor).
    void reset() { m_out.clear(); }

    std::size_t outstanding()    const { return m_out.size(); }
    uint64_t    requested()      const { return m_requested; }
    uint64_t    received()       const { return m_received; }
    uint64_t    bytes_received() const { return m_bytes; }
    int64_t     tokens()         const { return m_tokens; }

private:
    struct Outstanding { uint32_t height; uint256 hash; };

    int64_t burst() const { return std::max<int64_t>(m_rate, 64 * 1024); }

    void refill(uint64_t now_ms) {
        if (m_last_refill_ms != 0 && now_ms > m_last_refill_ms) {
            const uint64_t dt = std::min<uint64_t>(now_ms - m_last_refill_ms, MAX_REFILL_MS);
            m_tokens = std::min<int64_t>(
                burst(), m_tokens + static_cast<int64_t>(dt) * m_rate / 1000);
        }
        m_last_refill_ms = now_ms;
    }

    bool is_outstanding_height(uint32_t h) const {
        return std::any_of(m_out.begin(), m_out.end(),
                           [&](const Outstanding& o) { return o.height == h; });
    }

    uint32_t m_kbps = 0;
    int64_t  m_rate = 0;                 // bytes per second
    int64_t  m_tokens = 0;               // may go negative (debt)
    uint64_t m_last_refill_ms = 0;
    std::vector<Outstanding> m_out;
    uint64_t m_requested = 0;
    uint64_t m_received = 0;
    uint64_t m_bytes = 0;
};

} // namespace coin
} // namespace bch
