// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Shares from miners' solves, for a coin whose solves reach the mint on one
/// io thread: core::DeferredMinter (deferred_mint.hpp) with a retry timer, one
/// place per solve, a limit on the wait and a counter for every ending.
///
/// A share is made under the tracker's exclusive lock, which the io thread only
/// tries for. A solve that finds it taken waits here and is tried again: at
/// every drain() (the end of a think or clean) and every kMintRetryGap while
/// something waits. Only a busy lock is tried again.
///
/// Coin-agnostic. SolveT is one solve, complete: a later try reads nothing from
/// the job, the template or the stratum session. It has two members:
///   uint256     share_hash() const;  the hash of the share it makes, known
///                                    before the share is made
///   std::string name() const;        for the log
/// and the coin's mint_once(solve, attempt) is one try, which never waits.

#include <core/deferred_mint.hpp>
#include <core/log.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <utility>

namespace core {

// The limits are one node's own, not consensus. A coin's header names the
// numbers they stand against: the longest hold of the lock measured, and the
// shares one node can find within kMintWaitLimit.

/// A solve that finds the lock taken after this wait is given up: longer than
/// any hold of the lock measured.
inline constexpr std::chrono::milliseconds kMintWaitLimit{30000};
/// Different solves waiting at most: many times what a node that finds every
/// share of the chain finds within kMintWaitLimit.
inline constexpr std::size_t kMintQueueSize = 64;
/// Between two tries while something waits: short against a share period, and a
/// try of a taken lock costs next to nothing.
inline constexpr std::chrono::milliseconds kMintRetryGap{50};
/// One pass over the queue: the io thread goes on after this many shares or
/// this much time (checked after each share). It serves every miner and peer:
/// both stay far below a delay they would notice. Where one share takes longer
/// than kMintPassTime, a pass is one share.
inline constexpr std::size_t kMintsPerPass = 16;
inline constexpr std::chrono::microseconds kMintPassTime{20000};

/// What became of every solve that met the share target. A solve is in
/// exactly one place: solves == settled() + waiting.
struct ShareMintCounts {
    uint64_t solves{0};
    uint64_t made_at_once{0};
    uint64_t made_late{0};       ///< made after waiting for the lock
    uint64_t waiting{0};
    uint64_t queued{0};          ///< had to wait (also counted where they ended)
    uint64_t lost_limit{0};      ///< the lock still taken after the limit
    uint64_t lost_full{0};       ///< the queue was full
    uint64_t lost_stop{0};       ///< still waiting when the node stopped
    uint64_t lost_error{0};      ///< an exception
    uint64_t gate{0};            ///< the node makes no share now (the coin logs why)
    uint64_t parent_gone{0};     ///< the parent left the tracker
    uint64_t duplicate{0};       ///< waits already, or the chain holds its share
    uint64_t refused{0};         ///< above the share target, or peers would refuse it
    int64_t  max_wait_ms{0};     ///< of a share made late
    uint32_t max_tries{0};       ///< of a share made late

    uint64_t lost() const { return lost_limit + lost_full + lost_stop + lost_error; }
    /// Solves that met a taken lock (or others waiting for it).
    uint64_t busy() const { return queued + lost_full; }
    uint64_t settled() const
    {
        return made_at_once + made_late + lost() + gate + parent_gone + duplicate + refused;
    }
    bool operator==(const ShareMintCounts&) const = default;
};

inline std::string to_string(const ShareMintCounts& c)
{
    std::ostringstream os;
    os << "solves=" << c.solves << " made_at_once=" << c.made_at_once << " made_late=" << c.made_late
       << " waiting=" << c.waiting << " lost=" << c.lost() << " (limit=" << c.lost_limit
       << " full=" << c.lost_full << " stop=" << c.lost_stop << " error=" << c.lost_error << ")"
       << " gate=" << c.gate << " parent_gone=" << c.parent_gone
       << " duplicate=" << c.duplicate << " refused=" << c.refused
       << " | busy=" << c.busy() << " max_wait_ms=" << c.max_wait_ms << " max_tries=" << c.max_tries;
    return os.str();
}

/// on_solve() may be called from any thread. Everything else runs on the io
/// thread, or after it has stopped running the io_context. Held by shared_ptr:
/// posted work keeps only a weak reference.
template <class SolveT>
class ShareMints : public std::enable_shared_from_this<ShareMints<SolveT>>
{
public:
    using clock    = std::chrono::steady_clock;
    using MintOnce = std::function<MintOutcome(const SolveT&, const MintAttempt&)>;
    using Think    = std::function<void()>;

    /// `tag`: of the log lines. `think`: one think cycle, after each pass that
    /// made a share. No callback's exception leaves this class: the caller may
    /// have a block to submit.
    ShareMints(boost::asio::io_context& ioc, std::string tag, MintOnce mint_once, Think think,
               std::chrono::milliseconds limit = kMintWaitLimit, std::size_t size = kMintQueueSize)
        : m_ioc(ioc), m_timer(ioc), m_tag("[" + std::move(tag) + "] "), m_limit(limit),
          m_mint_once(std::move(mint_once)),
          m_minter(/*enabled=*/true,
                   [this](const Entry& e, const MintAttempt& a) { return try_once(e, a); },
                   [this, t = std::move(think)] {
                       try {
                           t();
                       } catch (const std::exception& e) {
                           LOG_ERROR << m_tag << "think after a share failed: " << e.what();
                       } catch (...) {
                           LOG_ERROR << m_tag << "think after a share failed: unknown error";
                       }
                   },
                   [this](const Entry& e, MintDropReason why) { ended(e, why); },
                   size, /*ttl=*/std::chrono::hours(24), kMintsPerPass, kMintPassTime)
    {
    }

    /// The io thread, when it is not the constructing one.
    void bind_owner_thread() { m_minter.bind_owner_thread(); }

    /// The share's hash, or null when none was made now: it waits, or it is
    /// counted with its reason. Off the io thread the solve is handed over to
    /// it, and the answer is null.
    uint256 on_solve(SolveT solve)
    {
        Entry e{std::move(solve)};
        e.hash = e.solve.share_hash();
        m_solves.fetch_add(1);
        if (m_ioc.get_executor().running_in_this_thread())
            return take(std::move(e));
        m_handed.fetch_add(1);
        boost::asio::post(m_ioc, [w = this->weak_from_this(), e = std::move(e)]() mutable {
            auto self = w.lock();
            if (!self || self->m_stopped)
                return;   // counted by stop()
            self->m_handed.fetch_sub(1);
            self->take(std::move(e));
        });
        return uint256();
    }

    /// Try what waits (the end of a think or clean, the timer).
    void drain()
    {
        m_minter.drain_point();
        arm();
    }

    /// No share is made from here on. What still waits is counted and named;
    /// returns how many.
    std::size_t stop()
    {
        if (m_stopped)
            return 0;
        m_stopped = true;
        m_timer.cancel();
        const uint64_t before = m_counts.lost_stop;
        m_minter.shutdown();
        m_counts.lost_stop += m_handed.exchange(0);
        const uint64_t left = m_counts.lost_stop - before;
        if (left > 0)
            LOG_WARNING << m_tag << "stop: " << left << " solve(s) still waited for the tracker,"
                        << " no share is made of them";
        if (m_solves.load() > 0)
            LOG_INFO << m_tag << to_string(counts());
        return static_cast<std::size_t>(left);
    }

    ShareMintCounts counts() const
    {
        ShareMintCounts c = m_counts;
        c.solves  = m_solves.load();
        c.waiting = m_minter.depth() + m_handed.load();
        return c;
    }

    /// The counters' line, when they changed since the last one.
    void log_counts()
    {
        const ShareMintCounts c = counts();
        if (c == m_reported)
            return;
        m_reported = c;
        LOG_INFO << m_tag << to_string(c);
    }

private:
    struct Entry {
        SolveT            solve;
        uint256           hash;      ///< of its share
        clock::time_point arrived{clock::now()};
        mutable uint32_t  tries{0};
    };

    uint256 take(Entry e)
    {
        if (m_stopped) {
            ++m_counts.lost_stop;
            return uint256();
        }
        const std::string who  = e.solve.name();
        const uint256     hash = e.hash;
        // One solve, one place, however often it is sent.
        if (m_waiting.contains(hash)) {
            ++m_counts.duplicate;
            LOG_INFO << m_tag << "no share: this solve waits already, " << who;
            return uint256();
        }
        m_taking = true;
        const std::unique_ptr<bool, void (*)(bool*)> taken(&m_taking, [](bool* t) { *t = false; });
        const auto r = m_minter.on_solve(std::move(e), /*won_block=*/false);
        if (r.queued) {
            m_waiting.insert(hash);
            ++m_counts.queued;
            LOG_INFO << m_tag << (r.behind_queue ? "others wait" : "tracker busy")
                     << ": the solve waits (" << m_minter.depth() << " waiting), " << who;
        } else if (r.outcome.result == MintResult::Dropped) {
            count(r.outcome.why, who, 0, 1);
        }
        arm();
        return r.outcome.result == MintResult::Minted ? r.outcome.hash : uint256();
    }

    MintOutcome try_once(const Entry& e, const MintAttempt& a)
    {
        // on_solve() of the queue tries what waits before it takes a new solve.
        // Not here: the caller may have a block of the new solve to submit
        // afterwards, and a mint can take most of a second. The new solve goes
        // behind the others.
        if (a.from_queue && m_taking)
            return MintOutcome{MintResult::Busy, MintDropReason::none, uint256()};
        ++e.tries;
        MintOutcome out;
        try {
            out = m_mint_once(e.solve, a);
        } catch (...) {
            out = MintOutcome{MintResult::Dropped, MintDropReason::threw, uint256()};
        }
        // The limit counts only while the lock is taken: a solve that finds it
        // free gets its share, however long the io thread was away.
        if (out.result == MintResult::Busy && a.from_queue && waited_ms(e) > m_limit.count())
            return MintOutcome{MintResult::Dropped, MintDropReason::ttl, uint256()};
        if (out.result != MintResult::Minted)
            return out;
        if (!a.from_queue) {
            ++m_counts.made_at_once;
            return out;
        }
        m_waiting.erase(e.hash);
        ++m_counts.made_late;
        const auto waited = waited_ms(e);
        m_counts.max_wait_ms = std::max(m_counts.max_wait_ms, waited);
        m_counts.max_tries   = std::max(m_counts.max_tries, e.tries);
        LOG_INFO << m_tag << "share " << out.hash.GetHex().substr(0, 16) << " made after "
                 << waited << " ms, " << e.tries << " tries";
        return out;
    }

    /// A solve that reached the queue and left it without a share, or found no
    /// room in it.
    void ended(const Entry& e, MintDropReason why)
    {
        m_waiting.erase(e.hash);
        count(why, e.solve.name(), waited_ms(e), e.tries);
    }

    void count(MintDropReason why, const std::string& who, int64_t waited, uint32_t tries)
    {
        using R = MintDropReason;
        switch (why) {
        case R::ttl:
            ++m_counts.lost_limit;
            LOG_WARNING << m_tag << "share LOST: the tracker was busy for " << waited << " ms, "
                        << tries << " tries (limit " << m_limit.count() << " ms), " << who
                        << "; lost so far " << m_counts.lost();
            break;
        case R::queue_full:
            ++m_counts.lost_full;
            LOG_WARNING << m_tag << "share LOST: " << m_minter.depth()
                        << " solves already wait for the tracker, " << who
                        << "; lost so far " << m_counts.lost();
            break;
        case R::shutdown:
            ++m_counts.lost_stop;      // stop() logs the number
            break;
        case R::gate:
            ++m_counts.gate;           // the coin's mint logs it
            break;
        case R::stale_parent:
            ++m_counts.parent_gone;
            LOG_WARNING << m_tag << "no share: its parent left the share chain, " << who;
            break;
        case R::duplicate:
            ++m_counts.duplicate;
            LOG_INFO << m_tag << "no share: the chain already holds it, " << who;
            break;
        case R::threw:
            ++m_counts.lost_error;
            LOG_WARNING << m_tag << "share LOST: an error stopped it, " << who
                        << "; lost so far " << m_counts.lost();
            break;
        default:
            ++m_counts.refused;
            break;
        }
    }

    void arm()
    {
        if (m_stopped || m_armed || m_minter.depth() == 0)
            return;
        m_armed = true;
        m_timer.expires_after(kMintRetryGap);
        m_timer.async_wait([w = this->weak_from_this()](const boost::system::error_code& ec) {
            auto self = w.lock();
            if (!self)
                return;
            self->m_armed = false;
            if (!ec)
                self->drain();
        });
    }

    static int64_t waited_ms(const Entry& e)
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - e.arrived).count();
    }

    boost::asio::io_context&        m_ioc;
    boost::asio::steady_timer       m_timer;
    const std::string               m_tag;
    const std::chrono::milliseconds m_limit;
    MintOnce                        m_mint_once;
    ShareMintCounts                 m_counts;      ///< without solves and waiting
    ShareMintCounts                 m_reported;
    std::atomic<uint64_t>           m_solves{0};
    std::atomic<uint64_t>           m_handed{0};   ///< posted to the io thread, not there yet
    bool                            m_armed{false};
    bool                            m_stopped{false};
    bool                            m_taking{false};  ///< inside take()
    std::set<uint256>               m_waiting;     ///< share hash of each solve in the queue
    DeferredMinter<Entry>           m_minter;      ///< last: its callbacks use the members above
};

} // namespace core
