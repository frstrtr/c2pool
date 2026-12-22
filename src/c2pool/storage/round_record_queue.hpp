// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// round_record_queue.hpp -- the one ordered queue a lane's round records go
// through (#1830). Coin-generic and display only: nothing here reaches a share
// target, a PPLNS weight, a payout or a block.
//
// A round walk (round_split_recorder.hpp) moves the walker's mark to its start
// share, so the records of one recorder run oldest first: in ascending
// absheight of their start shares. A lane holds one RoundRecordQueue per
// RoundSplitRecorder and hands it every found block as a RoundReport.
//
//   report(r)    appends `r` to the pending list under the queue's own
//                mutex, on the caller's thread, and posts one task to the IO
//                context: the arm step. A report is pending as soon as
//                report() returns, so drain_now() records it whether or not
//                the IO context runs again. No tracker lock, no store write,
//                no wait beyond that mutex; nothing thrown reaches the caller.
//   the arm      (IO thread) arms the drain timer: kSettle after the latest
//                report, at most kSettleMax after the first pending one.
//   report_on_io(r)  for a caller that is already in an IO-context task: the
//                append and the arm step in one call.
//   the drain    (IO thread; nothing thrown leaves it)
//     1. node->read_tracker(), a try-lock. Busy: the drain runs again after
//        kRetry, kBusyTries times at most; after that every pending report
//        gets an empty segment.
//     2. Under the guard each report's start share is resolved:
//          null                          the best share, no finder;
//          held                          itself;
//          not held, share_tries left    waiting;
//          not held, no tries left       the best share without a finder when
//                                        absent_walks_from_best, else an
//                                        empty segment.
//     3. Any report waiting: every waiting report spends one share try, the
//        guard is released and the drain runs again after kRetry. Nothing is
//        walked meanwhile: the other reports wait behind it.
//     4. Otherwise one report per block is kept: of the reports of one
//        block in the drain, the first with a held start share that is the
//        finder, else the first with a held start share, else the first to
//        arrive. The others are dropped (their block has its row). Every
//        kept report is walked through RoundSplitRecorder::prepare(), one
//        after another under the one guard, in ascending absheight of its
//        start share; equal absheights in arrival order. A report without a
//        held start share gets an empty segment.
//     5. The guard is released, then the segments are committed.
//        One drain walks kMaxPerDrain reports at most (the recorder keeps
//        RoundSplitRecorder::kMaxUnwritten segments between a walk and its
//        write); the reports above them in the order stay pending and their
//        drain is armed right after the commit, with no retry delay (a
//        report that arrived meanwhile still gets its settle delay).
//   drain_now()  the shutdown path: call it when nothing reports any more and
//                no other drain can run (the IO context has stopped, or the
//                caller is its one thread). It drains synchronously until
//                nothing is pending and treats a waiting report as out of
//                tries. A busy tracker is tried again kFinalBusyTries times,
//                kFinalBusyWait apart (1 s in all), then counts as out of
//                busy tries. Every report still pending gets a segment.
//
// Every reported block gets a segment row, an empty one when nothing is
// walked: a found-block row without a segment leaves the next round
// unattributed. A drain commits one row per block on every path, the ones
// that walk nothing included (a busy tracker given up on, a walk that threw,
// no node): the block's other reports in the drain count as merged.
//
// THREADS AND LOCKS. The pending list has its own mutex, a leaf: it is held
// for list work only (report()'s append, the drain's swap, put_back, the due
// time of arm(), pending()), and nothing else is locked or called while it is
// held. report() may be called from any thread, the tracker's exclusive owner
// included: that order is tracker, then the list's mutex. The drain,
// put_back and drain_now() never take the tracker's lock or the recorder
// while they hold the list's mutex, so no thread waits for the tracker with
// it held, and the lock order of the recorder is unchanged: tracker, store
// mutex, walker. The timer is touched on the IO thread only.
//
// Template parameters:
//   NodeT     read_tracker() returns a guard: `if (!guard)` is a busy tracker,
//             `guard->chain` is the sharechain::ShareChain the recorder walks.
//   BestOf    uint256 best_of(NodeT& node, Guard& guard): the node's best
//             share, read with `guard` held (it takes no tracker lock itself).
//   ScriptOf  the recorder's `script_of(share*)`: a share's payout script.

#include <c2pool/storage/round_split_recorder.hpp>
#include <core/log.hpp>
#include <core/round_split.hpp>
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
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace c2pool {
namespace storage {

/// One found block to record.
struct RoundReport {
    std::string block_hash;              ///< the found-block row key (hex)
    uint256     start;                   ///< start share; null: the best share at the walk (no finder)
    bool        start_is_finder{false};  ///< start is the share that is the block
    int         share_tries{0};          ///< drains to wait for a start share not held yet
    bool        absent_walks_from_best{false}; ///< tries run out: walk from the best share, no finder
                                               ///< (false: an empty segment)
};

/// The queue's delays and bounds. A lane uses the defaults.
struct RoundQueueTiming {
    /// The drain runs this long after the latest report...
    static constexpr std::chrono::milliseconds kSettle{2000};
    /// ...and at most this long after the first pending one.
    static constexpr std::chrono::milliseconds kSettleMax{10000};
    /// A drain that met a busy tracker or a waiting report runs again after this long.
    static constexpr std::chrono::milliseconds kRetry{1000};
    /// How many times a drain is tried again while the tracker is busy.
    static constexpr int kBusyTries = 30;
    /// drain_now(): a busy tracker is tried again this many times...
    static constexpr int kFinalBusyTries = 20;
    /// ...this long apart.
    static constexpr std::chrono::milliseconds kFinalBusyWait{50};

    std::chrono::milliseconds settle{kSettle};
    std::chrono::milliseconds settle_max{kSettleMax};
    std::chrono::milliseconds retry{kRetry};
    int busy_tries{kBusyTries};
};

/// Counters of one queue (each grows only).
struct RoundQueueStats {
    uint64_t drains{0};          ///< drains that found a pending report
    uint64_t busy_retries{0};    ///< drains put off by a busy tracker
    uint64_t busy_exhausted{0};  ///< drains that gave up on a busy tracker
    uint64_t share_waits{0};     ///< drains put off by a waiting report
    uint64_t walked{0};          ///< reports whose walk gave a segment
    uint64_t empty{0};           ///< reports that got an empty segment
    uint64_t merged{0};          ///< reports dropped for another report of their block
};

template <class NodeT, class BestOf, class ScriptOf>
class RoundRecordQueue
    : public std::enable_shared_from_this<RoundRecordQueue<NodeT, BestOf, ScriptOf>>
{
public:
    using Pending = RoundSplitRecorder::Pending;
    using Clock = std::chrono::steady_clock;

    /// One drain walks this many reports at most.
    static constexpr size_t kMaxPerDrain = 32;
    // The recorder's kMaxUnwritten slots also hold the segments of earlier
    // failed writes, so a drain takes half of them at most.
    static_assert(2 * kMaxPerDrain <= RoundSplitRecorder::kMaxUnwritten,
                  "a drain's segments must fit the recorder's kept writes");

    /// The queue of `recorder` over `node`'s tracker, its tasks on `ioc`.
    /// `node` null: the lane runs no sharechain and every report gets an
    /// empty segment. `log_tag` names the lane in the log lines. `ioc` and
    /// `node` outlive the queue's tasks.
    static std::shared_ptr<RoundRecordQueue>
    create(boost::asio::io_context& ioc, NodeT* node, std::shared_ptr<RoundSplitRecorder> recorder,
           BestOf best_of = BestOf{}, ScriptOf script_of = ScriptOf{},
           std::string log_tag = "ROUND", RoundQueueTiming timing = RoundQueueTiming{})
    {
        return std::shared_ptr<RoundRecordQueue>(
            new RoundRecordQueue(ioc, node, std::move(recorder), std::move(best_of),
                                 std::move(script_of), std::move(log_tag), timing));
    }

    RoundRecordQueue(const RoundRecordQueue&) = delete;
    RoundRecordQueue& operator=(const RoundRecordQueue&) = delete;

    /// A found-block record site's whole part, from any thread: the report
    /// joins the pending list under the list's mutex, and one task posted to
    /// the IO context arms the drain timer. No tracker lock, no store write,
    /// no wait beyond the list's mutex.
    void report(const RoundReport& r) noexcept
    {
        try {
            if (r.block_hash.empty()) return;
            append(r);
            boost::asio::post(m_ioc, [self = this->shared_from_this()] { self->arm_on_io(); });
        } catch (...) {
        }
    }

    /// report() for a caller that already runs as a task of the IO context:
    /// the report joins the pending list and the drain timer is armed, in
    /// this call. No tracker lock, no store write, no drain. IO thread only.
    void report_on_io(RoundReport r) noexcept
    {
        try {
            if (r.block_hash.empty()) return;
            append(std::move(r));
            arm();
        } catch (const std::exception& e) {
            LOG_WARNING << "[" << m_tag << "] round report not queued: " << e.what();
        } catch (...) {
            LOG_WARNING << "[" << m_tag << "] round report not queued";
        }
    }

    /// The shutdown path (see the file comment). Synchronous.
    void drain_now() noexcept
    {
        try {
            int busy_waits = RoundQueueTiming::kFinalBusyTries;
            for (;;) {
                const Next next = drain_once(/*final_drain=*/true, /*final_busy_waits=*/busy_waits > 0);
                if (next == Next::done) break;
                if (next == Next::later) {   // the tracker was busy
                    --busy_waits;
                    std::this_thread::sleep_for(RoundQueueTiming::kFinalBusyWait);
                }
            }
        } catch (...) {
        }
    }

    /// Reports appended and not yet drained.
    size_t pending() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        return m_pending.size();
    }

    RoundQueueStats stats() const
    {
        RoundQueueStats s;
        s.drains = m_drains.load();
        s.busy_retries = m_busy_retries.load();
        s.busy_exhausted = m_busy_exhausted.load();
        s.share_waits = m_share_waits.load();
        s.walked = m_walked.load();
        s.empty = m_empty.load();
        s.merged = m_merged.load();
        return s;
    }

    const RoundQueueTiming& timing() const { return m_timing; }

private:
    struct Entry {
        RoundReport r;
        uint64_t seq{0};               ///< arrival order
        Clock::time_point arrived{};
    };

    /// A report's start share, resolved under the guard.
    struct Resolved {
        size_t index{0};       ///< of the entry in the drain's batch (arrival order)
        uint256 start;
        bool finder{false};
        bool held{false};      ///< the chain holds `start`
        bool failed{false};    ///< resolving it threw: an empty segment
        uint64_t absheight{0};
    };

    /// What follows a drain.
    enum class Next {
        done,    ///< nothing went back to the list
        now,     ///< reports went back: drain again at once
        later    ///< reports went back: drain again after `retry`
    };

    RoundRecordQueue(boost::asio::io_context& ioc, NodeT* node,
                     std::shared_ptr<RoundSplitRecorder> recorder, BestOf best_of,
                     ScriptOf script_of, std::string log_tag, RoundQueueTiming timing)
        : m_ioc(ioc), m_node(node), m_recorder(std::move(recorder)), m_best_of(std::move(best_of)),
          m_script_of(std::move(script_of)), m_tag(std::move(log_tag)), m_timing(timing),
          m_timer(ioc), m_busy_left(timing.busy_tries)
    {
    }

    /// The report joins the pending list. Any thread.
    void append(RoundReport r)
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        Entry e;
        e.r = std::move(r);
        e.seq = m_seq++;
        e.arrived = Clock::now();
        m_pending.push_back(std::move(e));
    }

    /// The task report() posts. IO thread.
    void arm_on_io() noexcept
    {
        try {
            arm();
        } catch (const std::exception& e) {
            LOG_WARNING << "[" << m_tag << "] round drain not armed: " << e.what();
        } catch (...) {
            LOG_WARNING << "[" << m_tag << "] round drain not armed";
        }
    }

    static Pending empty_segment(const std::string& block_hash)
    {
        Pending p;
        p.block_hash = block_hash;
        p.segment = core::luck::RoundSegment::make(std::string(), {}, 0.0);
        return p;
    }

    /// Arm the drain timer for the pending list: kSettle after the latest
    /// report, at most kSettleMax after the first pending one, and not
    /// before a retry is due. IO thread.
    void arm()
    {
        Clock::time_point due;
        uint64_t gen = 0;
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            if (m_pending.empty()) return;
            Clock::time_point first = m_pending.front().arrived;
            Clock::time_point latest = first;
            for (const Entry& e : m_pending) {
                first = std::min(first, e.arrived);
                latest = std::max(latest, e.arrived);
            }
            due = std::min(latest + m_timing.settle, first + m_timing.settle_max);
            due = std::max(due, m_not_before);
            gen = ++m_gen;
        }
        m_timer.expires_at(due);
        m_timer.async_wait([self = this->shared_from_this(), gen](const boost::system::error_code& ec) {
            if (!ec) self->on_timer(gen);
        });
    }

    /// The drain timer's handler. IO thread.
    void on_timer(uint64_t gen) noexcept
    {
        try {
            {
                std::lock_guard<std::mutex> lk(m_mutex);
                if (gen != m_gen) return;   // armed again since
            }
            if (drain_once(/*final_drain=*/false) != Next::done) arm();
        } catch (const std::exception& e) {
            LOG_WARNING << "[" << m_tag << "] round drain failed: " << e.what();
        } catch (...) {
            LOG_WARNING << "[" << m_tag << "] round drain failed";
        }
    }

    /// `entries` (in arrival order) go back to the front of the list; the
    /// next drain is due at `not_before` at the earliest.
    void put_back(std::vector<Entry>&& entries, Clock::time_point not_before)
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        m_pending.insert(m_pending.begin(), std::make_move_iterator(entries.begin()),
                         std::make_move_iterator(entries.end()));
        m_not_before = not_before;
    }

    /// One drain of everything pending. `final_drain`: drain_now()'s; a
    /// busy tracker then puts the drain off (Next::later) only while
    /// `final_busy_waits`.
    Next drain_once(bool final_drain, bool final_busy_waits = false)
    {
        std::vector<Entry> batch;
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            batch.swap(m_pending);
        }   // the list's mutex is free from here to the end of the drain
        if (batch.empty()) return Next::done;
        ++m_drains;

        enum class Hold { none, busy, share };
        Hold hold = Hold::none;
        bool gave_up_busy = false;
        std::vector<std::optional<Pending>> segs(batch.size());
        std::vector<char> stays(batch.size(), 0);   // 1: above kMaxPerDrain, pending again
        std::vector<char> merged(batch.size(), 0);  // 1: another report of its block is walked
        try {
            if (m_node && m_recorder) {
                auto guard = m_node->read_tracker();
                if (!guard) {
                    if (final_drain ? final_busy_waits : m_busy_left > 0) {
                        if (!final_drain) --m_busy_left;
                        hold = Hold::busy;
                    } else {
                        gave_up_busy = true;
                        m_busy_left = m_timing.busy_tries;
                    }
                } else {
                    m_busy_left = m_timing.busy_tries;
                    auto& chain = guard->chain;

                    // 2. resolve every start share under the guard
                    bool best_read = false;
                    uint256 best;
                    const auto best_share = [&]() -> const uint256& {
                        if (!best_read) {
                            best = m_best_of(*m_node, guard);
                            best_read = true;
                        }
                        return best;
                    };
                    std::vector<Resolved> order;
                    std::vector<size_t> waiting;
                    order.reserve(batch.size());
                    for (size_t i = 0; i < batch.size(); ++i) {
                        const RoundReport& r = batch[i].r;
                        Resolved x;
                        x.index = i;
                        x.start = r.start;
                        x.finder = r.start_is_finder;
                        try {
                            if (x.start.IsNull()) {
                                x.start = best_share();
                                x.finder = false;
                            } else if (!chain.contains(x.start)) {
                                if (!final_drain && r.share_tries > 0) {
                                    waiting.push_back(i);
                                    continue;
                                }
                                if (r.absent_walks_from_best) {
                                    x.start = best_share();
                                    x.finder = false;
                                }
                            }
                            if (!x.start.IsNull() && chain.contains(x.start)) {
                                x.held = true;
                                chain.get(x.start).share.invoke([&](auto* share) {
                                    x.absheight = static_cast<uint64_t>(share->m_absheight);
                                });
                            }
                        } catch (...) {
                            x.failed = true;
                        }
                        order.push_back(x);
                    }

                    if (!waiting.empty()) {
                        // 3. nothing is walked while a report waits for its share
                        for (const size_t i : waiting) --batch[i].r.share_tries;
                        hold = Hold::share;
                    } else {
                        // 4. one report per block: a held finder start, else
                        // a held start, else the first to arrive
                        {
                            const auto rank = [](const Resolved& x) {
                                if (!x.held || x.failed) return 2;
                                return x.finder ? 0 : 1;
                            };
                            std::map<std::string, size_t> kept;   // block -> position in `order`
                            for (size_t pos = 0; pos < order.size(); ++pos) {
                                const auto [it, fresh] =
                                    kept.emplace(batch[order[pos].index].r.block_hash, pos);
                                if (fresh) continue;
                                if (rank(order[pos]) < rank(order[it->second])) {
                                    merged[order[it->second].index] = 1;
                                    it->second = pos;
                                } else {
                                    merged[order[pos].index] = 1;
                                }
                            }
                            order.erase(std::remove_if(order.begin(), order.end(),
                                                       [&](const Resolved& x) { return merged[x.index] != 0; }),
                                        order.end());
                        }
                        // oldest first: ascending absheight of the start
                        // share, equal ones in arrival order; reports without
                        // a held start share last
                        std::stable_sort(order.begin(), order.end(),
                                         [](const Resolved& a, const Resolved& b) {
                                             const bool wa = a.held && !a.failed;
                                             const bool wb = b.held && !b.failed;
                                             if (wa != wb) return wa;
                                             return wa && a.absheight < b.absheight;
                                         });
                        size_t taken = 0;
                        for (const Resolved& x : order) {
                            if (taken >= kMaxPerDrain) {
                                stays[x.index] = 1;
                                continue;
                            }
                            ++taken;
                            if (x.failed) continue;   // an empty segment, below
                            try {
                                segs[x.index] = m_recorder->prepare(chain, x.start, x.finder,
                                                                    batch[x.index].r.block_hash,
                                                                    m_script_of);
                            } catch (...) {
                                segs[x.index].reset();   // an empty segment, below
                            }
                        }
                    }
                }
            }   // 5. the guard is released here, before any store write
        } catch (const std::exception& e) {
            LOG_WARNING << "[" << m_tag << "] round walk failed: " << e.what();
        } catch (...) {
            LOG_WARNING << "[" << m_tag << "] round walk failed";
        }

        if (hold != Hold::none) {
            if (hold == Hold::busy)
                ++m_busy_retries;
            else
                ++m_share_waits;
            put_back(std::move(batch), final_drain ? Clock::now() : Clock::now() + m_timing.retry);
            return Next::later;
        }
        if (gave_up_busy) {
            ++m_busy_exhausted;
            LOG_WARNING << "[" << m_tag << "] tracker busy, empty segments for " << batch.size()
                        << " found block(s)";
        }

        // The commit: neither the tracker's lock nor the list's mutex is held.
        // `done` keeps one row per block on the paths that walked nothing
        // (a busy tracker given up on, a walk that threw, no node), where
        // step 4 did not run.
        std::vector<Entry> again;
        std::set<std::string> done;
        const Pending* queued = nullptr;
        bool wrote = false;
        bool ok = true;
        for (size_t i = 0; i < batch.size(); ++i) {
            if (stays[i]) {
                again.push_back(std::move(batch[i]));
                continue;
            }
            if (merged[i] || !done.insert(batch[i].r.block_hash).second) {
                ++m_merged;   // its block's row comes from the report kept for it
                continue;
            }
            if (!segs[i]) segs[i] = empty_segment(batch[i].r.block_hash);
            const Pending& p = *segs[i];
            if (p.walked)
                ++m_walked;
            else
                ++m_empty;
            log_segment(batch[i].r, p);
            if (p.queued) {
                queued = &p;
                continue;
            }
            // A segment prepare() did not queue: commit() queues it and writes
            // everything queued so far.
            ok = commit(p) && ok;
            wrote = true;
        }
        if (!wrote && queued) ok = commit(*queued);
        if (!ok)
            LOG_WARNING << "[" << m_tag << "] round segment write failed; the next save writes it";

        if (again.empty()) return Next::done;
        put_back(std::move(again), Clock::now());
        return Next::now;
    }

    bool commit(const Pending& p) noexcept
    {
        try {
            return m_recorder ? m_recorder->commit(p) : true;
        } catch (...) {
            return false;
        }
    }

    void log_segment(const RoundReport& r, const Pending& p) noexcept
    {
        try {
            const auto& seg = p.segment;
            if (!p.walked)
                LOG_INFO << "[" << m_tag << "] empty segment for block " << r.block_hash.substr(0, 16)
                         << " (start share not held, or recorded already)";
            else
                LOG_INFO << "[" << m_tag << "] segment for block " << r.block_hash.substr(0, 16)
                         << ": scripts=" << seg.work.size() << " work=" << seg.total
                         << " needed=" << seg.needed << " finder="
                         << (seg.finder_script.empty() ? std::string("unknown") : seg.finder_script);
        } catch (...) {
        }
    }

    boost::asio::io_context& m_ioc;
    NodeT* m_node;
    std::shared_ptr<RoundSplitRecorder> m_recorder;
    BestOf m_best_of;
    ScriptOf m_script_of;
    const std::string m_tag;
    const RoundQueueTiming m_timing;
    boost::asio::steady_timer m_timer;   ///< IO thread only

    mutable std::mutex m_mutex;          ///< the pending list, m_seq, m_gen, m_not_before
    std::vector<Entry> m_pending;        ///< in arrival order
    uint64_t m_seq{0};
    uint64_t m_gen{0};                   ///< the armed wait; an older handler does nothing
    Clock::time_point m_not_before{};    ///< a retry is due then

    std::atomic<int> m_busy_left;        ///< busy tries left for the drain being retried
    std::atomic<uint64_t> m_drains{0};
    std::atomic<uint64_t> m_busy_retries{0};
    std::atomic<uint64_t> m_busy_exhausted{0};
    std::atomic<uint64_t> m_share_waits{0};
    std::atomic<uint64_t> m_walked{0};
    std::atomic<uint64_t> m_empty{0};
    std::atomic<uint64_t> m_merged{0};
};

} // namespace storage
} // namespace c2pool
