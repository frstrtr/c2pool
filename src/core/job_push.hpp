// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// New work for every miner when the best share or the coin's tip changes.
//
// p2pool: work.py fires new_work_event when best_share_var or the block
// template's previous block changes, and stratum.py (_send_work) answers every
// fire with a mining.notify to every connection, clean_jobs = True.
//
// JobPush runs the function the stratum server is bound with
// (StratumServer::notify_all(true)) when
//   - the node elected another best share (best_share_changed);
//   - the coin's tip is another block than at the last push (on_headers);
//   - the tip's block body was processed (on_body), once per tip;
//   - the tip's body, held for its parent, was connected (on_late_connect).
// The transactions of a block leave the mempool with its body, those of a held
// block's parent before the late connect: each of the two gives new work.
// What was seen before decides, not the message: headers that move nothing, an
// older block's body and a new transaction push nothing. The tip is null while
// the coin's headers sync, and then no block pushes. Without a bound server
// nothing runs. All calls come from the IO thread, with no tracker lock held.

#include <core/log.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <exception>
#include <functional>
#include <memory>
#include <utility>

namespace core {

class JobPush
{
public:
    // `tip`: the coin's tip now, null while its headers sync.
    explicit JobPush(std::function<uint256()> tip) : m_tip_now(std::move(tip)) {}

    void bind(std::function<void()> notify_all) { m_notify_all = std::move(notify_all); }
    void unbind() { m_notify_all = nullptr; }

    void best_share_changed() { push(); }

    // After a headers message, or the end of the header sync, was processed.
    void on_headers()
    {
        const uint256 tip = m_tip_now();
        if (tip.IsNull() || tip == m_tip)
            return;
        m_tip = tip;
        push();
    }

    // After every pass that the body of `block` starts.
    void on_body(const uint256& block)
    {
        if (block != m_tip_now() || block == m_body)
            return;
        m_tip  = block;
        m_body = block;
        push();
    }

    // After the late connect of `block` and the passes that follow it.
    void on_late_connect(const uint256& block)
    {
        if (block == m_tip_now())
            push();
    }

private:
    void push()
    {
        if (!m_notify_all)
            return;
        try {
            m_notify_all();
        } catch (const std::exception& e) {
            LOG_WARNING << "[Stratum] new work for all miners: " << e.what();
        } catch (...) {
            LOG_WARNING << "[Stratum] new work for all miners: unknown error";
        }
    }

    std::function<uint256()> m_tip_now;
    std::function<void()>    m_notify_all;
    uint256 m_tip;    // the tip of the last push for a block
    uint256 m_body;   // the last tip whose body was pushed for
};

// How long a node's other best-share work waits for the jobs to leave. A
// session sends its lines one after another, each in its own turn of the IO
// thread, and a job often stands behind a new difficulty: 100 ms gives those
// few turns room among the thread's other work, and the pages that wait are
// refreshed at intervals of seconds anyway.
inline constexpr std::chrono::milliseconds JOB_LINES_LEAVE{100};

// A node's best-share hook: the miners at once, `after` (may be empty) when
// their jobs have left; a change meanwhile starts that wait anew. `after` runs
// only while the node holds the hook.
inline std::function<void()> push_jobs_then(boost::asio::io_context& ioc, std::shared_ptr<JobPush> jobs,
                                            std::function<void()> after)
{
    if (!after)
        return [jobs = std::move(jobs)]() { jobs->best_share_changed(); };
    struct Rest {
        boost::asio::steady_timer timer;
        std::function<void()>     run;
    };
    auto rest = std::make_shared<Rest>(Rest{boost::asio::steady_timer(ioc), std::move(after)});
    return [jobs = std::move(jobs), rest = std::move(rest)]() {
        jobs->best_share_changed();
        rest->timer.expires_after(JOB_LINES_LEAVE);
        rest->timer.async_wait([weak = std::weak_ptr<Rest>(rest)](const boost::system::error_code& ec) {
            if (ec)
                return;
            if (const auto r = weak.lock())
                r->run();
        });
    };
}

// The coin node's events: the work generation moves, then the push. Call it
// after every other subscriber that takes part (the header chain, the UTXO
// set, the mempool): events run their subscribers in the order they were added.
template <typename CoinNodeT, typename WorkSourceT, typename HashFn>
void push_jobs_on_new_block(CoinNodeT& coin_node, std::shared_ptr<WorkSourceT> work_source,
                            std::shared_ptr<JobPush> jobs, HashFn header_hash)
{
    coin_node.new_headers.subscribe([work_source, jobs](const auto&) {
        work_source->bump_work_generation();
        jobs->on_headers();
    });
    coin_node.full_block.subscribe([work_source, jobs, header_hash](const auto& block) {
        work_source->bump_work_generation();
        jobs->on_body(header_hash(block));
    });
}

// Unbinds at the end of its scope: declared right after the stratum server, so
// destroyed just before it, on every way out.
class JobPushGuard
{
public:
    explicit JobPushGuard(std::shared_ptr<JobPush> jobs) : m_jobs(std::move(jobs)) {}
    ~JobPushGuard() { m_jobs->unbind(); }
    JobPushGuard(const JobPushGuard&) = delete;
    JobPushGuard& operator=(const JobPushGuard&) = delete;

private:
    std::shared_ptr<JobPush> m_jobs;
};

} // namespace core
