// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// dgb::stratum::MempoolBodyPublisher -- builds the DGB job's mempool body on a
// thread of its own (one boost::asio::thread_pool thread):
//   - request(), called on the header chain's thread (the io thread: main_dgb
//     every DGBWorkSource::kMempoolBodyRefreshSec and on each block the UTXO
//     view connects), reads the block to build for
//     (DGBWorkSource::mempool_body_tip) and queues one build for it; a
//     request while a build is queued replaces the queued block;
//   - the publisher's thread runs DGBWorkSource::build_mempool_body, which
//     reads no header chain; the stratum io thread only reads the published
//     body (current_template);
//   - stop(): no build after it returns; it waits for a build in progress.
// The tip is read by a TipFn (default: DGBWorkSource::mempool_body_tip), in
// request() only.
// The work source is held weakly: once it is gone a request does nothing.
// ---------------------------------------------------------------------------

#include <impl/dgb/stratum/work_source.hpp>

#include <core/log.hpp>

#include <boost/asio/post.hpp>
#include <boost/asio/thread_pool.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace dgb::stratum
{

class MempoolBodyPublisher
{
public:
    /// The block to build for, read in request() (the header chain's
    /// thread); empty: the work source's mempool_body_tip.
    using TipFn = std::function<std::optional<DGBWorkSource::MempoolBodyTip>()>;

    explicit MempoolBodyPublisher(std::weak_ptr<DGBWorkSource> ws, TipFn tip = {})
        : ws_(std::move(ws)), tip_fn_(std::move(tip))
    {
    }
    ~MempoolBodyPublisher() { stop(); }

    MempoolBodyPublisher(const MempoolBodyPublisher&) = delete;
    MempoolBodyPublisher& operator=(const MempoolBodyPublisher&) = delete;

    /// On the header chain's thread: one build for its tip, on the
    /// publisher's thread.
    void request()
    {
        if (stopped_.load())
            return;
        const auto ws = ws_.lock();
        if (!ws)
            return;
        auto tip = tip_fn_ ? tip_fn_() : ws->mempool_body_tip();
        if (!tip)
            return;
        bool post = false;
        {
            std::lock_guard<std::mutex> lk(pending_mutex_);
            post = !pending_.has_value();
            pending_ = std::move(*tip);
        }
        if (post)
            boost::asio::post(pool_, [this] { build(); });
    }

    /// No build after it returns; waits for a build in progress.
    void stop()
    {
        std::lock_guard<std::mutex> lk(stop_mutex_);
        if (joined_)
            return;
        stopped_.store(true);
        pool_.stop();
        pool_.join();
        joined_ = true;
    }

    /// The publisher thread's id, once it has run a build.
    std::optional<std::thread::id> worker_id() const
    {
        std::lock_guard<std::mutex> lk(id_mutex_);
        return worker_id_;
    }

    /// Builds run since start.
    uint64_t builds() const { return builds_.load(); }

private:
    void build()
    {
        std::optional<DGBWorkSource::MempoolBodyTip> tip;
        {
            std::lock_guard<std::mutex> lk(pending_mutex_);
            tip = std::move(pending_);
            pending_.reset();
        }
        if (!tip || stopped_.load())
            return;
        {
            std::lock_guard<std::mutex> lk(id_mutex_);
            worker_id_ = std::this_thread::get_id();
        }
        if (const auto ws = ws_.lock()) {
            try {
                ws->build_mempool_body(*tip);
            } catch (const std::exception& e) {
                LOG_ERROR << "[DGB-STRATUM] mempool body build failed: " << e.what();
            }
        }
        builds_.fetch_add(1);
    }

    std::weak_ptr<DGBWorkSource>                  ws_;
    TipFn                                         tip_fn_;
    std::atomic<bool>                             stopped_{false};
    std::atomic<uint64_t>                         builds_{0};
    std::mutex                                    pending_mutex_;
    std::optional<DGBWorkSource::MempoolBodyTip>  pending_;     // under pending_mutex_
    mutable std::mutex                            id_mutex_;
    std::optional<std::thread::id>                worker_id_;   // under id_mutex_
    std::mutex                                    stop_mutex_;
    bool                                          joined_ = false;   // under stop_mutex_
    boost::asio::thread_pool                      pool_{1};
};

} // namespace dgb::stratum
