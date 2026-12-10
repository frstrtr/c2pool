// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// round_segment_wiring.hpp -- the round segment of each LTC found block
// (#1830): the seams main_ltc installs at its two found-block record sites.
//
// DISPLAY ONLY: nothing here reaches a share target, a PPLNS weight, a payout
// or a block, and nothing here gates a submit, a relay or a mint.
//
// A found block's segment is the work per payout script from its start share
// back to the previous recorded finder's share
// (c2pool/storage/round_split_recorder.hpp), stored under the block's hash,
// the key of its found-block row, with the chain label "LTC".
//
//   report_found_block    a record site's whole part: it copies its arguments
//                         and posts one task to the IO context. No tracker
//                         lock, no store write, no wait.
//   record_round_segment  the posted task: the walk under the tracker's read
//                         guard (a try-lock), the store write after the guard
//                         is released.
//   watch_round_removals  feeds the accumulator from the chain's removed
//                         signal (memory only, under the tracker's exclusive
//                         lock).
//   arm_round_flush       saves the accumulator on a timer.
//
// THE START SHARE.
//   * A block with a share of its own (a stratum submit that minted the share,
//     or a peer's share that met the block target): the start is that share
//     (on this chain the share hash is the block hash) and it is the finder.
//   * A block without one (a JSON-RPC submitblock, or a stratum block rebuilt
//     under another header): the start is the node's best share when the task
//     runs, read under the task's own guard, and the finder is unknown. The
//     address a found-block row shows for such a block is never a finder.
//
// Both record sites may report one block (the finder's own share also reaches
// the tracker hook). The second report finds the start share recorded already
// and gives an empty segment, which never replaces a stored one.
//
// `NodeT` is ltc::NodeImpl or a class derived from it: read_tracker(),
// best_share_hash(guard), tracker(). `RecorderT` is
// c2pool::storage::RoundSplitRecorder, or a class with its prepare() and
// commit().

#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/share_check.hpp>   // ltc::get_share_script

#include <c2pool/storage/round_split_recorder.hpp>
#include <core/log.hpp>
#include <core/round_split.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ltc::round_segments {

using RecorderPtr = std::shared_ptr<c2pool::storage::RoundSplitRecorder>;

/// The chain label of the LTC segments, accumulator and mark.
inline constexpr const char* kChainLabel = "LTC";
/// A record that cannot run yet is tried again after this long.
inline constexpr std::chrono::milliseconds kRecordRetry{1000};
/// How many times a record is tried again while the tracker is busy.
inline constexpr int kBusyTries = 30;
/// How many times a record waits for a finding share the tracker does not
/// hold yet (a local submit: the mint may still be on its way in).
inline constexpr int kShareTries = 10;

/// A share's payout script, as the PPLNS walk reads it.
struct ShareScript {
    std::vector<unsigned char> operator()(const auto* share) const
    {
        return ltc::get_share_script(share);
    }
};

/// One found block to record.
struct FoundBlockRound {
    uint256 block_hash;           ///< the key of the found-block row
    uint256 finder_share;         ///< the share that is the block; null: none
    int share_tries{0};           ///< waits left for a finder share not held
    int busy_tries{kBusyTries};   ///< tries left while the tracker is busy
    std::chrono::milliseconds retry{kRecordRetry};
};

/// The most shares the tracker holds below a head: clean_tracker drops a
/// tail once every head above it is 2 * chain length + 10 deep (node.cpp,
/// clean_drop_tails.hpp).
inline uint64_t held_window(uint64_t chain_length)
{
    return 2 * chain_length + 10;
}

/// held_window() of `node`'s own chain length.
template <class NodeT>
uint64_t held_window_of(NodeT& node)
{
    const auto* params = node.tracker().m_params;
    return held_window(params ? static_cast<uint64_t>(params->chain_length)
                              : static_cast<uint64_t>(ltc::PoolConfig::chain_length()));
}

template <class NodeT, class RecorderT>
void record_round_segment(boost::asio::io_context& ioc, NodeT* node,
                          std::shared_ptr<RecorderT> recorder, FoundBlockRound blk);

namespace detail {

inline c2pool::storage::RoundSplitRecorder::Pending empty_segment(const std::string& block_hex)
{
    c2pool::storage::RoundSplitRecorder::Pending p;
    p.block_hash = block_hex;
    p.segment = core::luck::RoundSegment::make(std::string(), {}, 0.0);
    p.walked = false;
    return p;
}

template <class NodeT, class RecorderT>
void record_round_segment_once(boost::asio::io_context& ioc, NodeT* node,
                               std::shared_ptr<RecorderT> recorder, FoundBlockRound blk)
{
    if (!recorder || blk.block_hash.IsNull()) return;
    const std::string block_hex = blk.block_hash.GetHex();
    const bool has_finder = !blk.finder_share.IsNull();

    // Every found block gets a segment, an empty one included: a row without
    // one leaves the next round unattributed.
    std::optional<c2pool::storage::RoundSplitRecorder::Pending> pending;
    bool busy = false;
    bool share_absent = false;
    if (!node) {
        pending = empty_segment(block_hex);   // no sharechain: nothing to walk
    } else {
        auto guard = node->read_tracker();
        if (!guard) {
            busy = true;
        } else {
            auto& chain = guard->chain;
            // No share of its own: the walk starts at the best share, read
            // through the guard held here (best_share_hash() alone would lock
            // the tracker a second time on this thread).
            const uint256 start = has_finder ? blk.finder_share : node->best_share_hash(guard);
            if (has_finder && blk.share_tries > 0 && !chain.contains(start))
                share_absent = true;
            else
                pending = recorder->prepare(chain, start, has_finder, block_hex, ShareScript{});
        }
    }   // the guard is released here, before any store write

    if (busy && blk.busy_tries <= 0) {
        LOG_WARNING << "[LTC-ROUND] tracker busy, empty segment for block " << block_hex.substr(0, 16);
        pending = empty_segment(block_hex);
        busy = false;
    }
    if (busy || share_absent) {
        if (busy)
            --blk.busy_tries;
        else
            --blk.share_tries;
        auto timer = std::make_shared<boost::asio::steady_timer>(ioc);
        timer->expires_after(blk.retry);
        timer->async_wait([timer, &ioc, node, recorder = std::move(recorder), blk = std::move(blk)](
                              const boost::system::error_code& ec) mutable {
            if (!ec)
                record_round_segment(ioc, node, std::move(recorder), std::move(blk));
        });
        return;
    }
    if (!pending) return;

    const auto& seg = pending->segment;
    if (!pending->walked)
        LOG_INFO << "[LTC-ROUND] empty segment for block " << block_hex.substr(0, 16)
                 << " (start share not held, or recorded already)";
    if (!recorder->commit(*pending)) {
        LOG_WARNING << "[LTC-ROUND] segment write failed for block " << block_hex.substr(0, 16)
                    << "; the next save writes it";
        return;
    }
    if (pending->walked)
        LOG_INFO << "[LTC-ROUND] segment stored for block " << block_hex.substr(0, 16)
                 << ": scripts=" << seg.work.size() << " work=" << seg.total
                 << " needed=" << seg.needed << " finder="
                 << (seg.finder_script.empty() ? std::string("unknown") : seg.finder_script);
}

} // namespace detail

/// An IO-context task: walk, then store, one found block's segment.
///
/// The walk runs under node->read_tracker(), a try-lock; the store write runs
/// after that guard is released. A busy tracker, or a finder share not held
/// yet while `share_tries` lasts, arms a timer and returns: the task runs
/// again after `retry`. When the busy tries run out the block gets an empty
/// segment. Display only, so nothing it throws leaves the IO context's
/// handler.
template <class NodeT, class RecorderT>
void record_round_segment(boost::asio::io_context& ioc, NodeT* node,
                          std::shared_ptr<RecorderT> recorder, FoundBlockRound blk)
{
    try {
        detail::record_round_segment_once(ioc, node, std::move(recorder), std::move(blk));
    } catch (const std::exception& e) {
        LOG_WARNING << "[LTC-ROUND] segment record failed: " << e.what();
    } catch (...) {
        LOG_WARNING << "[LTC-ROUND] segment record failed";
    }
}

/// report_found_block with the posting step given by the caller:
/// `post(task)` queues `task` (a void() callable) on `ioc`.
template <class Post, class NodeT, class RecorderT>
void report_found_block_via(Post&& post, boost::asio::io_context& ioc, NodeT* node,
                            std::shared_ptr<RecorderT> recorder, const FoundBlockRound& blk)
{
    try {
        if (!recorder || blk.block_hash.IsNull()) return;
        post([&ioc, node, recorder = std::move(recorder), blk]() mutable {
            record_round_segment(ioc, node, std::move(recorder), std::move(blk));
        });
    } catch (...) {
    }
}

/// A found-block record site's whole part. It copies its arguments and posts
/// one task to `ioc`, nothing else -- no tracker lock, no store write, no
/// wait -- and nothing it throws reaches the caller. `node` null: the node
/// runs no sharechain, and the block gets an empty segment.
template <class NodeT, class RecorderT>
void report_found_block(boost::asio::io_context& ioc, NodeT* node,
                        std::shared_ptr<RecorderT> recorder, const FoundBlockRound& blk)
{
    report_found_block_via(
        [&ioc](auto&& task) { boost::asio::post(ioc, std::forward<decltype(task)>(task)); },
        ioc, node, std::move(recorder), blk);
}

/// The reports a startup block scan gathers. The scan walks each head from
/// the tip down, so it meets the newest block first; a walk moves the mark,
/// and a block walked after a newer one would get an empty segment. The
/// gathered reports go out lowest share height first, each block once.
class ScanReports {
public:
    /// Gather the hook's reports from here on.
    void begin()
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        m_gathering = true;
        m_items.clear();
    }
    /// true: `blk` is gathered (a scan runs); false: report it now.
    bool gather(uint64_t absheight, const FoundBlockRound& blk)
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        if (!m_gathering) return false;
        m_items.emplace_back(absheight, blk);
        return true;
    }
    /// Stop gathering: the gathered reports, lowest share height first, each
    /// block once.
    std::vector<FoundBlockRound> end()
    {
        std::vector<std::pair<uint64_t, FoundBlockRound>> items;
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            m_gathering = false;
            items.swap(m_items);
        }
        std::stable_sort(items.begin(), items.end(),
                         [](const auto& a, const auto& b) { return a.first < b.first; });
        std::vector<FoundBlockRound> out;
        std::set<std::string> seen;
        for (auto& item : items)
            if (seen.insert(item.second.block_hash.GetHex()).second)
                out.push_back(std::move(item.second));
        return out;
    }

private:
    std::mutex m_mutex;
    bool m_gathering{false};
    std::vector<std::pair<uint64_t, FoundBlockRound>> m_items;
};

/// Report what `scan` gathered, oldest first, and stop gathering. Posts
/// only; nothing thrown reaches the caller.
template <class NodeT, class RecorderT>
void report_scanned(boost::asio::io_context& ioc, NodeT* node, std::shared_ptr<RecorderT> recorder,
                    ScanReports& scan)
{
    try {
        for (const auto& blk : scan.end())
            report_found_block(ioc, node, recorder, blk);
    } catch (...) {
    }
}

/// Feed the recorder's accumulator from the chain's removed signal. Call it
/// on the IO thread, after the node is constructed and before its first
/// think: the chain's watcher map is not locked, and the compute thread
/// starts with the first think.
template <class NodeT>
void watch_round_removals(NodeT* node, RecorderPtr recorder)
{
    if (!node || !recorder) return;
    node->tracker().chain.on_removed([node, recorder = std::move(recorder)](const uint256& hash) {
        recorder->on_removed(node->tracker().chain, hash, ShareScript{});
    });
}

/// Save the recorder's accumulator every `every`, on `timer`'s IO context,
/// until the timer is cancelled. The save takes the recorder's own store
/// mutex and no tracker lock.
inline void arm_round_flush(std::shared_ptr<boost::asio::steady_timer> timer, RecorderPtr recorder,
                            std::chrono::milliseconds every = std::chrono::seconds(30))
{
    if (!timer || !recorder) return;
    timer->expires_after(every);
    timer->async_wait([timer, recorder = std::move(recorder), every](
                          const boost::system::error_code& ec) mutable {
        if (ec) return;
        try {
            if (!recorder->flush())
                LOG_WARNING << "[LTC-ROUND] accumulator write failed";
        } catch (...) {
        }
        try {
            arm_round_flush(std::move(timer), std::move(recorder), every);
        } catch (...) {
            LOG_WARNING << "[LTC-ROUND] accumulator save timer not re-armed";
        }
    });
}

} // namespace ltc::round_segments
