// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// round_segment_wiring.hpp -- the round segment of each DASH found block
// (#1830): the lane parts main_dash installs.
//
// DISPLAY ONLY: nothing here reaches a share target, a PPLNS weight, a payout
// or a block, and nothing here gates a submit, a relay or a mint.
//
// A found block's segment is the work per payout script from its start share
// back to the previous recorded finder's share
// (c2pool/storage/round_split_recorder.hpp), stored under the block's hash,
// the key of its found-block row, with the chain label "DASH".
//
// Every round record of the recorder goes through its one ordered queue
// (c2pool/storage/round_record_queue.hpp): a record site fills a
// c2pool::storage::RoundReport and calls the queue's report(), which puts
// the report on the queue's pending list under the list's own mutex and
// reads nothing from the tracker. The queue's drain, an
// IO-context task, walks the reports oldest first under the tracker's read
// guard and writes after the guard is released.
//
//   make_round_queue      the lane's queue of a recorder: the node's
//                         read_tracker(), its best share read through the
//                         guard the drain holds, get_share_script.
//   watch_round_removals  feeds the accumulator from the chain's removed
//                         signal (memory only, under the tracker's exclusive
//                         lock).
//   arm_round_flush       saves the accumulator on a timer.
//
// THE START SHARE. On this chain a share's hash is the X11 hash of its block
// header, so a block that has a share of its own has that share's hash.
//   * The tracker hook's block (a verified share that met the block target):
//       {block, start = that share, finder, 0 share tries, no walk from the
//        best share}.
//   * The stratum win: the record site runs before the win is minted as a
//     share, so it names the block's hash as the share to wait for:
//       {block, start = the block's hash, finder, 10 share tries, walk from
//        the best share when the tries run out}.
//     Once the tracker holds that share, it is the start and the finder. A
//     win that is not minted has no share of its own: its walk starts at the
//     node's best share, read through the drain's guard, and it has no
//     finder. The address a found-block row shows for such a block is never
//     a finder.
//
// Both record sites may report one block (a minted win also reaches the
// tracker hook). The queue keeps one report per block in a drain, the one
// whose start share is held and is the finder. A report that comes in a later
// drain finds the start share recorded already and gives an empty segment,
// which never replaces a stored one.
//
// `NodeT` is dash::NodeImpl or a class derived from it: read_tracker(),
// best_share_hash(guard), tracker().

#include <impl/dash/config_pool.hpp>
#include <impl/dash/share_check.hpp>   // dash::get_share_script

#include <c2pool/storage/round_record_queue.hpp>
#include <c2pool/storage/round_split_recorder.hpp>
#include <core/log.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace dash::round_segments {

using RecorderPtr = std::shared_ptr<c2pool::storage::RoundSplitRecorder>;

/// The chain label of the DASH segments, accumulator and mark.
inline constexpr const char* kChainLabel = "DASH";

/// A share's payout script, as the PPLNS walk reads it.
struct ShareScript {
    std::vector<unsigned char> operator()(const auto* share) const
    {
        return dash::get_share_script(share);
    }
};

/// The node's best share for the queue's drain, read through the guard the
/// drain holds: NodeImpl::best_share_hash(guard) takes no tracker lock. The
/// accessor without a guard locks the tracker itself and is never used here.
struct BestShare {
    uint256 operator()(auto& node, auto& guard) const
    {
        return node.best_share_hash(guard);
    }
};

/// The lane's round-record queue: one per recorder.
template <class NodeT>
using RoundQueue = c2pool::storage::RoundRecordQueue<NodeT, BestShare, ShareScript>;
template <class NodeT>
using RoundQueuePtr = std::shared_ptr<RoundQueue<NodeT>>;

/// The queue of `recorder` over `node`'s tracker, its tasks on `ioc`. The
/// node runs it on the default timing (2 s settle, 10 s at most, 1 s retry,
/// 30 busy tries). null without a recorder. `node` null: the node runs no
/// sharechain, and every reported block gets an empty segment. `ioc` and
/// `node` outlive the queue's tasks.
template <class NodeT>
RoundQueuePtr<NodeT> make_round_queue(boost::asio::io_context& ioc, NodeT* node, RecorderPtr recorder,
                                      c2pool::storage::RoundQueueTiming timing = {})
{
    if (!recorder) return nullptr;
    return RoundQueue<NodeT>::create(ioc, node, std::move(recorder), BestShare{}, ShareScript{},
                                     "DASH-ROUND", timing);
}

/// The most shares the tracker holds below a head: clean_tracker drops a
/// tail once every head above it is 2 * chain length + 10 deep (node.cpp,
/// clean_drop_tails.hpp).
inline uint64_t held_window(uint64_t chain_length)
{
    return 2 * chain_length + 10;
}

/// held_window() of the running network's chain length, the one
/// clean_tracker reads (SharechainConfig::chain_length()).
inline uint64_t held_window_now()
{
    return held_window(static_cast<uint64_t>(dash::SharechainConfig::chain_length()));
}

/// Feed the recorder's accumulator from the chain's removed signal. Call it
/// on the IO thread, after the node is constructed and before its first
/// think: the chain's watcher map is not locked, and the compute thread
/// starts with the first think. The watcher runs under the tracker's
/// exclusive lock and takes no tracker lock itself.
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
                LOG_WARNING << "[DASH-ROUND] accumulator write failed";
        } catch (...) {
        }
        try {
            arm_round_flush(std::move(timer), std::move(recorder), every);
        } catch (...) {
            LOG_WARNING << "[DASH-ROUND] accumulator save timer not re-armed";
        }
    });
}

} // namespace dash::round_segments
