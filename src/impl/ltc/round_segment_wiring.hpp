// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// round_segment_wiring.hpp -- the round segment of each LTC found block
// (#1830): the lane parts main_ltc installs around the ordered round-record
// queue (c2pool/storage/round_record_queue.hpp).
//
// DISPLAY ONLY: nothing here reaches a share target, a PPLNS weight, a payout
// or a block, and nothing here gates a submit, a relay or a mint.
//
// A found block's segment is the work per payout script from its start share
// back to the previous recorded finder's share
// (c2pool/storage/round_split_recorder.hpp), stored under the block's hash,
// the key of its found-block row, with the chain label "LTC".
//
//   make_round_queue      the lane's one queue of a recorder: the node's
//                         read_tracker(), its best share read through the
//                         guard held, get_share_script. Every round record of
//                         the recorder goes through it: a record site fills a
//                         c2pool::storage::RoundReport and calls report():
//                         the report joins the queue's pending list at once
//                         (the list's own leaf mutex; no tracker lock, no
//                         store write, no wait) and one task posted to the
//                         IO context arms the drain timer. The queue's
//                         drain walks under the tracker's read guard (a
//                         try-lock), oldest start share first, and writes
//                         after the guard is released.
//   watch_round_removals  feeds the accumulator from the chain's removed
//                         signal (memory only, under the tracker's exclusive
//                         lock).
//   arm_round_flush       saves the accumulator on a timer.
//
// THE REPORTS (on this chain the share hash is the block hash).
//   * The submit callback: {block, share kept ? block : null, share kept,
//     kShareTries, no walk from the best share}. A kept share is the share
//     the submit minted: it is the finder, and the queue waits kShareTries
//     drains for it to reach the tracker; a share that never comes leaves the
//     block an empty segment. A block without one (a JSON-RPC submitblock, or
//     a stratum block rebuilt under another header) has a null start: the
//     walk starts at the node's best share, read through the drain's guard,
//     and the finder is unknown. The address a found-block row shows for such
//     a block is never a finder.
//   * The tracker's found-block hook: {block, the share that met the block
//     target, finder, 0 share tries, no walk from the best share}.
//
// Both record sites may report one block (the finder's own share also reaches
// the tracker hook). In one drain the queue keeps the report with a held
// finder start; a report in a later drain finds the start share recorded
// already and gives an empty segment, which never replaces a stored one.
//
// `NodeT` is ltc::NodeImpl or a class derived from it: read_tracker(),
// best_share_hash(guard), tracker().

#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/share_check.hpp>   // ltc::get_share_script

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

namespace ltc::round_segments {

using RecorderPtr = std::shared_ptr<c2pool::storage::RoundSplitRecorder>;

/// The chain label of the LTC segments, accumulator and mark.
inline constexpr const char* kChainLabel = "LTC";
/// The tag of the queue's log lines.
inline constexpr const char* kLogTag = "LTC-ROUND";
/// How many drains the queue waits for a minted share the tracker does not
/// hold yet (a local submit: the mint may still be on its way in).
inline constexpr int kShareTries = 10;

/// A share's payout script, as the PPLNS walk reads it.
struct ShareScript {
    std::vector<unsigned char> operator()(const auto* share) const
    {
        return ltc::get_share_script(share);
    }
};

/// The node's best share, read through the tracker guard the drain holds.
/// Never the node's best_share_hash() without a guard: that one locks the
/// tracker itself, a second time on the draining thread.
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
/// 30 busy tries). `node` null: the node runs no sharechain and every
/// reported block gets an empty segment. null without a recorder.
template <class NodeT>
RoundQueuePtr<NodeT> make_round_queue(boost::asio::io_context& ioc, NodeT* node, RecorderPtr recorder,
                                      c2pool::storage::RoundQueueTiming timing = {})
{
    if (!recorder) return nullptr;
    return RoundQueue<NodeT>::create(ioc, node, std::move(recorder), BestShare{}, ShareScript{},
                                     kLogTag, timing);
}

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
