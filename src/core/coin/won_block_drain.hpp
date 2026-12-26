// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// A won block at the stop.
//
// A block found on the think thread reaches the coin peers through a handler
// posted to the IO context: the coin sockets belong to that context's thread.
// The stop ends the context's run, so a handler still queued then never runs,
// and the block goes to no peer. And a block that was written may not be
// processed yet: a peer that took a compact block can still ask for the
// transactions it lacks (getblocktxn), which only we can answer, and a peer
// drops the messages it received but did not process when we disconnect.
//
// WonBlockPosts counts the posted handlers that have not run yet. Take a
// hold() before the post and move it into the handler; the handler calls
// ran() first. The count drops when the handler is destroyed, after it ran
// or without running (then an ERROR names the block).
//
// WonBlockDelivery is one peer's proof that it processed the last won block
// sent to it: a ping with a nonce of its own goes right after the block. A
// peer works through one connection's messages in order, so the pong with
// that nonce comes after it processed the block, or after its request for
// the block's parts, which we answer and follow with a new ping.
//
// drain_won_block_posts() runs the context again, once the think is joined,
// until no post is pending and `settled` (when given) says no peer still
// owes the pong after a won block, or until `limit`.
//
// Coin-neutral: the coin names the block (its hash as hex) and sends the
// ping; nothing here reads a block's bytes.
// ---------------------------------------------------------------------------

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>

#include <boost/asio/io_context.hpp>

#include <core/log.hpp>
#include <core/uint256.hpp>

namespace core::coin {

class WonBlockPosts {
public:
    /// One posted handler, until it and every copy of it is destroyed.
    class Hold {
    public:
        /// The handler runs: call first in its body.
        void ran() { m_ran = true; }
        /// The handler wrote the block to `peers` coin peers (call it where
        /// the handler has a coin peer leg; a handler that does not call it
        /// is not judged).
        void reached(size_t peers) { m_reached = peers; }
        ~Hold()
        {
            if (!m_ran)
                LOG_ERROR << "won-block relay of block " << m_block
                          << " dropped without running; the block did not reach the coin peers";
            else if (m_reached && *m_reached == 0)
                LOG_ERROR << "won-block relay of block " << m_block
                          << " ran, but no coin peer took the block";
            m_state->pending.fetch_sub(1, std::memory_order_acq_rel);
        }
        Hold(const Hold&) = delete;
        Hold& operator=(const Hold&) = delete;

    private:
        friend class WonBlockPosts;
        struct State {
            std::atomic<int> pending{0};
        };
        Hold(std::shared_ptr<State> st, std::string block) : m_state(std::move(st)), m_block(std::move(block))
        {
            m_state->pending.fetch_add(1, std::memory_order_acq_rel);
        }
        std::shared_ptr<State> m_state;
        std::string m_block;
        bool m_ran{false};
        std::optional<size_t> m_reached;
    };

    /// One pending post for the block `block_hash` (hex). The count lives on
    /// the heap: a handler destroyed after this object (in ~io_context)
    /// still lands on valid memory.
    std::shared_ptr<Hold> hold(std::string block_hash) const
    {
        return std::shared_ptr<Hold>(new Hold(m_state, std::move(block_hash)));
    }

    int pending() const { return m_state->pending.load(std::memory_order_acquire); }

private:
    std::shared_ptr<Hold::State> m_state = std::make_shared<Hold::State>();
};

/// One coin peer's proof that it processed the last won block sent to it.
/// The connection's IO thread only.
class WonBlockDelivery {
public:
    enum class State { None, Waiting, Delivered, NotDelivered };

    /// The block went out; the ping with `nonce` follows it.
    void sent(const uint256& block, uint64_t nonce)
    {
        m_block = block;
        m_nonce = nonce;
        m_state = State::Waiting;
    }

    /// We answered the peer's request for parts of `block`. True: the ping
    /// with `nonce` follows the answer, and only its pong ends the wait.
    /// False for another block (no ping needed).
    bool answered(const uint256& block, uint64_t nonce)
    {
        if (m_state == State::None || block != m_block)
            return false;
        m_nonce = nonce;
        m_state = State::Waiting;
        return true;
    }

    /// A pong. True when it is the one the wait is for (the block is processed).
    bool pong(uint64_t nonce)
    {
        if (m_state != State::Waiting || nonce != m_nonce)
            return false;
        m_state = State::Delivered;
        return true;
    }

    /// The connection ended. True when a wait was open: not delivered.
    bool lost()
    {
        if (m_state != State::Waiting)
            return false;
        m_state = State::NotDelivered;
        return true;
    }

    bool waiting() const { return m_state == State::Waiting; }
    State state() const { return m_state; }
    const uint256& block() const { return m_block; }

private:
    uint256 m_block;
    uint64_t m_nonce{0};
    State m_state{State::None};
};

/// Runs `ioc` after its stop until no post of `posts` is pending and
/// `settled` (empty: not checked) returns true, or until `limit` has passed.
/// True when that state was reached. Call it on the thread that ran `ioc`,
/// after the threads that post to it are joined. Other ready handlers run as
/// well, as in normal work (the coin connections keep reading, so a request
/// for the block's parts is answered); one that throws is logged, as in the
/// run loop.
inline bool drain_won_block_posts(boost::asio::io_context& ioc,
                                  const WonBlockPosts& posts,
                                  const std::function<bool()>& settled,
                                  std::chrono::milliseconds limit)
{
    const auto done = [&]() {
        return posts.pending() == 0 && (!settled || settled());
    };
    const auto until = std::chrono::steady_clock::now() + limit;
    while (!done()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= until)
            return false;
        if (ioc.stopped())
            ioc.restart();
        try {
            ioc.run_for(std::min<std::chrono::steady_clock::duration>(
                until - now, std::chrono::milliseconds(10)));
        } catch (const std::exception& e) {
            LOG_ERROR << "ioc handler exception during the won-block drain: " << e.what();
        }
        // Out of work but not done (a pong still owed): do not spin.
        if (ioc.stopped() && !done())
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

} // namespace core::coin
