// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// bip110::coin::p2p::WonBlockDeliveries -- the delivery of each block relayed
// to one coin peer: one core::coin::WonBlockDelivery
// (core/coin/won_block_drain.hpp) per block, each with the nonce of its own
// last ping.
//
// Why one per block. ServedBlocks keeps the last kKept blocks relayed to the
// peer, so the peer may ask for an earlier block's parts after a later block
// went out: ours, then a block another pool node solved. The answer for the
// earlier block gets its own ping, and only that ping's pong ends its wait.
// A single delivery would follow the later block only: the pong of the ping
// after it could end the stop's wait while the answer for ours was still on
// its way.
//
// How many. kOpen = ServedBlocks::kKept, and the same blocks: NodeP2P adds a
// relayed block to its ServedBlocks and then calls sent() with the same hash
// (neither for a block whose header cannot be read), and both drop their
// oldest block past the bound. A block past the bound cannot be asked for,
// so its wait goes with it; sent() returns that block when it still waited, and
// NodeP2P logs it.
//
// The connection's IO thread only (NodeP2P's handlers and sends).

#include "served_blocks.hpp"

#include <core/coin/won_block_drain.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <vector>

namespace bip110::coin::p2p {

class WonBlockDeliveries
{
public:
    using State = core::coin::WonBlockDelivery::State;

    static constexpr std::size_t kOpen = ServedBlocks::kKept;

    /// `block` went out; the ping with `nonce` follows it. Its own wait
    /// starts, also when it was sent before (it is the newest then, as in
    /// ServedBlocks::add). The other blocks keep theirs. Past kOpen the oldest
    /// block goes, as in ServedBlocks; returned when it was still waiting.
    std::optional<uint256> sent(const uint256& block, uint64_t nonce)
    {
        std::erase_if(m_blocks, [&block](const auto& d) { return d.block() == block; });
        m_blocks.emplace_back();
        m_blocks.back().sent(block, nonce);
        if (m_blocks.size() <= kOpen)
            return std::nullopt;
        std::optional<uint256> dropped;
        if (m_blocks.front().waiting())
            dropped = m_blocks.front().block();
        m_blocks.pop_front();
        return dropped;
    }

    /// We answered the peer's request for parts of `block`. True: the ping
    /// with `nonce` follows the answer, and only its pong ends that block's
    /// wait. False for a block not sent here (no ping needed).
    bool answered(const uint256& block, uint64_t nonce)
    {
        const auto it = find(block);
        return it != m_blocks.end() && it->answered(block, nonce);
    }

    /// A pong. The block whose wait it ends (processed by the peer); none for
    /// a keepalive pong or an earlier ping's.
    std::optional<uint256> pong(uint64_t nonce)
    {
        for (auto& d : m_blocks)
            if (d.pong(nonce))
                return d.block();
        return std::nullopt;
    }

    /// The connection ended: every block still waiting is not delivered.
    /// Those blocks, the oldest first.
    std::vector<uint256> lost()
    {
        std::vector<uint256> out;
        for (auto& d : m_blocks)
            if (d.lost())
                out.push_back(d.block());
        return out;
    }

    bool waiting() const
    {
        return std::any_of(m_blocks.begin(), m_blocks.end(), [](const auto& d) { return d.waiting(); });
    }

    /// The blocks still waiting, the oldest first.
    std::vector<uint256> waiting_blocks() const
    {
        std::vector<uint256> out;
        for (const auto& d : m_blocks)
            if (d.waiting())
                out.push_back(d.block());
        return out;
    }

    /// One block's state; None when it was not sent here (or went past kOpen).
    State state(const uint256& block) const
    {
        const auto it = find(block);
        return it == m_blocks.end() ? State::None : it->state();
    }

    /// The state of the block sent last; None before the first.
    State last_state() const { return m_blocks.empty() ? State::None : m_blocks.back().state(); }

private:
    std::deque<core::coin::WonBlockDelivery>::iterator find(const uint256& block)
    {
        return std::find_if(m_blocks.begin(), m_blocks.end(), [&block](const auto& d) { return d.block() == block; });
    }
    std::deque<core::coin::WonBlockDelivery>::const_iterator find(const uint256& block) const
    {
        return std::find_if(m_blocks.begin(), m_blocks.end(), [&block](const auto& d) { return d.block() == block; });
    }

    std::deque<core::coin::WonBlockDelivery> m_blocks;   // the one sent last at the back
};

} // namespace bip110::coin::p2p
