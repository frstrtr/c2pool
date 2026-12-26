// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// bip110::coin::p2p::ServedBlocks -- the blocks relayed to one coin peer, by
// hash. They answer the peer's getblocktxn (BIP 152) and its
// getdata(MSG_BLOCK / MSG_WITNESS_BLOCK).
//
// How many. A Core node answers a getblocktxn for a block at most
// MAX_BLOCKTXN_DEPTH = 10 below its tip (net_processing.cpp): the tip and the
// 10 blocks below it. The same number is kept here, kKept = 11: the last 11
// blocks relayed to the peer, whoever of the pool solved them. Each carries the
// network's proof of work and a pool solves blocks no faster than the network
// does, so by the time a block makes room the tip is, on average, at least 11
// blocks further.
//
// Memory. While the RDTS weight cap applies, a block has at most
// RDTS_MAX_BLOCK_WEIGHT = 800000 weight units (params.hpp), so at most 800000
// bytes, and 11 of them 8.8 MB. The cap ends at a median time past of
// RDTS_EXPIRY_TIME = 1819756800 (2027-09-01); from then on a block has at most
// MAX_BLOCK_WEIGHT = 4000000 weight units (template_builder.hpp), so at most
// 4000000 bytes, and 11 of them 44 MB. The connections share one copy of a
// block: these are the bounds for all the connections that got the same
// relays, not for each of them.

#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <deque>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

namespace bip110::coin::p2p {

class ServedBlocks
{
public:
    using Bytes = std::vector<unsigned char>;

    static constexpr std::size_t kKept = 11;

    /// A relayed block. The peer gets it once more for each of getblocktxn and
    /// getdata; the flags say which of the two was answered.
    struct Block
    {
        uint256                      hash;
        std::shared_ptr<const Bytes> bytes;
        bool                         txs_served{false};    // getblocktxn
        bool                         body_served{false};   // getdata
    };

    /// A block just relayed to the peer: it is the newest one, with both
    /// answers open, also when it was relayed before.
    void add(const uint256& hash, const Bytes& bytes)
    {
        std::erase_if(m_blocks, [&hash](const auto& b) { return b.hash == hash; });
        m_blocks.push_back(Block{hash, one_copy(bytes)});
        if (m_blocks.size() > kKept)
            m_blocks.pop_front();
    }

    /// A new connection to the peer: both answers of every block are open.
    void reopen()
    {
        for (auto& b : m_blocks)
            b.txs_served = b.body_served = false;
    }

    /// The block; null when it is not kept. Valid until add().
    Block* find(const uint256& hash) { return const_cast<Block*>(std::as_const(*this).find(hash)); }
    const Block* find(const uint256& hash) const
    {
        const auto it = std::find_if(m_blocks.begin(), m_blocks.end(),
                                     [&hash](const auto& b) { return b.hash == hash; });
        return it == m_blocks.end() ? nullptr : &*it;
    }

private:
    // A relay hands the same bytes to one connection after the other: they
    // hold the same copy.
    static std::shared_ptr<const Bytes> one_copy(const Bytes& bytes)
    {
        static std::mutex mutex;
        static std::weak_ptr<const Bytes> last;
        std::lock_guard<std::mutex> lock(mutex);
        auto held = last.lock();
        if (!held || *held != bytes) {
            held = std::make_shared<const Bytes>(bytes);
            last = held;
        }
        return held;
    }

    std::deque<Block> m_blocks;   // the newest last
};

} // namespace bip110::coin::p2p
