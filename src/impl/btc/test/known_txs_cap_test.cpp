// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The m_known_txs cap on the BTC sharechain node's live clean pass.
// NodeImpl::evict_known_txs_io_phase() applies m_max_known_txs (oldest-first,
// core::evict_known_txs_to_cap) once per clean_tracker() cycle, from its
// IO-phase post: remember_tx inserts into m_known_txs on the IO thread.
//
//   [1] a share stream with a periodic pass stays at the cap, the recency
//       sidecar in step, the newest txs kept;
//   [2] under the cap a pass evicts nothing;
//   [3] control: the same stream without a pass grows past the cap;
//   [4] node.cpp: clean_tracker() calls evict_known_txs_io_phase() inside its
//       IO-phase post (after `boost::asio::post(*m_context`);
//   [5] node.cpp: evict_known_txs_io_phase() applies m_max_known_txs to
//       m_known_txs / m_known_txs_order;
//   [6] node.cpp: prune_shares() holds no evictor.
//
// Folded into btc_share_test (BTC_NODE_SRC names src/impl/btc/node.cpp).
// ---------------------------------------------------------------------------

#include <impl/btc/known_txs_retention.hpp>

#include <core/uint256.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <deque>
#include <fstream>
#include <map>
#include <sstream>
#include <string>

#ifndef BTC_NODE_SRC
#error "BTC_NODE_SRC must be defined to the path of src/impl/btc/node.cpp"
#endif

namespace {

uint256 tx_hash(uint64_t i) { return uint256(i); }

// remember_tx-style learn: a new hash goes into the map and onto the sidecar.
void learn(std::map<uint256, int>& known, std::deque<uint256>& order, uint64_t i)
{
    const auto h = tx_hash(i);
    if (!known.contains(h)) {
        known.emplace(h, 1);
        order.push_back(h);
    }
}

constexpr std::size_t kCap            = 64;
constexpr int         kShares         = 2000;
constexpr int         kTxsPerShare    = 7;
constexpr int         kSharesPerClean = 25;

std::string function_body(const std::string& src, const std::string& sig)
{
    const auto start = src.find(sig);
    if (start == std::string::npos)
        return "";
    auto end = src.find("\n}\n", start);
    if (end == std::string::npos)
        end = src.size();
    return src.substr(start, end - start);
}

std::string node_src()
{
    std::ifstream in(BTC_NODE_SRC);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

TEST(BtcKnownTxsCap, APeriodicPassKeepsTheCacheAtTheCap)
{
    std::map<uint256, int> known;
    std::deque<uint256> order;
    uint64_t next = 1;
    std::size_t evicted = 0;
    bool bounded = true;
    for (int share = 1; share <= kShares; ++share) {
        for (int k = 0; k < kTxsPerShare; ++k)
            learn(known, order, next++);
        if (share % kSharesPerClean == 0) {
            evicted += btc::enforce_known_txs_cap(known, order, kCap);
            bounded = bounded && known.size() <= kCap && order.size() == known.size();
        }
    }
    EXPECT_TRUE(bounded) << "[1] the cache and its sidecar stay at the cap after each pass";
    EXPECT_EQ(known.size(), kCap);
    EXPECT_EQ(evicted, (next - 1) - kCap);
    for (uint64_t i = next - kCap; i < next; ++i)
        EXPECT_TRUE(known.contains(tx_hash(i))) << "[1] newest kept: " << i;
    EXPECT_FALSE(known.contains(tx_hash(next - kCap - 1))) << "[1] the oldest evicted";
}

TEST(BtcKnownTxsCap, UnderTheCapAPassEvictsNothing)
{
    std::map<uint256, int> known;
    std::deque<uint256> order;
    for (uint64_t i = 1; i <= kCap; ++i)
        learn(known, order, i);
    EXPECT_EQ(btc::enforce_known_txs_cap(known, order, kCap), 0u);
    EXPECT_EQ(known.size(), kCap);
    EXPECT_EQ(order.size(), kCap);
}

TEST(BtcKnownTxsCap, ControlWithoutAPassTheCacheGrows)
{
    std::map<uint256, int> known;
    std::deque<uint256> order;
    uint64_t next = 1;
    for (int share = 1; share <= kShares; ++share)
        for (int k = 0; k < kTxsPerShare; ++k)
            learn(known, order, next++);
    EXPECT_EQ(known.size(), static_cast<std::size_t>(kShares) * kTxsPerShare);
}

TEST(BtcKnownTxsCap, TheLiveCleanPassCallsTheEvictor)
{
    const std::string src = node_src();
    ASSERT_FALSE(src.empty()) << "node.cpp readable";
    {
        const std::string body = function_body(src, "void NodeImpl::clean_tracker()");
        const auto io_post = body.find("boost::asio::post(*m_context");
        const auto call = body.find("evict_known_txs_io_phase();");
        EXPECT_FALSE(body.empty());
        EXPECT_NE(io_post, std::string::npos);
        EXPECT_NE(call, std::string::npos);
        EXPECT_GT(call, io_post) << "[4] the evictor runs inside clean_tracker's IO-phase post";
    }
    {
        const std::string body = function_body(src, "void NodeImpl::evict_known_txs_io_phase()");
        EXPECT_NE(body.find("btc::enforce_known_txs_cap(m_known_txs, m_known_txs_order, m_max_known_txs)"),
                  std::string::npos) << "[5] the evictor applies m_max_known_txs to the node's containers";
        EXPECT_NE(body.find("std::try_to_lock"), std::string::npos)
            << "[5] the evictor never blocks the IO thread on the tracker lock";
    }
    {
        const std::string body = function_body(src, "void NodeImpl::prune_shares(");
        EXPECT_FALSE(body.empty());
        EXPECT_EQ(body.find("evict_known_txs_to_cap"), std::string::npos) << "[6] prune_shares holds no evictor";
        EXPECT_EQ(body.find("enforce_known_txs_cap"), std::string::npos) << "[6] prune_shares holds no evictor";
    }
}
