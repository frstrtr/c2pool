// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The m_known_txs cap on the BIP110 sharechain node's live clean pass.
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
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main() calls
// run_bip110_known_txs_cap_checks().
// ---------------------------------------------------------------------------

#include "../known_txs_retention.hpp"

#include <core/uint256.hpp>

#include <cstdint>
#include <cstdio>
#include <deque>
#include <fstream>
#include <map>
#include <sstream>
#include <string>

#ifndef BIP110_POOL_NODE_SRC
#error "BIP110_POOL_NODE_SRC must be defined to the path of src/impl/bip110/pool/node.cpp"
#endif

namespace {

int g_kfail = 0;
void kexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_kfail;
}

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
    std::ifstream in(BIP110_POOL_NODE_SRC);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

int run_bip110_known_txs_cap_checks()
{
    std::printf("bip110 known_txs cap: enforced on the live clean pass (IO thread)\n");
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
                evicted += bip110::pool::enforce_known_txs_cap(known, order, kCap);
                bounded = bounded && known.size() <= kCap && order.size() == known.size();
            }
        }
        bool newest = true;
        for (uint64_t i = next - kCap; i < next; ++i)
            newest = newest && known.contains(tx_hash(i));
        kexpect("[1] a periodic pass keeps the cache at the cap, the sidecar in step",
                bounded && known.size() == kCap && evicted == (next - 1) - kCap);
        kexpect("[1] the newest txs are kept, the oldest evicted",
                newest && !known.contains(tx_hash(next - kCap - 1)));
    }
    {
        std::map<uint256, int> known;
        std::deque<uint256> order;
        for (uint64_t i = 1; i <= kCap; ++i)
            learn(known, order, i);
        kexpect("[2] under the cap a pass evicts nothing",
                bip110::pool::enforce_known_txs_cap(known, order, kCap) == 0 && known.size() == kCap);
    }
    {
        std::map<uint256, int> known;
        std::deque<uint256> order;
        uint64_t next = 1;
        for (int share = 1; share <= kShares; ++share)
            for (int k = 0; k < kTxsPerShare; ++k)
                learn(known, order, next++);
        kexpect("[3] control: without a pass the cache grows past the cap",
                known.size() == static_cast<std::size_t>(kShares) * kTxsPerShare);
    }
    const std::string src = node_src();
    kexpect("[4..6] node.cpp readable", !src.empty());
    {
        const std::string body = function_body(src, "void NodeImpl::clean_tracker()");
        const auto io_post = body.find("boost::asio::post(*m_context");
        const auto call = body.find("evict_known_txs_io_phase();");
        kexpect("[4] clean_tracker() calls evict_known_txs_io_phase() inside its IO-phase post",
                !body.empty() && io_post != std::string::npos && call != std::string::npos && call > io_post);
    }
    {
        const std::string body = function_body(src, "void NodeImpl::evict_known_txs_io_phase()");
        kexpect("[5] evict_known_txs_io_phase() applies m_max_known_txs to the node's containers",
                body.find("bip110::pool::enforce_known_txs_cap(m_known_txs, m_known_txs_order, m_max_known_txs)")
                    != std::string::npos);
    }
    {
        const std::string body = function_body(src, "void NodeImpl::prune_shares(");
        kexpect("[6] prune_shares() holds no evictor",
                !body.empty() && body.find("evict_known_txs_to_cap") == std::string::npos
                    && body.find("enforce_known_txs_cap") == std::string::npos);
    }
    return g_kfail;
}
