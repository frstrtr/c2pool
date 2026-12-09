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
//   [6] node.cpp: prune_shares() holds no evictor;
//   [7] a real node: the IO thread learns txs and runs the IO-phase evictor
//       while another thread registers template txs (register_template_txs,
//       as the stratum thread does); the cap holds, the newest template's txs
//       stay, and nothing races (run this target under ASan/TSan as well).
//
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main() calls
// run_bip110_known_txs_cap_checks().
// ---------------------------------------------------------------------------

#include "../known_txs_retention.hpp"
#include "../node.hpp"

#include <btclibs/util/strencodings.h>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>

#include <atomic>
#include <future>
#include <memory>
#include <thread>
#include <vector>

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

// [7]: the node as main_bip110 builds it (NodeImpl is a virtual base: the
// most-derived class constructs it with the io_context).
struct CapNode : public bip110::pool::Node
{
    CapNode(boost::asio::io_context* ctx, bip110::pool::Config* cfg)
        : bip110::pool::NodeImpl(ctx, cfg), bip110::pool::Node(ctx, cfg) {}

    // As the remember_tx handler stores a tx it did not know (IO thread).
    void learn_tx(const bip110::coin::MutableTransaction& tx)
    {
        const uint256 h = Hash(pack(bip110::coin::TX_WITH_WITNESS(tx)).get_span());
        if (!this->m_known_txs.contains(h)) {
            this->m_known_txs.emplace(h, bip110::coin::Transaction(tx));
            this->m_known_txs_order.push_back(h);
        }
    }
    std::size_t known() const { return this->m_known_txs.size(); }
    bool knows(const uint256& h) const { return this->m_known_txs.contains(h); }
};

bip110::coin::MutableTransaction tx_n(uint32_t n)
{
    bip110::coin::MutableTransaction tx;
    tx.version = 2;
    tx.locktime = n;
    bip110::coin::TxIn in;
    in.prevout.hash = uint256(static_cast<uint64_t>(n) + 1);
    in.prevout.index = n;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    bip110::coin::TxOut out;
    out.value = 1000 + n;
    tx.vout.push_back(out);
    return tx;
}

uint256 hash_of(const bip110::coin::MutableTransaction& tx)
{
    return Hash(pack(bip110::coin::TX_WITH_WITNESS(tx)).get_span());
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
    {
        // [7] Concurrency on a real node. The data dir is the private one the
        // peer_info KAT's main() sets.
        constexpr std::size_t kNodeCap = 64;
        constexpr uint32_t kRounds = 300;
        boost::asio::io_context ioc;
        auto guard = boost::asio::make_work_guard(ioc);
        std::thread io([&ioc] { ioc.run(); });
        bip110::pool::Config cfg;
        auto node = std::make_shared<CapNode>(&ioc, &cfg);
        node->set_cache_limits(10000, kNodeCap, 10000);

        std::atomic<bool> stop{false};
        std::vector<uint256> last_template;
        std::thread stratum([&] {
            for (uint32_t r = 0; r < kRounds; ++r) {
                nlohmann::json txs = nlohmann::json::array();
                std::vector<uint256> hashes;
                for (uint32_t k = 0; k < 3; ++k) {
                    const auto tx = tx_n(1'000'000 + r * 3 + k);
                    txs.push_back({{"data", HexStr(pack(bip110::coin::TX_WITH_WITNESS(tx)).get_span())}});
                    hashes.push_back(hash_of(tx));
                }
                node->register_template_txs(uint256(static_cast<uint64_t>(r) + 7), txs);
                last_template = hashes;
            }
        });
        for (uint32_t r = 0; r < kRounds; ++r) {
            std::promise<void> done;
            boost::asio::post(ioc, [&, r] {
                for (uint32_t k = 0; k < 10; ++k)
                    node->learn_tx(tx_n(r * 10 + k));
                node->evict_known_txs_io_phase();
                done.set_value();
            });
            done.get_future().wait();
        }
        stratum.join();
        std::promise<std::pair<std::size_t, bool>> fin;
        boost::asio::post(ioc, [&] {
            node->evict_known_txs_io_phase();
            bool kept = true;
            for (const auto& h : last_template)
                kept = kept && node->knows(h);
            fin.set_value({node->known(), kept});
        });
        const auto [size, kept] = fin.get_future().get();
        std::printf("      node cache: %zu tx(s), cap %zu\n", size, kNodeCap);
        kexpect("[7] with template txs registered concurrently, the IO-phase pass holds the cap", size <= kNodeCap);
        kexpect("[7] the newest template's txs stay (the retention window owns them)", kept);
        guard.reset();
        ioc.stop();
        io.join();
    }
    return g_kfail;
}
