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
//   [7] a real node: the IO thread runs the remember_tx handler (a peer's tx
//       bodies), forget_tx, the have_tx advert sweep and the IO-phase
//       evictor while another thread registers template txs
//       (register_template_txs, as the stratum thread does); the cap holds,
//       the newest template's txs stay, every round's txs are stored, and
//       nothing races (run this target under TSan as well);
//   [8] m_known_txs has one lock (m_known_txs_mutex): the functions that
//       touch it hold it, the handlers go through store_known_tx /
//       find_known_tx, send_shares takes it after the tracker lock.
//
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main() calls
// run_bip110_known_txs_cap_checks().
// ---------------------------------------------------------------------------

#include "../known_txs_retention.hpp"
#include "../messages.hpp"
#include "../node.hpp"
#include "../peer.hpp"

#include <btclibs/util/strencodings.h>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/socket.hpp>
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

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string node_src() { return read_text(BIP110_POOL_NODE_SRC); }

// A sibling of node.cpp (protocol_actual.cpp, node.hpp).
std::string pool_src(const std::string& name)
{
    std::string p = BIP110_POOL_NODE_SRC;
    return read_text(p.substr(0, p.rfind('/') + 1) + name);
}

std::string strip_line_comments(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n') ++i;
            if (i < s.size()) out.push_back('\n');
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

std::size_t count_of(const std::string& hay, const std::string& needle)
{
    std::size_t n = 0;
    for (auto at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + needle.size())) ++n;
    return n;
}

// [7]: the node as main_bip110 builds it (NodeImpl is a virtual base: the
// most-derived class constructs it with the io_context).
struct CapNode : public bip110::pool::Node
{
    CapNode(boost::asio::io_context* ctx, bip110::pool::Config* cfg)
        : bip110::pool::NodeImpl(ctx, cfg), bip110::pool::Node(ctx, cfg) {}

    // The real protocol handlers (remember_tx, forget_tx).
    using bip110::pool::Actual::handle;
    // close_connection is recorded, not executed (the test peer is not managed).
    void close_connection(const NetService& addr) override { closed.push_back(addr); }
    std::vector<NetService> closed;

    std::size_t known() const
    {
        std::lock_guard<std::mutex> lk(this->m_known_txs_mutex);
        return this->m_known_txs.size();
    }
    bool knows(const uint256& h) const
    {
        std::lock_guard<std::mutex> lk(this->m_known_txs_mutex);
        return this->m_known_txs.contains(h);
    }
};

// [7] a peer the remember_tx handler charges: one end of a loopback pair.
struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override
    {
        static const std::vector<std::byte> p{
            std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
        return p;
    }
};

struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<boost::asio::ip::tcp::acceptor> acceptor;
    std::unique_ptr<boost::asio::ip::tcp::socket> theirs;
    StubCommunicator stub;
    bip110::pool::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        using boost::asio::ip::tcp;
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        acceptor->listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<bip110::pool::NodeImpl::peer_t>(sock);
    }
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
        // [8] One lock for m_known_txs: every function of node.cpp that
        // touches it holds m_known_txs_mutex, the handlers go through
        // store_known_tx / find_known_tx, and send_shares takes it after the
        // tracker lock (the lock order).
        const std::string lock = "std::lock_guard<std::mutex> lk(m_known_txs_mutex);";
        const char* owners[] = {
            "void NodeImpl::register_template_txs(",
            "void NodeImpl::evict_known_txs_io_phase()",
            "bool NodeImpl::store_known_tx(",
            "std::optional<coin::Transaction> NodeImpl::find_known_tx(",
        };
        bool locked = true;
        std::string rest = strip_line_comments(src);
        for (const char* sig : owners) {
            const std::string body = function_body(src, sig);
            locked = locked && !body.empty() && body.find(lock) != std::string::npos;
            const std::string bare = function_body(rest, sig);
            if (!bare.empty()) rest.erase(rest.find(bare), bare.size());
        }
        kexpect("[8] register_template_txs, the cap pass, store and find hold m_known_txs_mutex", locked);
        const std::string send = function_body(src, "std::vector<uint256> NodeImpl::send_shares(");
        const auto at_tracker = send.find("std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);");
        const auto at_known = send.find("std::lock_guard<std::mutex> known_lk(m_known_txs_mutex);");
        const auto at_use = send.find("m_known_txs,");
        kexpect("[8] send_shares takes m_known_txs_mutex after the tracker lock, before its first use",
                at_tracker != std::string::npos && at_known != std::string::npos && at_use != std::string::npos
                    && at_tracker < at_known && at_known < at_use);
        const std::string bare_send = function_body(rest, "std::vector<uint256> NodeImpl::send_shares(");
        if (!bare_send.empty()) rest.erase(rest.find(bare_send), bare_send.size());
        kexpect("[8] no other node.cpp code touches m_known_txs", count_of(rest, "m_known_txs") == 0);
        const std::string proto = strip_line_comments(pool_src("protocol_actual.cpp"));
        kexpect("[8] the protocol handlers use store_known_tx / find_known_tx only",
                !proto.empty() && count_of(proto, "m_known_txs") == 0
                    && count_of(proto, "store_known_tx(tx_hash, std::move(full_tx));") == 1);
        const std::string hdr = pool_src("node.hpp");
        const std::string adv = function_body(hdr, "void advertise_known_txs(");
        kexpect("[8] the have_tx advert sweep reads m_known_txs under m_known_txs_mutex",
                adv.find("std::lock_guard<std::mutex> lk(m_known_txs_mutex);") != std::string::npos);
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
        // The IO thread, each round: a peer's remember_tx bodies (the handler
        // stores the txs it did not know), the peer's forget_tx, the have_tx
        // advert sweep, and the cap pass. All three writers of m_known_txs run
        // concurrently with the stratum thread above.
        SocketPeer peer;
        std::size_t stored_by_peer = 0;
        for (uint32_t r = 0; r < kRounds; ++r) {
            std::promise<void> done;
            boost::asio::post(ioc, [&, r] {
                auto remember = std::make_unique<bip110::pool::message_remember_tx>();
                auto forget = std::make_unique<bip110::pool::message_forget_tx>();
                for (uint32_t k = 0; k < 10; ++k) {
                    const auto tx = tx_n(r * 10 + k);
                    remember->m_txs.push_back(tx);
                    forget->m_tx_hashes.push_back(hash_of(tx));
                }
                const uint256 newest = forget->m_tx_hashes.back();
                node->handle(std::move(remember), peer.peer);
                if (node->knows(newest))
                    ++stored_by_peer;
                node->handle(std::move(forget), peer.peer);
                node->advertise_known_txs();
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
        kexpect("[7] every remember_tx round stored its txs (the handler path)", stored_by_peer == kRounds);
        kexpect("[7] the peer was never dropped", node->closed.empty());
        guard.reset();
        ioc.stop();
        io.join();
    }
    return g_kfail;
}
