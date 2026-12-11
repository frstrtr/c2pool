// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The m_known_txs cap on the BIP110 sharechain node's live clean pass, and
// the thread m_known_txs belongs to. NodeImpl::evict_known_txs_io_phase()
// applies m_max_known_txs to the peer-learned txs (oldest-first) once per
// clean_tracker() cycle, from its IO-phase post; the template window's txs are
// the window's.
//
//   [1] a share stream with a periodic pass stays at the cap, the recency
//       sidecar in step, the newest txs kept;
//   [2] under the cap a pass evicts nothing;
//   [3] control: the same stream without a pass grows past the cap;
//   [4] main_bip110.cpp: the live 5 s tick calls clean_tracker(); node.cpp:
//       clean_tracker() calls evict_known_txs_io_phase() inside its IO-phase
//       post (after `boost::asio::post(*m_context`). Code lines only, so a
//       call that is commented out does not count;
//   [5] node.cpp: evict_known_txs_io_phase() applies m_max_known_txs with the
//       template window, inside a try;
//   [6] node.cpp: prune_shares() holds no evictor;
//   [7] a real node: the IO thread runs the remember_tx handler (a peer's tx
//       bodies), forget_tx, the have_tx advert sweep and the IO-phase
//       evictor while another thread calls register_template_txs (posted to
//       the IO thread); the cap holds, the newest template's txs stay, every
//       round's txs are stored, nothing races (run under TSan as well);
//   [8] m_known_txs belongs to the IO thread: main_bip110 builds the node and
//       the StratumServer on one io_context run once, with no std::thread;
//       no lock guards it; register_template_txs posts from other threads;
//       the handlers go through store_known_tx / find_known_tx;
//   [9] the template window: its txs count toward neither the cap nor the
//       eviction; a learned tx the window also holds stays; the order list
//       stays within 2 x the cache + 1024 when the window rotates learned
//       txs out behind an old learned tx;
//  [10] control on a real node: with no cap pass the remember_tx handler
//       stores past the cap; one IO-phase pass brings the peer-learned txs
//       back to the cap.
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

#include <algorithm>
#include <atomic>
#include <future>
#include <memory>
#include <thread>
#include <tuple>
#include <vector>

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <fstream>
#include <map>
#include <set>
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

const std::deque<std::set<uint256>>& no_window()
{
    static const std::deque<std::set<uint256>> w;
    return w;
}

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

// Code lines only: block and line comments taken out, so a call or a check
// that is commented out does not count.
std::string code_only(const std::string& src)
{
    std::string out;
    out.reserve(src.size());
    for (std::size_t i = 0; i < src.size();) {
        if (src.compare(i, 2, "/*") == 0) {
            const std::size_t end = src.find("*/", i + 2);
            i = (end == std::string::npos) ? src.size() : end + 2;
        } else if (src.compare(i, 2, "//") == 0) {
            const std::size_t end = src.find('\n', i);
            i = (end == std::string::npos) ? src.size() : end;
        } else {
            out += src[i++];
        }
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

    // IO thread only (posted by the test).
    std::size_t known() const { return this->m_known_txs.size(); }
    static constexpr std::size_t kWindow = bip110::pool::NodeImpl::kTemplateRetainCap;
    // The peer-learned txs: the cache minus the template window's.
    std::size_t learned() const
    {
        std::set<uint256> owned;
        for (const auto& set : this->m_template_recent_sets)
            for (const auto& h : set)
                if (this->m_known_txs.contains(h)) owned.insert(h);
        return this->m_known_txs.size() - owned.size();
    }
    bool knows(const uint256& h) const { return this->m_known_txs.contains(h); }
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
                evicted += bip110::pool::enforce_known_txs_cap(known, order, no_window(), kCap);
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
                bip110::pool::enforce_known_txs_cap(known, order, no_window(), kCap) == 0 && known.size() == kCap);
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
    const std::string code = code_only(src);
    kexpect("[4..6] node.cpp readable", !src.empty());
    {
        const std::string main_code = code_only(pool_src("../../../c2pool/main_bip110.cpp"));
        kexpect("[4] main_bip110: the live 5 s tick calls clean_tracker() (code lines only)",
                count_of(main_code, "scn->clean_tracker();") == 1);
        const std::string body = function_body(code, "void NodeImpl::clean_tracker()");
        const auto io_post = body.find("boost::asio::post(*m_context");
        const auto call = body.find("evict_known_txs_io_phase();");
        kexpect("[4] clean_tracker() calls evict_known_txs_io_phase() inside its IO-phase post (code lines only)",
                !body.empty() && io_post != std::string::npos && call != std::string::npos && call > io_post);
    }
    {
        const std::string body = function_body(code, "void NodeImpl::evict_known_txs_io_phase()");
        kexpect("[5] evict_known_txs_io_phase() applies m_max_known_txs with the template window",
                body.find("bip110::pool::enforce_known_txs_cap(m_known_txs, m_known_txs_order,") != std::string::npos
                    && body.find("m_template_recent_sets, m_max_known_txs);") != std::string::npos);
        kexpect("[5] a throw in the cap pass stays inside it",
                body.find("try {") != std::string::npos && body.find("catch (const std::exception& e)") != std::string::npos
                    && body.find("try {") < body.find("enforce_known_txs_cap("));
    }
    {
        const std::string body = function_body(src, "void NodeImpl::prune_shares(");
        kexpect("[6] prune_shares() holds no evictor",
                !body.empty() && body.find("evict_known_txs_to_cap") == std::string::npos
                    && body.find("enforce_known_txs_cap") == std::string::npos);
    }
    {
        // [8] m_known_txs belongs to the IO thread.
        const std::string main_src = strip_line_comments(pool_src("../../../c2pool/main_bip110.cpp"));
        std::string flat;
        for (char ch : main_src) if (!std::isspace(static_cast<unsigned char>(ch))) flat.push_back(ch);
        kexpect("[8] main_bip110: the node is built on ioc",
                count_of(flat, "std::make_shared<bip110::pool::Node>(&ioc,") == 1);
        kexpect("[8] main_bip110: the StratumServer is built on the same ioc",
                count_of(flat, "std::make_unique<core::StratumServer>(ioc,") == 1);
        kexpect("[8] main_bip110: one ioc.run(), no other thread",
                count_of(flat, "ioc.run();") == 1 && count_of(flat, "std::thread") == 0
                    && count_of(flat, "std::async") == 0);
        const std::string hdr_all = pool_src("node.hpp");
        kexpect("[8] no lock guards m_known_txs",
                count_of(src, "m_known_txs_mutex") == 0 && count_of(hdr_all, "m_known_txs_mutex") == 0);
        const std::string reg = function_body(src, "void NodeImpl::register_template_txs(");
        const auto at_apply = reg.find("auto apply = [");
        const auto at_retain = reg.find("bip110::pool::retain_template_txs(m_template_recent_sets, m_known_txs,");
        const auto at_check = reg.find("if (m_context && !m_context->get_executor().running_in_this_thread())");
        const auto at_post = reg.find("boost::asio::post(*m_context, std::move(apply));");
        kexpect("[8] register_template_txs changes the map inside `apply`, posted to m_context off the IO thread",
                at_apply != std::string::npos && at_retain != std::string::npos && at_check != std::string::npos
                    && at_post != std::string::npos && at_apply < at_retain && at_retain < at_check
                    && at_check < at_post && count_of(reg, "retain_template_txs(") == 1);
        const char* owners[] = {
            "void NodeImpl::register_template_txs(",
            "void NodeImpl::evict_known_txs_io_phase()",
            "bool NodeImpl::store_known_tx(",
            "const coin::Transaction* NodeImpl::find_known_tx(",
            "std::vector<uint256> NodeImpl::send_shares(",
        };
        std::string rest = strip_line_comments(src);
        bool all_found = true;
        for (const char* sig : owners) {
            const std::string bare = function_body(rest, sig);
            all_found = all_found && !bare.empty();
            if (!bare.empty()) rest.erase(rest.find(bare), bare.size());
        }
        kexpect("[8] only the IO functions touch m_known_txs in node.cpp",
                all_found && count_of(rest, "m_known_txs") == 0);
        const std::string proto = strip_line_comments(pool_src("protocol_actual.cpp"));
        kexpect("[8] the protocol handlers use store_known_tx / find_known_tx only",
                !proto.empty() && count_of(proto, "m_known_txs") == 0
                    && count_of(proto, "store_known_tx(tx_hash, std::move(full_tx));") == 1);
    }
    {
        // [9] The template window owns its txs.
        using Window = std::deque<std::set<uint256>>;
        constexpr std::size_t kWinCap = 64;
        auto window_of = [](uint64_t first, std::size_t sets, std::size_t per) {
            Window w;
            for (std::size_t s = 0; s < sets; ++s) {
                std::set<uint256> set;
                for (std::size_t k = 0; k < per; ++k) set.insert(tx_hash(first + s * per + k));
                w.push_back(set);
            }
            return w;
        };
        auto fill = [](std::map<uint256, int>& known, const Window& w) {
            for (const auto& set : w) for (const auto& h : set) known.emplace(h, 2);
        };
        {
            std::map<uint256, int> known;
            std::deque<uint256> order;
            const Window w = window_of(1'000'000, 3, 40);
            fill(known, w);
            for (uint64_t i = 1; i <= 50; ++i) learn(known, order, i);
            const auto ev = bip110::pool::enforce_known_txs_cap(known, order, w, kWinCap);
            kexpect("[9] 3x40 window txs and 50 learned under a cap of 64: nothing evicted",
                    ev == 0 && known.size() == 170);
        }
        {
            std::map<uint256, int> known;
            std::deque<uint256> order;
            const Window w = window_of(1'000'000, 3, 40);
            fill(known, w);
            for (uint64_t i = 1; i <= 200; ++i) learn(known, order, i);
            const auto ev = bip110::pool::enforce_known_txs_cap(known, order, w, kWinCap);
            bool window_kept = true;
            for (const auto& set : w) for (const auto& h : set) window_kept = window_kept && known.contains(h);
            bool newest = true;
            for (uint64_t i = 200 - kWinCap + 1; i <= 200; ++i) newest = newest && known.contains(tx_hash(i));
            kexpect("[9] 200 learned: the newest 64 and every window tx stay",
                    ev == 200 - kWinCap && window_kept && newest && !known.contains(tx_hash(200 - kWinCap))
                        && known.size() == kWinCap + 120);
        }
        {
            std::map<uint256, int> known;
            std::deque<uint256> order;
            for (uint64_t i = 1; i <= 100; ++i) learn(known, order, i);
            Window w;
            w.push_back({tx_hash(5)});   // tx 5 was learned, then landed in our template
            const auto ev = bip110::pool::enforce_known_txs_cap(known, order, w, 10);
            bool newest = true;
            for (uint64_t i = 91; i <= 100; ++i) newest = newest && known.contains(tx_hash(i));
            kexpect("[9] a learned tx the window also holds stays; the older learned go",
                    known.contains(tx_hash(5)) && !known.contains(tx_hash(4)) && !known.contains(tx_hash(6))
                        && newest && ev == 89 && known.size() == 11);
        }
        {
            // An old learned tx at the front; 20,000 later learned txs pass
            // through a template and leave with the window rotation.
            std::map<uint256, int> known;
            std::deque<uint256> order;
            learn(known, order, 1);
            std::size_t max_order = 0;
            for (uint64_t i = 2; i <= 20'001; ++i) {
                learn(known, order, i);
                known.erase(tx_hash(i));   // retain_template_txs rotated it out
                bip110::pool::enforce_known_txs_cap(known, order, Window{}, kWinCap);
                max_order = std::max(max_order, order.size());
            }
            kexpect("[9] the order list stays within 2 x the cache + 1024",
                    known.size() == 1 && max_order <= 2 * known.size() + 1024 + 1);
            kexpect("[9] the old learned tx stays at the front", !order.empty() && order.front() == tx_hash(1));
        }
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
        // advert sweep, and the cap pass, while the thread above calls
        // register_template_txs (its change is posted to this thread).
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
        std::promise<std::tuple<std::size_t, std::size_t, bool>> fin;
        boost::asio::post(ioc, [&] {
            node->evict_known_txs_io_phase();
            bool kept = true;
            for (const auto& h : last_template)
                kept = kept && node->knows(h);
            fin.set_value({node->known(), node->learned(), kept});
        });
        const auto [size, learned, kept] = fin.get_future().get();
        std::printf("      node cache: %zu tx(s), %zu peer-learned, cap %zu\n", size, learned, kNodeCap);
        kexpect("[7] with template txs registered concurrently, the peer-learned txs stay at the cap", learned == kNodeCap);
        kexpect("[7] the rest is the template window (8 templates x 3 txs at most)",
                size - learned <= CapNode::kWindow * 3);
        kexpect("[7] the newest template's txs stay (the retention window owns them)", kept);
        kexpect("[7] every remember_tx round stored its txs (the handler path)", stored_by_peer == kRounds);
        kexpect("[7] the peer was never dropped", node->closed.empty());
        guard.reset();
        ioc.stop();
        io.join();
    }
    {
        // [10] The no-pass control on a real node: the remember_tx handler
        // (a peer's tx bodies) on the IO thread stores past the cap while no
        // cap pass runs; one IO-phase pass brings the peer-learned txs back
        // to the cap.
        constexpr std::size_t kNodeCap = 64;
        constexpr uint32_t kRounds = 20;   // 10 txs a round: 200 > 64
        boost::asio::io_context ioc;
        auto guard = boost::asio::make_work_guard(ioc);
        std::thread io([&ioc] { ioc.run(); });
        bip110::pool::Config cfg;
        auto node = std::make_shared<CapNode>(&ioc, &cfg);
        node->set_cache_limits(10000, kNodeCap, 10000);
        SocketPeer peer;
        std::promise<std::tuple<std::size_t, std::size_t>> fin;
        boost::asio::post(ioc, [&] {
            for (uint32_t r = 0; r < kRounds; ++r) {
                auto remember = std::make_unique<bip110::pool::message_remember_tx>();
                auto forget = std::make_unique<bip110::pool::message_forget_tx>();
                for (uint32_t k = 0; k < 10; ++k) {
                    const auto tx = tx_n(5'000'000 + r * 10 + k);
                    remember->m_txs.push_back(tx);
                    forget->m_tx_hashes.push_back(hash_of(tx));
                }
                node->handle(std::move(remember), peer.peer);
                node->handle(std::move(forget), peer.peer);
            }
            const std::size_t before = node->learned();
            node->evict_known_txs_io_phase();
            fin.set_value({before, node->learned()});
        });
        const auto [before, after] = fin.get_future().get();
        std::printf("      no pass: %zu peer-learned; after one pass: %zu, cap %zu\n", before, after, kNodeCap);
        kexpect("[10] control: with no cap pass the handler stores past the cap",
                before == static_cast<std::size_t>(kRounds) * 10 && before > kNodeCap);
        kexpect("[10] one IO-phase pass brings the peer-learned txs to the cap", after == kNodeCap);
        kexpect("[10] the peer was never dropped", node->closed.empty());
        guard.reset();
        ioc.stop();
        io.join();
    }
    return g_kfail;
}
