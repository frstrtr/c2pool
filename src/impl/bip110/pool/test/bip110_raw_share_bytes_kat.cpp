// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The received bytes of a share follow the chain.
//
// Phase 2 keeps a share's received bytes for relay. They are kept by share
// OBJECT and only for the object the chain adopts, first in
// m_raw_share_pending; attempt_verify() accepting the share moves them to
// m_raw_share_cache, the bytes send_shares relays. Pinned on the real
// bip110::pool::NodeImpl (default ctor: no LevelDB, no peers):
//
//   [1] an adopted share's bytes wait in m_raw_share_pending; the relay cache
//       holds none before attempt_verify() accepts the share;
//   [2] acceptance (m_on_share_verified) moves the exact bytes to the relay
//       cache;
//   [3] a share attempt_verify() refuses (any of its checks, the required
//       share target among them) keeps no bytes;
//   [4] a share leaving the chain unverified keeps no bytes;
//   [5] a verified share the chain drops leaves the relay cache;
//   [6] a duplicate (same hash, another object, other bytes) adds none and
//       leaves the adopted share's bytes as they were, before and after
//       acceptance;
//   [7] a phase-1 failure and bytes under another type number add none;
//   [8] clean_tracker() limits each map on its own, every cycle;
//   [9] source: only the acceptance hook writes the relay cache, and
//       attempt_verify() reports a refusal from its catch only.
//
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main() calls
// run_bip110_raw_share_bytes_checks().
// ---------------------------------------------------------------------------

#include "../node.hpp"
#include "../share.hpp"

#include <core/netaddress.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <vector>

#ifndef BIP110_POOL_NODE_SRC
#error "BIP110_POOL_NODE_SRC must be defined to the path of src/impl/bip110/pool/node.cpp"
#endif

namespace {

namespace bp = bip110::pool;

int g_rfail = 0;
void rexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_rfail;
}

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint256 H(uint64_t n) { return uint256(0x200000 + n); }

// The io_context is declared before the node in every case, so the node (and
// the watchdog timer clean_tracker() arms on it) goes first.
struct RawNode : public bp::NodeImpl
{
    explicit RawNode(boost::asio::io_context& ioc) : bp::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        // processing_shares_phase2 ends with run_think(); a held slot makes
        // it return at once.
        m_think_running.store(true);
        m_context = &ioc;
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using bp::NodeImpl::processing_shares_phase2;
    using bp::NodeImpl::clean_tracker;
    using bp::NodeImpl::m_tracker;
    using bp::NodeImpl::m_tracker_mutex;
    using bp::NodeImpl::m_raw_share_cache;
    using bp::NodeImpl::m_raw_share_pending;
    using bp::NodeImpl::m_think_pool;
    using bp::NodeImpl::m_think_running;
    using bp::NodeImpl::m_clean_running;
};

constexpr uint64_t kVersion = bp::MergedMiningShare::version;

bp::MergedMiningShare* mk(const uint256& hash, const uint256& prev)
{
    auto* s = new bp::MergedMiningShare(hash, prev);
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = 1;
    return s;
}

bp::ShareType var(bp::MergedMiningShare* s)
{
    bp::ShareType v;
    v = s;
    return v;
}

// Bytes that name their share, so a swap shows.
chain::RawShare raw_of(uint64_t tag, uint64_t type = kVersion)
{
    std::vector<unsigned char> b(40, 0);
    for (int i = 0; i < 8; ++i)
        b[i] = static_cast<unsigned char>(tag >> (8 * i));
    return chain::RawShare(type, BaseScript(b));
}

bool same(const chain::RawShare& a, const chain::RawShare& b)
{
    return a.type == b.type && a.contents.m_data == b.contents.m_data;
}

bool holds(const std::unordered_map<uint256, chain::RawShare, bp::ShareHasher>& m,
           const uint256& h, const chain::RawShare& raw)
{
    auto it = m.find(h);
    return it != m.end() && same(it->second, raw);
}

// One share with its received bytes through phase 2 (the IO thread's step).
void ingest(RawNode& node, bp::MergedMiningShare* s, const chain::RawShare& raw)
{
    bp::HandleSharesData d;
    d.add(var(s), {}, raw);
    node.processing_shares_phase2(d, NetService{});
}

template <typename Done>
bool run_until(boost::asio::io_context& ioc, Done done, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!done() && std::chrono::steady_clock::now() < end) {
        ioc.run_for(std::chrono::milliseconds(5));
        if (ioc.stopped())
            ioc.restart();
    }
    return done();
}

// One clean_tracker() cycle: its compute phase on the compute thread, its IO
// phase on `ioc` (the node's context). False if it did not end.
bool clean_cycle(RawNode& node, boost::asio::io_context& ioc)
{
    node.m_think_running.store(false);
    node.m_clean_running.store(false);
    node.clean_tracker();
    std::promise<void> done;
    auto ran = done.get_future();
    boost::asio::post(node.m_think_pool, [&done] { done.set_value(); });
    ran.wait();
    const bool ended = run_until(ioc, [&] { return !node.m_clean_running.load(); },
                                 std::chrono::seconds(10));
    node.m_think_running.store(true);   // a run_think() still queued returns at once
    if (ioc.stopped())
        ioc.restart();
    ioc.poll();   // the watchdog's cancelled wait
    return ended;
}

std::string read_file(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

size_t count_of(const std::string& s, const std::string& what)
{
    size_t n = 0;
    for (size_t p = s.find(what); p != std::string::npos; p = s.find(what, p + what.size()))
        ++n;
    return n;
}

// Code lines only: block and line comments taken out, so a call or a check
// that is commented out does not count.
std::string code_only(const std::string& src)
{
    std::string out;
    out.reserve(src.size());
    for (size_t i = 0; i < src.size();) {
        if (src.compare(i, 2, "/*") == 0) {
            const size_t end = src.find("*/", i + 2);
            i = (end == std::string::npos) ? src.size() : end + 2;
        } else if (src.compare(i, 2, "//") == 0) {
            const size_t end = src.find('\n', i);
            i = (end == std::string::npos) ? src.size() : end;
        } else {
            out += src[i++];
        }
    }
    return out;
}

// A file beside node.cpp (BIP110_POOL_NODE_SRC).
std::string beside_node_cpp(const std::string& name)
{
    std::string f = BIP110_POOL_NODE_SRC;
    return f.substr(0, f.size() - std::string("node.cpp").size()) + name;
}

} // namespace

int run_bip110_raw_share_bytes_checks()
{
    std::printf("bip110 received share bytes: kept for the adopted object, "
                "relayed only once verified\n");
    QuietLog quiet;

    // [1] Adopted: the bytes wait outside the relay cache.
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        ingest(node, mk(H(1), uint256()), raw_of(1));
        rexpect("[1] the adopted share is in the chain", node.m_tracker.chain.contains(H(1)));
        rexpect("[1] its received bytes wait in the unverified map",
                holds(node.m_raw_share_pending, H(1), raw_of(1)));
        rexpect("[1] the relay cache holds no bytes before acceptance",
                node.m_raw_share_cache.count(H(1)) == 0);
    }

    // [2] Accepted: the exact bytes move to the relay cache.
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        ingest(node, mk(H(2), uint256()), raw_of(2));
        const bool hooked = static_cast<bool>(node.m_tracker.m_on_share_verified);
        rexpect("[2] the acceptance hook is wired by the default ctor", hooked);
        if (hooked)
            node.m_tracker.m_on_share_verified(H(2));   // what attempt_verify() calls on success
        rexpect("[2] acceptance moves the exact bytes to the relay cache",
                holds(node.m_raw_share_cache, H(2), raw_of(2)));
        rexpect("[2] and leaves none in the unverified map",
                node.m_raw_share_pending.count(H(2)) == 0);
    }

    // [3] Refused by attempt_verify(): no bytes anywhere. The share has no
    // coinbase, so the first check throws ("bad coinbase size",
    // share_init_verify); every refusal, the required share target
    // included, takes the same catch.
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        ingest(node, mk(H(3), uint256()), raw_of(3));
        const bool kept = node.m_raw_share_pending.count(H(3)) == 1;
        bool ok = true;
        {
            std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
            ok = node.m_tracker.attempt_verify(H(3));
        }
        rexpect("[3] the bytes were kept before the verify", kept);
        rexpect("[3] attempt_verify() refuses a share with no coinbase", !ok);
        rexpect("[3] the refused share stays in the chain", node.m_tracker.chain.contains(H(3)));
        rexpect("[3] a share attempt_verify() refused keeps no bytes",
                node.m_raw_share_pending.count(H(3)) == 0 && node.m_raw_share_cache.count(H(3)) == 0);
    }

    // [4] Removed before verification (pruned, dropped as a bad share).
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        ingest(node, mk(H(4), uint256()), raw_of(4));
        const bool kept = node.m_raw_share_pending.count(H(4)) == 1;
        const bool removed = node.m_tracker.chain.remove(H(4));
        rexpect("[4] the bytes were kept and the share removed", kept && removed);
        rexpect("[4] a share removed unverified keeps no bytes",
                node.m_raw_share_pending.count(H(4)) == 0);
    }

    // [5] A verified share the chain drops leaves the relay cache.
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        ingest(node, mk(H(5), uint256()), raw_of(5));
        node.m_tracker.m_on_share_verified(H(5));
        const bool relayed = node.m_raw_share_cache.count(H(5)) == 1;
        const bool removed = node.m_tracker.chain.remove(H(5));
        rexpect("[5] the verified share had relay bytes and was removed", relayed && removed);
        rexpect("[5] a share the chain drops leaves the relay cache",
                node.m_raw_share_cache.count(H(5)) == 0);
    }

    // [6] A duplicate adds no bytes, before and after acceptance.
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        ingest(node, mk(H(6), uint256()), raw_of(6));
        ingest(node, mk(H(6), uint256()), raw_of(66));
        rexpect("[6] a duplicate leaves the adopted share's unverified bytes",
                holds(node.m_raw_share_pending, H(6), raw_of(6)));
        rexpect("[6] a duplicate's bytes do not reach the relay cache",
                node.m_raw_share_cache.count(H(6)) == 0);

        node.m_tracker.m_on_share_verified(H(6));
        ingest(node, mk(H(6), uint256()), raw_of(67));
        rexpect("[6] a duplicate leaves the verified share's relay bytes",
                holds(node.m_raw_share_cache, H(6), raw_of(6)));
        rexpect("[6] a duplicate of a verified share adds no unverified bytes",
                node.m_raw_share_pending.count(H(6)) == 0);
    }

    // [7] A phase-1 failure (null hash) and bytes under another type number.
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        {
            bp::HandleSharesData d;
            d.add(var(new bp::MergedMiningShare()), {}, raw_of(7));
            node.processing_shares_phase2(d, NetService{});
        }
        rexpect("[7] a phase-1 failure adds no bytes",
                node.m_raw_share_pending.empty() && node.m_raw_share_cache.empty());

        ingest(node, mk(H(8), uint256()), raw_of(8, kVersion + 1));
        rexpect("[7] the share with foreign-type bytes is adopted", node.m_tracker.chain.contains(H(8)));
        rexpect("[7] bytes under another type number are not kept",
                node.m_raw_share_pending.count(H(8)) == 0);
    }

    // [8] clean_tracker() limits each map on its own, every cycle: over the
    // limit a map is cleared, the other one is left alone.
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        node.set_cache_limits(1000, 1000, 4);
        for (uint64_t i = 1; i <= 6; ++i)
            node.m_raw_share_pending[H(100 + i)] = raw_of(100 + i);
        for (uint64_t i = 1; i <= 3; ++i)
            node.m_raw_share_cache[H(200 + i)] = raw_of(200 + i);
        rexpect("[8] control: 6 unverified entries before the pass",
                node.m_raw_share_pending.size() == 6);

        const bool first = clean_cycle(node, ioc);
        rexpect("[8] the first clean cycle ended", first);
        rexpect("[8] 6 unverified entries over a limit of 4 are cleared",
                node.m_raw_share_pending.empty());
        rexpect("[8] the relay cache under its limit is left alone",
                node.m_raw_share_cache.size() == 3);

        for (uint64_t i = 4; i <= 6; ++i)
            node.m_raw_share_cache[H(200 + i)] = raw_of(200 + i);
        node.m_raw_share_pending[H(301)] = raw_of(301);
        const bool second = clean_cycle(node, ioc);
        rexpect("[8] the second clean cycle ended", second);
        rexpect("[8] 6 relay entries over a limit of 4 are cleared",
                node.m_raw_share_cache.empty());
        rexpect("[8] the unverified map under its limit is left alone",
                node.m_raw_share_pending.size() == 1);
    }

    // [8b] Through the live path: phase 2 adopts six shares with their bytes
    // while the limit is 4. With no clean pass the unverified map holds all
    // six (the control: nothing on the ingest path bounds it); after one real
    // clean_tracker() pass it is at the limit or under. (That pass also runs
    // think(), whose refusals drop unverified bytes too; the limit's own
    // effect is pinned by [8] on entries the pass does not verify.)
    {
        boost::asio::io_context ioc;
        RawNode node(ioc);
        node.set_cache_limits(1000, 1000, 4);
        for (uint64_t i = 1; i <= 6; ++i)
            ingest(node, mk(H(400 + i), uint256()), raw_of(400 + i));
        rexpect("[8b] phase 2 adopts all six", node.m_tracker.chain.size() == 6);
        rexpect("[8b] control: phase 2 alone keeps every adopted share's bytes (6 > 4)",
                node.m_raw_share_pending.size() == 6);
        const bool ended = clean_cycle(node, ioc);
        rexpect("[8b] the clean cycle ended", ended);
        rexpect("[8b] unverified bytes at the limit or under after a clean pass",
                node.m_raw_share_pending.size() <= 4);
        rexpect("[8b] relay bytes at the limit or under", node.m_raw_share_cache.size() <= 4);
    }

    // [8c] Source, code lines only: the live 5 s tick in main_bip110.cpp calls
    // clean_tracker(), and clean_tracker() checks both maps against the limit
    // and clears the one over it.
    {
        const std::string main_cpp =
            code_only(read_file(beside_node_cpp("../../../c2pool/main_bip110.cpp")));
        const std::string node_cpp = code_only(read_file(BIP110_POOL_NODE_SRC));
        rexpect("[8c] main_bip110.cpp and node.cpp read", !main_cpp.empty() && !node_cpp.empty());
        rexpect("[8c] the live tick calls clean_tracker()",
                count_of(main_cpp, "scn->clean_tracker();") == 1);
        const auto begin = node_cpp.find("void NodeImpl::clean_tracker()");
        const auto end = begin == std::string::npos
                             ? std::string::npos
                             : node_cpp.find("\nvoid NodeImpl::", begin + 1);
        const std::string body = begin == std::string::npos
                                     ? std::string()
                                     : node_cpp.substr(begin, end == std::string::npos
                                                                  ? std::string::npos
                                                                  : end - begin);
        rexpect("[8c] clean_tracker() found", !body.empty());
        rexpect("[8c] clean_tracker() checks and clears the unverified map",
                count_of(body, "m_raw_share_pending.size() > m_max_raw_shares") == 1 &&
                count_of(body, "m_raw_share_pending.clear()") == 1);
        rexpect("[8c] clean_tracker() checks and clears the relay cache",
                count_of(body, "m_raw_share_cache.size() > m_max_raw_shares") == 1 &&
                count_of(body, "m_raw_share_cache.clear()") == 1);
    }

    // [9] Source: phase 2 writes no relay bytes itself (only the acceptance
    // hook does), attempt_verify() reports an acceptance after verified.add()
    // and a refusal from its catch only.
    {
        const std::string node_cpp = read_file(BIP110_POOL_NODE_SRC);
        const std::string node_hpp = read_file(beside_node_cpp("node.hpp"));
        const std::string tracker = read_file(beside_node_cpp("share_tracker.hpp"));
        rexpect("[9] node.cpp, node.hpp and share_tracker.hpp read",
                !node_cpp.empty() && !node_hpp.empty() && !tracker.empty());
        rexpect("[9] node.cpp writes no relay bytes",
                count_of(node_cpp, "m_raw_share_cache[") == 0);
        rexpect("[9] node.hpp writes relay bytes in one place (the acceptance hook)",
                count_of(node_hpp, "m_raw_share_cache[") == 1);
        rexpect("[9] one erase of relay bytes outside the limit (the removal hook)",
                count_of(node_hpp, "m_raw_share_cache.erase(") == 1);
        bool no_other_writer = true;
        for (const char* insert : {"m_raw_share_cache.emplace", "m_raw_share_cache.try_emplace",
                                   "m_raw_share_cache.insert", "m_raw_share_cache.merge",
                                   "m_raw_share_cache.swap", "m_raw_share_cache = "})
            if (count_of(node_cpp, insert) != 0 || count_of(node_hpp, insert) != 0)
                no_other_writer = false;
        rexpect("[9] no emplace, insert, merge, swap or assignment writes relay bytes",
                no_other_writer);
        rexpect("[9] attempt_verify() reports a refusal in one place",
                count_of(tracker, "m_on_share_verify_failed(share_hash)") == 1);
        const auto added = tracker.find("verified.add(share_var)");
        const auto accepted = tracker.find("m_on_share_verified(share_hash)");
        rexpect("[9] attempt_verify() reports an acceptance after verified.add()",
                added != std::string::npos && accepted != std::string::npos &&
                added < accepted);
    }

    std::printf("bip110 received share bytes: %s (%d failed)\n",
                g_rfail == 0 ? "PASS" : "FAIL", g_rfail);
    return g_rfail;
}
