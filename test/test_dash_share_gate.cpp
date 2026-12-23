// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The share gate (core/share_gate.hpp) on the DASH lane: no miners while this
// node has no best share and still asks peers for one. The rule itself is
// tested in core (core/test/share_gate_test.cpp).
//
// REAL parts: dash::NodeImpl over its LevelDB store (version handler, share
// requests and their replies, the store, think() on the compute thread, the
// end of a connection), DASHWorkSource with a producer job, X11 solves, and the
// mint body main_dash.cpp calls (dash::mint::mint_solve_once). The peers are
// loopback links; each test answers the share requests itself.
//
//   - A peer that names a best share, an empty store: a login is refused, no
//     template and no job is given, a solve starts no chain. Before the peer,
//     and with a peer that names none, the node serves.
//   - A solve on a job handed out before the hold makes no share during it;
//     its block is submitted.
//   - Two empty nodes linked to each other both serve, and a chain starts.
//   - Stored shares of which none is verified: with no peer the tallest head is
//     the best share and miners are served. From the first peer on it is none:
//     no job on it and none on no share, also while the tracker is busy, until
//     the missing parent arrives; the next look at the gate serves.
//   - A stored verified chain serves at once after a restart.
//   - A named share is asked of the peer that named it. Three empty answers
//     within 3 s keep its claim, which ends at 30 s at the earliest, and at
//     45 s at a silent peer; three busy peers asked within 1 s keep the wait
//     for a missing parent. A reply without the share, or dropped before the
//     store, is a failed request. Then the node serves and may start its own
//     chain beside what it stores.
//   - A start with an empty store: no job until the first handshake with a
//     peer, or until every address the first dial pass took has failed or lost
//     its link, or a fixed time after the io_context runs. A connection that
//     has not spoken ends nothing, a later dial adds nothing. With stored
//     shares, or nobody to dial, there is no such wait.
//   - main_dash.cpp dials, then starts the gate, then runs its io_context.
//
// Folded into the existing allowlisted test_dash_node target.

#include <gtest/gtest.h>

#include "dash_v36_live_fixture.hpp"   // IdentityGuard, DataDirGuard, LiveNode
#include "dash_v36_mint_fixture.hpp"   // iso_prod_params, make_wd, LoopbackPair

#include <core/share_gate.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_types.hpp>
#include <pool/share_gate_wiring.hpp>
#include <impl/dash/coin/block_producer.hpp>
#include <impl/dash/deferred_mint_dash.hpp>
#include <impl/dash/stratum/work_source.hpp>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace gate = core::share_gate;
using dash::stratum::DASHWorkSource;

constexpr int kMaxFailed = pool::ShareGateFeed::record_t::kMaxFailed;
constexpr uint32_t kEveryOtherHashIsABlock = 0x207fffffu;

uint256 H(uint64_t n) { return uint256(0x6a7e0000000000ull + n); }

// The block work of a minute ago: think() asks for no parent of a head older
// than a day.
dash::coin::DashWorkData work_now()
{
    static const auto t = static_cast<uint32_t>(std::time(nullptr)) - 60;
    auto wd = make_wd();
    wd.m_curtime = t;
    return wd;
}

// A solved job and the share the mint makes of it, as its wire bytes.
struct Mined {
    SolvedJob job;
    uint256 hash;
    Bytes wire;
};

// A genesis share, a child of it, and a second genesis (another miner).
struct Chain {
    Mined genesis, child, other;
};

Mined mine(dash::ShareChain& chain, const core::CoinParams& p, const uint256& prev, uint8_t miner,
           uint32_t share_nonce, uint32_t ts)
{
    Mined m;
    m.job = solve_job(chain, p, prev, h160(miner), work_now(), share_nonce, ts);
    EXPECT_TRUE(m.job.built && m.job.solved);
    const auto made = mint_from_inputs_any(chain, p, m.job.in, m.job.build.frozen);
    EXPECT_TRUE(made.has_value());
    if (made) {
        m.hash = v36_of(*made).share.m_hash;
        m.wire = wire_of(v36_of(*made).share);
        chain.add(new dash::DashV36Share(v36_of(*made).share));
    }
    return m;
}

Chain mine_chain(const core::CoinParams& p)
{
    Chain c;
    dash::ShareChain scratch;
    const uint32_t ts = work_now().m_curtime;
    c.genesis = mine(scratch, p, uint256(), 0xa1, 7, ts);
    c.child   = mine(scratch, p, c.genesis.hash, 0xb2, 8, ts + 20);
    c.other   = mine(scratch, p, uint256(), 0xc3, 9, ts);
    return c;
}

struct Env {
    IdentityGuard guard;
    DataDirGuard dd;
    core::CoinParams p;
    Chain c;
    explicit Env(const std::string& tag) : dd(tag), p(iso_prod_params()), c(mine_chain(p)) {}
};

// The members the tests read of the node under test.
struct Peek : ProbeNode {
    static std::map<uint256, NetService>& requests(ProbeNode& n) { return n.*(&Peek::m_pending_share_reqs); }
    static pool::ShareGateFeed& gate_feed(ProbeNode& n) { return n.*(&Peek::m_share_gate); }
    // The queue of batches behind a busy tracker, full or empty.
    static void fill_queue(ProbeNode& n) { (n.*(&Peek::m_pending_adds)).resize(Peek::MAX_PENDING_ADDS); }
    static void clear_queue(ProbeNode& n) { (n.*(&Peek::m_pending_adds)).clear(); }
    static const std::map<NetService, peer_ptr>& connections(ProbeNode& n) { return n.*(&Peek::m_connections); }
    static bool dialling(ProbeNode& n, const NetService& a) { return (n.*(&Peek::m_pending_outbound)).contains(a); }
    static void ban(ProbeNode& n, const std::string& host)
    {
        (n.*(&Peek::m_ip_ban_list))[host] = std::chrono::steady_clock::now() + std::chrono::hours(1);
    }
    static dash::NodeImpl::peer_ptr connection(ProbeNode& n, const NetService& a)
    {
        const auto& all = n.*(&Peek::m_connections);
        const auto it = all.find(a);
        return it == all.end() ? nullptr : it->second;
    }
};

// A loopback address that accepts a connection and says nothing, or one that
// refuses it.
struct Loopback {
    boost::asio::io_context ioc;
    boost::asio::ip::tcp::acceptor acceptor{
        ioc, boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0)};
    const NetService addr{"127.0.0.1", acceptor.local_endpoint().port()};
    explicit Loopback(bool accepts)
    {
        if (!accepts)
            acceptor.close();
    }
};

// One node with its work source, wired as main_dash.cpp wires them.
struct GateNode {
    const core::CoinParams& p;
    StubCommunicator stub;
    std::vector<std::unique_ptr<LoopbackPair>> links;   // outlive the node
    LiveNode live;
    std::shared_ptr<ProbeNode> life{live.node.get(), [](ProbeNode*) {}};
    dash::coin::NodeCoinState coin_state;
    dash::coin::DashWorkData wd = work_now();
    std::shared_ptr<DASHWorkSource> ws;
    std::map<uint256, dash::stratum::FrozenMintJob> frozen;   // by the job's ref_hash
    int blocks = 0;
    int mint_asked = 0;
    gate::HoldWatch watch;
    // The clock of the gate's requests.
    std::chrono::steady_clock::time_point start{std::chrono::hours(1)}, now = start;
    void at(double seconds)
    {
        now = start + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                          std::chrono::duration<double>(seconds));
    }

    GateNode(const Env& env, const std::string& sub, uint32_t block_bits = work_now().m_bits)
        : p(env.p), live(env.p, sub)
    {
        live.cfg.pool()->m_prefix = test_prefix();
        node().set_lifetime(life);   // as main_dash.cpp: a failed dial is reported to a shared node
        Peek::gate_feed(node()).set_clock([this] { return now; });
        wd.m_bits = block_bits;
        ws = std::make_shared<DASHWorkSource>(
            coin_state, [this] { return wd; },
            [this](const std::vector<unsigned char>&, uint32_t, bool) {
                ++blocks;
                return true;
            });
        ws->set_best_share_hash_fn([this] { return node().best_share_hash(); });
        ws->set_producer_job_fn([this](const uint256& prev, const std::vector<unsigned char>& payout,
                                       const dash::coin::DashWorkData& work, const std::optional<double>&)
                                    -> std::optional<DASHWorkSource::ProducerJob> {
            auto held = node().read_tracker();
            if (!held)
                return std::nullopt;
            auto b = build_producer_job(held->chain, p, prev, payout, work, work.m_curtime, 7, 0, "c2pool");
            if (!b)
                return std::nullopt;
            frozen[b->job.ref_hash] = b->frozen;
            return b->job;
        });
        ws->set_mint_share_fn([this](const MintShareInputs& in) -> uint256 {
            ++mint_asked;
            const auto it = frozen.find(in.ref_hash);
            return it == frozen.end() ? uint256() : mint(dash::mint::DeferredSolve{in, it->second, false}).hash;
        });
        ws->set_chain_start_fn([this] { return gate::solve_makes_share(true, node().share_gate_inputs()); });
        look();
    }

    ProbeNode& node() { return *live.node; }

    // One look at the gate (pool::run_share_gate does one a second).
    void look() { pool::share_gate_step(watch, node(), *ws, static_cast<core::StratumServer*>(nullptr), 0); }

    core::MintOutcome mint(const dash::mint::DeferredSolve& s)
    {
        return dash::mint::mint_solve_once(node(), p, s, core::MintAttempt{});
    }
    core::MintOutcome mint(const Mined& m) { return mint(dash::mint::DeferredSolve{m.job.in, m.job.build.frozen, false}); }

    // A miner is served: its login passes, there is a template, and a job on
    // the node's best share is built.
    bool serves() { return login().empty() && !ws->get_current_work_template().empty() && !job().held; }
    std::string login() { return ws->authorize_refusal("XminerLogin"); }
    core::stratum::CoinbaseResult job()
    {
        return ws->build_connection_coinbase(ws->get_best_share_hash_fn()(), "0000000a",
                                             dash::pubkey_hash_to_script2(h160(0xd4)), {});
    }

    std::size_t stored()
    {
        std::size_t n = 0;
        EXPECT_TRUE(live.settled([&](dash::ShareTracker& t) { n = t.chain.size(); }));
        return n;
    }

    // A peer that has finished its handshake, naming `best`.
    NetService link(uint64_t nonce, const uint256& best)
    {
        links.push_back(std::make_unique<LoopbackPair>());
        auto sock = std::make_shared<core::Socket>(std::move(links.back()->ours), core::outgoing, &stub,
                                                   std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        const NetService addr = sock->get_addr();
        node().connected(sock);
        say_version(addr, nonce, best);
        return addr;
    }
    // The version message of the connected peer `addr`.
    void say_version(const NetService& addr, uint64_t nonce, const uint256& best)
    {
        node().handle(dash::message_version::make_raw(
                          SharechainConfig::share_profile().advertised_protocol_version, uint64_t{0},
                          addr_t(1u, NetService("203.0.113.1", 9999)), addr_t(1u, NetService("203.0.113.2", 8888)),
                          nonce, std::string("c2pool-dash-share-gate"), 1u, best),
                      addr);
        node().drain_peer_best_adverts();   // the 2 s advert timer's work
    }

    // The start of the node binary: dial `peers` and nobody else, then the
    // first look at the gate.
    void start_up(const std::vector<NetService>& peers)
    {
        node().set_connect_only(peers);
        node().start_outbound_connections();
        look();
    }
    bool starting() { return node().share_gate().starting(); }
    bool connected(const NetService& a) { return Peek::connections(node()).contains(a); }
    // The start hold: no login, no template, no job, no share.
    bool waits(const Env& env)
    {
        return login() == gate::kNoPeersReason && ws->get_current_work_template().empty() && job().held
            && mint(env.c.genesis).result != core::MintResult::Minted;
    }

    // Connected peers that name no best share: a request for any peer goes to
    // one of them more often than not.
    void link_idle(unsigned count)
    {
        for (unsigned i = 0; i < count; ++i)
            link(0x9000 + i, uint256());
    }

    std::size_t requests() { return Peek::requests(node()).size(); }
    void ask(const NetService& peer, const uint256& hash)
    {
        node().download_shares(Peek::connection(node(), peer), hash);
    }
    void answer(dash::ShareReplyData reply = {})
    {
        ASSERT_EQ(requests(), 1u);
        node().got_share_reply(Peek::requests(node()).begin()->first, std::move(reply));
        ASSERT_EQ(requests(), 0u);
    }
    static dash::ShareReplyData shares(const std::vector<const Mined*>& from)
    {
        dash::ShareReplyData r;
        for (const auto* m : from) {
            r.m_items.push_back(load(36, m->wire));
            r.m_raw_items.emplace_back(36, PackStream(m->wire));
        }
        return r;
    }
    // Run the io_context until `pred`, looking at it between short runs.
    template <typename Pred>
    bool until(Pred pred)
    {
        const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (!pred()) {
            if (std::chrono::steady_clock::now() > limit)
                return false;
            live.ioc.restart();
            live.ioc.run_for(std::chrono::milliseconds(5));
        }
        return true;
    }
    bool settled() { return live.settled([](dash::ShareTracker&) {}); }
};

// The tracker lock held by another thread, as think() holds it.
class TrackerBusy {
public:
    explicit TrackerBusy(std::shared_mutex& m)
    {
        t_ = std::thread([this, &m] {
            std::unique_lock<std::shared_mutex> lk(m);
            held_.store(true);
            while (!go_.load())
                std::this_thread::sleep_for(std::chrono::microseconds(200));
        });
        while (!held_.load())
            std::this_thread::sleep_for(std::chrono::microseconds(100));
    }
    ~TrackerBusy()
    {
        go_.store(true);
        t_.join();
    }

private:
    std::atomic<bool> held_{false}, go_{false};
    std::thread t_;
};

// A job the node hands out now, and a solve of it that meets the share target
// and, with easy block bits, is a block too.
struct Handed {
    core::stratum::JobSnapshot job;
    uint32_t ntime = 0;
    uint32_t nonce = 0;
};

Handed hand_out_and_solve(GateNode& n)
{
    Handed h;
    const auto cbr = n.job();
    EXPECT_FALSE(cbr.held);
    EXPECT_TRUE(cbr.snapshot.has_header);
    auto& j = h.job;
    j.coinb1 = cbr.coinb1;
    j.coinb2 = cbr.coinb2;
    j.gbt_prevhash = cbr.snapshot.gbt_prevhash;
    j.nbits = j.block_nbits = cbr.snapshot.block_nbits_hex;
    j.version = cbr.snapshot.header_version;
    j.subsidy = cbr.snapshot.subsidy;
    j.frozen_ref = cbr.snapshot.frozen_ref;
    j.share_bits = cbr.snapshot.frozen_ref.bits;
    j.share_max_bits = cbr.snapshot.frozen_ref.max_bits;
    j.has_payout = true;
    j.payout_script = dash::pubkey_hash_to_script2(h160(0xd4));
    h.ntime = cbr.snapshot.curtime;

    Bytes coinbase;
    for (const std::string& hex : {j.coinb1, std::string("0000000a"), std::string("00000002"), j.coinb2}) {
        const auto b = ParseHex(hex);
        coinbase.insert(coinbase.end(), b.begin(), b.end());
    }
    const uint256 root = dash::coin::coinbase_txid(coinbase);   // no transactions: no branches
    const uint256 share_target = chain::bits_to_target(j.share_bits);
    const uint256 block_target = chain::bits_to_target(static_cast<uint32_t>(std::stoul(j.nbits, nullptr, 16)));
    uint256 prev;
    prev.SetHex(j.gbt_prevhash);
    for (; h.nonce < 4000000; ++h.nonce) {
        unsigned char hdr[80];
        dash::coin::serialize_header80(hdr, static_cast<int32_t>(j.version), prev, root, h.ntime,
                                       static_cast<uint32_t>(std::stoul(j.nbits, nullptr, 16)), h.nonce);
        const uint256 pow = dash::crypto::hash_x11(hdr, sizeof hdr);
        if (pow <= share_target && pow <= block_target)
            return h;
    }
    ADD_FAILURE() << "no nonce solves the job";
    return h;
}

nlohmann::json submit(GateNode& n, const Handed& h)
{
    return n.ws->mining_submit("XminerLogin", "job_1", "0000000a", "00000002", dash::coinbase::be_hex_u32(h.ntime),
                               dash::coinbase::be_hex_u32(h.nonce), "rid", {}, &h.job);
}

std::string squeezed(std::istream& in)   // without comments and white space
{
    std::string line, out;
    while (std::getline(in, line)) {
        if (const auto c = line.find("//"); c != std::string::npos && (c == 0 || line[c - 1] != ':'))
            line.resize(c);
        for (const char ch : line)
            if (!std::isspace(static_cast<unsigned char>(ch)))
                out += ch;
    }
    return out;
}

} // namespace

TEST(DashShareGate, APeerWithABestShareAndAnEmptyStoreTakesNoMinerAndStartsNoChain)
{
    Env env("c2pool_dash_gate_a");
    GateNode n(env, "gate_a");
    EXPECT_TRUE(n.serves()) << "an empty node with no peer";
    n.link(0xa1, uint256());
    n.look();
    EXPECT_TRUE(n.serves()) << "the peer has no best share either";

    n.link(0xa2, H(1));
    EXPECT_TRUE(n.job().held) << "a job on no share asks the gate when it is built";
    n.look();
    EXPECT_EQ(n.login(), gate::kDownloadingReason);
    EXPECT_TRUE(n.ws->get_current_work_template().empty());
    EXPECT_NE(n.mint(env.c.genesis).result, core::MintResult::Minted);
    EXPECT_EQ(n.stored(), 0u);
}

TEST(DashShareGate, ASolveOnAnOldJobDuringAHoldMakesNoShareAndItsBlockIsSubmitted)
{
    Env env("c2pool_dash_gate_old");
    for (const bool peer_names_one : {false, true}) {
        SCOPED_TRACE(peer_names_one ? "a hold began since the job" : "no hold");
        GateNode n(env, peer_names_one ? "gate_old_1" : "gate_old_0", kEveryOtherHashIsABlock);
        const auto job = hand_out_and_solve(n);
        n.link(0xb1, peer_names_one ? H(2) : uint256());
        n.look();
        submit(n, job);
        EXPECT_EQ(n.blocks, 1) << "the block goes out either way";
        EXPECT_EQ(n.mint_asked, 1);
        EXPECT_EQ(n.stored(), peer_names_one ? 0u : 1u);
    }
}

TEST(DashShareGate, TwoEmptyLinkedNodesBothServeAndAChainStarts)
{
    Env env("c2pool_dash_gate_two");
    GateNode a(env, "gate_two_a"), b(env, "gate_two_b");
    a.link(0xc1, uint256());
    b.link(0xc2, uint256());
    a.look();
    b.look();
    EXPECT_TRUE(a.serves());
    EXPECT_TRUE(b.serves());

    const auto r = a.mint(env.c.genesis);
    ASSERT_EQ(r.result, core::MintResult::Minted);
    EXPECT_EQ(a.node().best_share_hash(), env.c.genesis.hash);
    ASSERT_TRUE(relay(a.live, b.live, env.c.genesis.hash));
    ASSERT_TRUE(b.live.wait_best(env.c.genesis.hash));
    a.look();
    b.look();
    EXPECT_TRUE(a.serves());
    EXPECT_TRUE(b.serves());
    EXPECT_NE(b.mint(env.c.other).result, core::MintResult::Minted) << "a chain takes no second first share";
    EXPECT_EQ(b.stored(), 1u);
}

// The store holds a share whose parent is missing: it cannot be verified.
TEST(DashShareGate, AHeadThatIsNotVerifiedIsNoBestShareWhileAPeerIsConnected)
{
    Env env("c2pool_dash_gate_b");
    GateNode n(env, "gate_b");
    n.live.receive({{36, env.c.child.wire}});
    ASSERT_TRUE(n.live.pump_until([&](dash::ShareTracker& t) { return t.chain.contains(env.c.child.hash); }));
    ASSERT_TRUE(n.settled());
    n.look();
    EXPECT_EQ(n.node().best_share_hash(), env.c.child.hash) << "no peer: the tallest stored head";
    EXPECT_TRUE(n.serves());
    {
        TrackerBusy busy(n.node().tracker_mutex());
        n.look();
        EXPECT_EQ(n.login(), "") << "a node with no peer never holds, a busy tracker included";
    }

    const auto peer = n.link(0xd1, uint256());
    EXPECT_TRUE(n.node().best_share_hash().IsNull());
    EXPECT_TRUE(n.job().held) << "neither on the head nor on no share";
    n.look();
    EXPECT_EQ(n.login(), gate::kDownloadingReason);
    {
        TrackerBusy busy(n.node().tracker_mutex());
        EXPECT_TRUE(n.node().best_share_hash().IsNull()) << "nor while the tracker is busy";
        n.look();
        EXPECT_EQ(n.login(), gate::kDownloadingReason);
    }

    // The parent comes: both shares verify, and the next look serves.
    if (n.requests() == 0)
        n.look();
    n.answer(GateNode::shares({&env.c.genesis}));
    ASSERT_TRUE(n.live.wait_best(env.c.child.hash));
    ASSERT_TRUE(n.settled());
    n.look();
    EXPECT_TRUE(n.serves());
    n.node().close_connection(peer);
}

TEST(DashShareGate, AStoredVerifiedChainServesAtOnceAfterARestart)
{
    Env env("c2pool_dash_gate_restart");
    {
        GateNode n(env, "gate_restart");
        ASSERT_EQ(n.mint(env.c.genesis).result, core::MintResult::Minted);
        ASSERT_TRUE(n.settled());
    }
    GateNode n(env, "gate_restart");
    EXPECT_TRUE(n.serves()) << "before the first think()";
    n.link(0xe1, H(3));
    n.look();
    EXPECT_TRUE(n.serves()) << "a peer that names a share this node lacks";
    TrackerBusy busy(n.node().tracker_mutex());
    EXPECT_EQ(n.node().best_share_hash(), env.c.genesis.hash);
    n.look();
    EXPECT_EQ(n.login(), "");
}

TEST(DashShareGate, StoredSharesNoneOfThemVerifiedWaitFromTheLoad)
{
    Env env("c2pool_dash_gate_load");
    {
        GateNode n(env, "gate_load");
        n.live.receive({{36, env.c.child.wire}});
        ASSERT_TRUE(n.live.pump_until([&](dash::ShareTracker& t) { return t.chain.contains(env.c.child.hash); }));
        ASSERT_TRUE(n.settled());
    }
    GateNode n(env, "gate_load");
    n.node().hold_think_slot(true);   // no think() has looked at the store yet
    EXPECT_EQ(n.node().best_share_hash(), env.c.child.hash);
    EXPECT_TRUE(n.serves()) << "no peer yet";
    n.link(0xe2, uint256());
    n.look();
    EXPECT_EQ(n.login(), gate::kDownloadingReason);
    {
        TrackerBusy busy(n.node().tracker_mutex());
        EXPECT_TRUE(n.node().best_share_hash().IsNull()) << "the head the load elected is not verified";
        const auto guard = n.node().read_tracker();
        ASSERT_FALSE(static_cast<bool>(guard));
        EXPECT_TRUE(n.node().best_share_hash(guard).IsNull()) << "nor for a reader whose guard is not held";
        n.look();
        EXPECT_EQ(n.login(), gate::kDownloadingReason);
    }
    n.node().hold_think_slot(false);
}

TEST(DashShareGate, TheFirstShareOfAChainIsTheBestShareWhileTheTrackerIsBusy)
{
    Env env("c2pool_dash_gate_first");
    GateNode n(env, "gate_first");
    n.node().hold_think_slot(true);   // no think() publishes anything
    ASSERT_EQ(n.mint(env.c.genesis).result, core::MintResult::Minted);
    {
        TrackerBusy busy(n.node().tracker_mutex());
        EXPECT_EQ(n.node().best_share_hash(), env.c.genesis.hash);
    }
    ASSERT_EQ(n.mint(env.c.child).result, core::MintResult::Minted);
    {
        TrackerBusy busy(n.node().tracker_mutex());
        EXPECT_EQ(n.node().best_share_hash(), env.c.genesis.hash) << "a later share waits for think()";
    }
    n.node().hold_think_slot(false);
}

TEST(DashShareGate, ANamedShareIsAskedOfThePeerThatNamedItAndEndsAfterThreeFailuresThere)
{
    Env env("c2pool_dash_gate_never");
    GateNode n(env, "gate_never");
    n.node().run_think();
    ASSERT_TRUE(n.settled());
    n.look();
    EXPECT_TRUE(n.serves()) << "an empty store that think() has looked at";
    const auto other = n.link(0xf0, uint256());
    n.link_idle(8);
    const auto named_by = n.link(0xf1, H(4));
    n.answer();   // the first failure at the peer that named it
    // Requests of the lane's own to another peer fail: this cycle asks no more
    // for the share, and they are no failures of the peer that named it.
    for (int i = 0; i + 1 < kMaxFailed; ++i) {
        n.ask(other, H(4));
        n.answer();
    }
    for (int failed = 1; failed < kMaxFailed; ++failed) {
        n.at(15.0 * failed);
        n.look();
        ASSERT_EQ(n.requests(), 1u) << failed << " failed";
        EXPECT_EQ(Peek::requests(n.node()).begin()->second, named_by) << "asked of the peer that named it";
        n.look();
        ASSERT_EQ(n.requests(), 1u) << "a share in flight is not asked for again";
        ASSERT_EQ(n.login(), gate::kDownloadingReason);
        n.answer();
    }
    n.at(100);
    n.look();
    EXPECT_EQ(n.requests(), 0u);
    EXPECT_TRUE(n.serves());
    EXPECT_EQ(n.mint(env.c.genesis).result, core::MintResult::Minted);
}

TEST(DashShareGate, AFailureElsewhereDoesNotHoldBackTheRequestAtThePeerThatNamedTheShare)
{
    Env env("c2pool_dash_gate_elsewhere");
    GateNode n(env, "gate_elsewhere");
    const auto other = n.link(0xf5, uint256());
    n.link_idle(8);
    n.ask(other, H(4));   // the lane's own request, under way when the share is named
    const auto named_by = n.link(0xf6, H(4));
    ASSERT_EQ(n.requests(), 1u);
    n.answer();
    n.look();
    ASSERT_EQ(n.requests(), 1u) << "asked at once";
    EXPECT_EQ(Peek::requests(n.node()).begin()->second, named_by);
    for (const double t : {15.0, 30.0}) {
        n.answer();
        n.at(t);
        n.look();
        ASSERT_EQ(n.login(), gate::kDownloadingReason) << "a failure elsewhere does not count";
    }
    n.answer();
    n.look();
    EXPECT_TRUE(n.serves());
}

TEST(DashShareGate, ThreeEmptyAnswersWithinThreeSecondsKeepTheClaimUntilThirty)
{
    Env env("c2pool_dash_gate_empty");
    GateNode n(env, "gate_empty");
    const auto peer = n.link(0xf2, H(4));
    n.answer();
    for (const double t : {1.0, 2.0}) {
        n.at(t);
        n.look();
        ASSERT_EQ(n.requests(), 0u) << "the gate does not ask again at once";
        n.ask(peer, H(4));   // the lane's own request
        n.answer();
    }
    n.look();
    EXPECT_EQ(n.login(), gate::kDownloadingReason);
    for (const double sent : {17.0, 32.0}) {   // the request timeout after the last send
        n.at(sent - 0.001);
        n.look();
        ASSERT_EQ(n.requests(), 0u);
        ASSERT_EQ(n.login(), gate::kDownloadingReason);
        n.at(sent);
        n.look();
        ASSERT_EQ(n.requests(), 1u);
        n.answer();
    }
    n.look();
    EXPECT_TRUE(n.serves());

    GateNode m(env, "gate_empty_m");   // at the earliest: a request every 15 s
    m.link(0xf3, H(4));
    for (const double sent : {0.0, 15.0, 30.0}) {
        m.at(sent);
        m.look();
        ASSERT_EQ(m.login(), gate::kDownloadingReason) << "until 30 s";
        m.answer();
    }
    m.look();
    EXPECT_TRUE(m.serves());
}

TEST(DashShareGate, ASilentPeersClaimEndsAtFortyFiveSeconds)
{
    Env env("c2pool_dash_gate_silent");
    GateNode n(env, "gate_silent");
    n.link(0xf4, H(4));
    for (const double ends : {15.0, 30.0, 45.0}) {
        n.at(ends - 0.001);
        n.look();
        ASSERT_EQ(n.login(), gate::kDownloadingReason) << "before " << ends << " s";
        ASSERT_EQ(n.requests(), 1u);
        n.at(ends);
        n.answer();   // the request's timeout is an empty reply
        n.look();
    }
    EXPECT_TRUE(n.serves());
}

TEST(DashShareGate, ThreeBusyPeersWithinASecondKeepTheWaitForAParent)
{
    Env env("c2pool_dash_gate_rotated");
    GateNode n(env, "gate_rotated");
    std::vector<NetService> peers;
    for (uint64_t nonce : {0x41, 0x42, 0x43})
        peers.push_back(n.link(nonce, uint256()));
    n.live.receive({{36, env.c.child.wire}});
    ASSERT_TRUE(n.live.pump_until([&](dash::ShareTracker& t) { return t.chain.contains(env.c.child.hash); }));
    ASSERT_TRUE(n.settled());
    n.look();
    ASSERT_EQ(n.requests(), 1u);
    const NetService first = Peek::requests(n.node()).begin()->second;
    n.answer();
    double t = 0;
    for (const auto& peer : peers) {
        if (peer == first)
            continue;
        n.at(t += 0.3);
        n.ask(peer, env.c.genesis.hash);
        n.answer();
    }
    n.look();
    EXPECT_EQ(n.login(), gate::kDownloadingReason);
    for (const double sent : {15.6, 30.6}) {
        n.at(sent);
        n.look();
        ASSERT_EQ(n.login(), gate::kDownloadingReason);
        n.answer();
    }
    n.look();
    EXPECT_TRUE(n.serves());
}

TEST(DashShareGate, ANodeStartsItsOwnChainOnceNobodyGivesTheMissingParent)
{
    Env env("c2pool_dash_gate_own");
    for (const bool by_clean : {false, true}) {
        SCOPED_TRACE(by_clean ? "clean_tracker()" : "run_think()");
        GateNode n(env, by_clean ? "gate_own_1" : "gate_own_0");
        n.link(0x11, uint256());
        n.node().hold_think_slot(true);
        n.live.receive({{36, env.c.child.wire}});
        ASSERT_TRUE(n.live.pump_until([&](dash::ShareTracker& t) { return t.chain.contains(env.c.child.hash); }));
        n.look();
        EXPECT_EQ(n.login(), gate::kDownloadingReason) << "from the moment it is stored";
        n.node().hold_think_slot(false);
        if (by_clean)
            n.node().clean_tracker();
        else
            n.node().run_think();
        ASSERT_TRUE(n.settled());
        for (int failed = 0; failed < kMaxFailed; ++failed) {
            n.at(15.0 * failed);
            n.look();
            ASSERT_EQ(n.login(), gate::kDownloadingReason) << failed << " failed";
            ASSERT_NE(n.mint(env.c.other).result, core::MintResult::Minted);
            n.answer();
        }
        n.look();
        EXPECT_TRUE(n.serves());
        n.node().hold_think_slot(true);
        n.link(0x12, env.c.child.hash);
        n.look();
        EXPECT_TRUE(n.serves()) << "a peer that names a share this node stores is asked for none";
        n.node().hold_think_slot(false);
        ASSERT_EQ(n.mint(env.c.other).result, core::MintResult::Minted);
        EXPECT_EQ(n.stored(), 2u) << "the shares it could not verify stay";
        EXPECT_EQ(n.node().best_share_hash(), env.c.other.hash);

        // The parent may still come: its chain is verified as usual.
        n.live.receive({{36, env.c.genesis.wire}});
        ASSERT_TRUE(n.live.pump_until([&](dash::ShareTracker& t) {
            return t.verified.contains(env.c.genesis.hash) && t.verified.contains(env.c.child.hash);
        }));
        n.look();
        EXPECT_TRUE(n.serves());
    }
}

TEST(DashShareGate, AReplyWithoutTheShareOrDroppedBeforeTheStoreIsAFailedRequest)
{
    Env env("c2pool_dash_gate_stray");
    for (const bool dropped : {false, true}) {
        SCOPED_TRACE(dropped ? "dropped" : "without the share");
        GateNode n(env, dropped ? "gate_stray_1" : "gate_stray_0");
        n.node().hold_think_slot(true);
        n.link(0x21, H(5));
        for (int failed = 0; failed < kMaxFailed; ++failed) {
            n.at(15.0 * failed);
            n.look();
            ASSERT_TRUE(n.node().share_gate().record().waits().peer_claims_best) << failed << " failed";
            std::unique_ptr<TrackerBusy> busy;
            if (dropped) {
                busy = std::make_unique<TrackerBusy>(n.node().tracker_mutex());
                Peek::fill_queue(n.node());
            }
            n.answer(GateNode::shares({&env.c.genesis}));
            n.at(15.0 * failed + 15.0);
            n.look();
            EXPECT_EQ(n.requests(), 0u) << "the reply is on its way to the store";
            ASSERT_TRUE(n.until([&] { return !n.node().share_gate().in_flight(H(5)); }));
            Peek::clear_queue(n.node());
        }
        EXPECT_FALSE(n.node().share_gate().record().waits().peer_claims_best);
        EXPECT_EQ(n.node().share_gate().record().waits().unverified_shares, !dropped) << "the shares it stored";
        n.node().hold_think_slot(false);
    }
}

TEST(DashShareGate, APeerThatLeavesTakesItsClaimWithIt)
{
    Env env("c2pool_dash_gate_left");
    GateNode n(env, "gate_left");
    for (const bool by_error : {false, true}) {
        SCOPED_TRACE(by_error ? "error()" : "close_connection()");
        const auto addr = n.link(by_error ? 0x31 : 0x32, H(6));
        n.look();
        ASSERT_EQ(n.login(), gate::kDownloadingReason);
        if (by_error)
            n.node().error(std::string("the link is gone"), addr);
        else
            n.node().close_connection(addr);
        EXPECT_EQ(n.node().share_gate().record().tracked_peers(), 0u);
        n.look();
        EXPECT_TRUE(n.serves());
    }
}

// ── a start with an empty store ─────────────────────────────────────────────

TEST(DashShareGate, AnEmptyStoreWaitsUntilEveryFirstDialHasFailed)
{
    Env env("c2pool_dash_gate_start");
    GateNode n(env, "gate_start");
    Loopback a(true), b(true);   // two addresses, then nobody there
    a.acceptor.close();
    b.acceptor.close();
    n.start_up({a.addr, b.addr});
    EXPECT_TRUE(n.waits(env));
    ASSERT_TRUE(n.until([&] { return !n.starting(); }));
    EXPECT_FALSE(Peek::dialling(n.node(), a.addr) || Peek::dialling(n.node(), b.addr));
    n.look();
    EXPECT_TRUE(n.serves()) << "nobody answers: as with no peer";
    EXPECT_EQ(n.mint(env.c.genesis).result, core::MintResult::Minted);
}

TEST(DashShareGate, TheFirstHandshakeEndsTheStartHold)
{
    Env env("c2pool_dash_gate_hello");
    const Loopback a(true), b(true);
    {
        GateNode n(env, "gate_hello_dial");
        n.start_up({a.addr, b.addr});
        ASSERT_TRUE(n.until([&] { return n.connected(a.addr) && n.connected(b.addr); }));
        n.look();
        EXPECT_TRUE(n.waits(env)) << "a connection that has not spoken ends nothing";
        n.say_version(a.addr, 0x51, uint256());
        EXPECT_FALSE(n.starting());
        n.look();
        EXPECT_TRUE(n.serves()) << "a peer that names no best share";
    }
    {
        GateNode n(env, "gate_hello_claim");
        n.start_up({a.addr});
        ASSERT_TRUE(n.until([&] { return n.connected(a.addr); }));
        n.say_version(a.addr, 0x52, H(8));
        EXPECT_FALSE(n.starting());
        EXPECT_TRUE(n.job().held) << "the named share holds on from the handshake";
        n.look();
        EXPECT_EQ(n.login(), gate::kDownloadingReason);
    }
    {
        GateNode n(env, "gate_hello_in");
        n.start_up({a.addr});
        EXPECT_TRUE(n.waits(env));
        n.link(0x53, uint256());   // a peer the node did not dial
        EXPECT_FALSE(n.starting());
        n.look();
        EXPECT_TRUE(n.serves());
    }
}

TEST(DashShareGate, ASilentPeerHoldsAStartUntilItsLinkEnds)
{
    Env env("c2pool_dash_gate_mute");
    const Loopback a(true), b(true);
    for (const bool by_error : {false, true}) {
        SCOPED_TRACE(by_error ? "error()" : "close_connection()");
        GateNode n(env, by_error ? "gate_mute_1" : "gate_mute_0");
        n.start_up({a.addr, b.addr});
        ASSERT_TRUE(n.until([&] { return n.connected(a.addr) && n.connected(b.addr); }));
        const auto end = [&](const NetService& addr) {
            if (by_error)
                n.node().error(std::string("peer timeout!"), addr);   // the handshake timer's call
            else
                n.node().close_connection(addr);
        };
        end(a.addr);
        n.look();
        EXPECT_TRUE(n.waits(env)) << "the other link is still open";
        end(b.addr);
        n.look();
        EXPECT_TRUE(n.serves());
    }
    {   // a peer dialled by name: its link has another address
        GateNode n(env, "gate_mute_name");
        n.start_up({NetService("localhost", a.addr.port())});
        ASSERT_TRUE(n.until([&] { return !Peek::connections(n.node()).empty(); }));
        n.look();
        EXPECT_TRUE(n.waits(env));
        const NetService link = Peek::connections(n.node()).begin()->first;
        n.node().error(std::string("peer timeout!"), link);
        EXPECT_FALSE(n.starting());
    }
    {   // a connection that is refused
        GateNode n(env, "gate_mute_banned");
        n.start_up({a.addr});
        Peek::ban(n.node(), "127.0.0.1");
        ASSERT_TRUE(n.until([&] { return !n.starting(); }));
        EXPECT_FALSE(n.connected(a.addr));
        n.look();
        EXPECT_TRUE(n.serves());
    }
}

TEST(DashShareGate, NoStartHoldWithNobodyToDialOrWithStoredShares)
{
    Env env("c2pool_dash_gate_nohold");
    const Loopback a(true);
    {
        GateNode n(env, "gate_nohold_nobody");
        n.start_up({});
        EXPECT_FALSE(n.starting());
        EXPECT_TRUE(n.serves());
    }
    {
        GateNode n(env, "gate_nohold_off");
        n.node().set_connect_only({a.addr});
        n.node().set_target_outbound_peers(0);
        n.node().start_outbound_connections();
        n.look();
        EXPECT_FALSE(n.starting());
        EXPECT_TRUE(n.serves());
    }
    {
        GateNode n(env, "gate_nohold_stored");
        n.live.receive({{36, env.c.child.wire}});
        ASSERT_TRUE(n.live.pump_until([&](dash::ShareTracker& t) { return t.chain.contains(env.c.child.hash); }));
        ASSERT_TRUE(n.settled());
    }
    GateNode n(env, "gate_nohold_stored");
    n.start_up({a.addr});
    EXPECT_FALSE(n.starting()) << "the store has shares, none of them verified";
    EXPECT_TRUE(n.serves());
}

TEST(DashShareGate, ALaterDialDoesNotJoinTheFirstRound)
{
    Env env("c2pool_dash_gate_later");
    for (const bool pinned : {false, true}) {
        SCOPED_TRACE(pinned ? "the --connect set" : "the address store");
        GateNode n(env, pinned ? "gate_later_1" : "gate_later_0");
        const Loopback later(true), first(false);
        const auto know = [&](const std::vector<NetService>& peers) {
            if (pinned)
                n.node().set_connect_only(peers);
            else
                for (const auto& p : peers)
                    n.node().got_addr(p, 0, core::timestamp());
        };
        know({first.addr});
        n.node().start_outbound_connections();
        n.look();
        know({first.addr, later.addr});
        n.node().try_connect_peers();   // the 30 s pass
        ASSERT_TRUE(Peek::dialling(n.node(), first.addr) && Peek::dialling(n.node(), later.addr));
        EXPECT_TRUE(n.waits(env));
        ASSERT_TRUE(n.until([&] { return !Peek::dialling(n.node(), first.addr) && n.connected(later.addr); }));
        EXPECT_FALSE(n.starting());
        n.look();
        EXPECT_TRUE(n.serves()) << "the later peer has not spoken";
        n.node().close_connection(later.addr);
    }
}

TEST(DashShareGate, AStoredShareEndsTheStartHold)
{
    Env env("c2pool_dash_gate_filled");
    GateNode n(env, "gate_filled");
    const Loopback a(true);
    n.start_up({a.addr});
    EXPECT_TRUE(n.waits(env));
    n.live.receive({{36, env.c.child.wire}});
    ASSERT_TRUE(n.live.pump_until([&](dash::ShareTracker& t) { return t.chain.contains(env.c.child.hash); }));
    EXPECT_FALSE(n.starting());
}

// A dial whose end nobody reports: as many times 20 s (the connect timeout and
// the handshake timeout) as the round has addresses, from the first look in the
// running io_context.
TEST(DashShareGate, TheStartHoldHasAFixedEnd)
{
    Env env("c2pool_dash_gate_limit");
    GateNode n(env, "gate_limit");
    const Loopback a(true), b(true);
    n.start_up({a.addr, b.addr});   // the io_context does not run: no dial ends
    n.at(1000);
    n.look();
    EXPECT_TRUE(n.waits(env)) << "the time before the io_context runs does not count";
    n.node().share_gate_running();
    n.at(1039.999);
    n.node().share_gate_running();
    n.look();
    EXPECT_TRUE(n.waits(env));
    n.at(1040);
    n.node().share_gate_running();
    n.look();
    EXPECT_TRUE(n.serves());
}

// ── the shared wiring (pool/share_gate_wiring.hpp) ──────────────────────────

namespace {

struct FakeNode {
    bool hold = false;
    int asked = 0;
    gate::Inputs share_gate_inputs() const
    {
        gate::Inputs in;
        in.has_share_chain = in.best_share_null = true;
        in.peer_claims_best = hold;
        in.peers = 1;
        return in;
    }
    void ask_waited_shares() { ++asked; }
    int running = 0;
    void share_gate_running() { ++running; }
};
struct FakeSource {
    pool::JobGate g{"TEST"};
    void set_work_hold(const std::string& r) { g.set_hold(r); }
    void set_chain_start_fn(std::function<bool()> f) { g.set_chain_start_fn(std::move(f)); }
};
struct FakeServer {
    std::size_t live = 3, closed = 0;
    std::size_t get_session_count() const { return live; }
    std::size_t drop_sessions(std::size_t n) { closed += n; return n; }
};

} // namespace

TEST(DashShareGate, TheGateIsSetBeforeTheIoContextRunsAndLookedAtEverySecond)
{
    boost::asio::io_context ioc;
    FakeNode node;
    node.hold = true;
    auto ws = std::make_shared<FakeSource>();
    FakeServer server;
    pool::run_share_gate(ioc, node, ws, [&server] { return &server; });
    EXPECT_EQ(ws->g.reason(), gate::kDownloadingReason) << "before the io_context runs";
    EXPECT_TRUE(ws->g.refuses_job_on(uint256()));
    EXPECT_FALSE(ws->g.refuses_job_on(H(7))) << "a job on a share is not the gate's question";
    EXPECT_EQ(node.asked, 1);
    EXPECT_EQ(node.running, 0);

    node.hold = false;
    EXPECT_FALSE(ws->g.refuses_job_on(uint256())) << "asked when the job is built";
    const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (ws->g.held() && std::chrono::steady_clock::now() < limit) {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(50));
    }
    EXPECT_FALSE(ws->g.held()) << "the next look ends the hold";
    EXPECT_GE(node.running, 1) << "a look from the running io_context says so";
    EXPECT_EQ(node.asked, 1);
    EXPECT_EQ(server.closed, 0u);

    // The timer keeps no work source alive.
    std::weak_ptr<FakeSource> gone = ws;
    ws.reset();
    EXPECT_TRUE(gone.expired());
    ioc.restart();
    ioc.run_for(std::chrono::seconds(30));   // returns once the timer has seen it gone
}

TEST(DashShareGate, TheSessionsOfALongHoldAreClosed)
{
    FakeNode node;
    node.hold = true;
    FakeSource ws;
    FakeServer server;
    gate::HoldWatch watch;
    for (std::int64_t t = 100; t < 100 + gate::kDropHeldSessionsAfterSec; ++t)
        pool::share_gate_step(watch, node, ws, &server, t);
    EXPECT_EQ(server.closed, 0u);
    pool::share_gate_step(watch, node, ws, &server, 100 + gate::kDropHeldSessionsAfterSec);
    EXPECT_EQ(server.closed, 3u);
    EXPECT_EQ(node.asked, gate::kDropHeldSessionsAfterSec + 1);
}

// ── main_dash.cpp ───────────────────────────────────────────────────────────

TEST(DashShareGate, MainStartsTheGateAfterTheStratumServerAndBeforeTheIoContextRuns)
{
    std::ifstream in(DASH_MAIN_SRC);
    const std::string src = squeezed(in);
    ASSERT_GT(src.size(), 100'000u);
    const auto best = src.find("work_source->set_best_share_hash_fn(");
    const auto server = src.find("stratum_server=std::make_unique<core::StratumServer>(");
    const auto dials = src.find("p2p_node.start_outbound_connections();");
    const auto gate_at = src.find("pool::run_share_gate(ioc,p2p_node,work_source,"
                                  "[&stratum_server]{returnstratum_server.get();});");
    const auto run = src.find("ioc.run();");
    ASSERT_NE(best, std::string::npos);
    ASSERT_NE(server, std::string::npos);
    ASSERT_NE(gate_at, std::string::npos);
    ASSERT_NE(dials, std::string::npos);
    EXPECT_LT(dials, gate_at) << "the first dial round is known when the gate starts";
    ASSERT_NE(run, std::string::npos);
    EXPECT_LT(best, gate_at);
    EXPECT_LT(server, gate_at);
    EXPECT_LT(gate_at, run) << "no login is read before the gate is set";
    EXPECT_EQ(src.find("ioc.poll"), std::string::npos);
    EXPECT_EQ(src.find("ioc.run_"), std::string::npos);

    std::ifstream mint_in(std::string(C2POOL_IMPL_DIR) + "/dash/deferred_mint_dash.hpp");
    const std::string mint = squeezed(mint_in);
    const auto asks = mint.find("if(!pool::mint_makes_share(\"MINT\",s.in.prev_share_hash,"
                                "node.share_gate_inputs(guard)))return");
    const auto makes = mint.find("built=mint_from_inputs_any(");
    const auto logs = mint.find("pool::log_chain_start(\"MINT\",s.in.prev_share_hash,unverified);");
    ASSERT_NE(asks, std::string::npos);
    ASSERT_NE(makes, std::string::npos);
    ASSERT_NE(logs, std::string::npos) << "the start of an own chain is logged";
    EXPECT_LT(asks, makes) << "asked under the tracker guard, before the share is made";
    EXPECT_LT(makes, logs);

    // A look at the store that is cut short is told as such.
    std::ifstream node_in(std::string(C2POOL_IMPL_DIR) + "/dash/node.cpp");
    const std::string node = squeezed(node_in);
    EXPECT_NE(node.find("needs_continue=m_tracker.m_think_needs_continue||m_tracker.m_think_walk_needs_continue;"
                        "m_share_gate.examined(result.desired,/*complete=*/!needs_continue,m_tracker.chain);"),
              std::string::npos);
    EXPECT_NE(node.find("m_share_gate.examined(result.desired,/*complete=*/!m_tracker.m_think_needs_continue"
                        "&&!m_tracker.m_think_walk_needs_continue,m_tracker.chain);"),
              std::string::npos);
}
