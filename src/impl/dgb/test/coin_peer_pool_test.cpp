// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The DGB coin peer pool (impl/dgb/coin/coin_peer_pool.hpp,
// coin_peer_pool_p2p.hpp), driven with fake peers:
//   - a header's pool id is the id the header ingest keys by (SHA256d of the
//     80 bytes), for every algo;
//   - the --coin-daemon pin is dialed and held outside the target, never a
//     candidate twice; pins-only dials nothing else;
//   - a won block goes to every handshaked pooled peer;
//   - each pooled peer has its own header score: a liar's points are not
//     another peer's, the drop is asked for the liar, a dropped slot's score
//     goes with it;
//   - a pooled body belongs to its header (merkle root, one coinbase first,
//     no duplicate);
//   - the pool's view of the header chain: genesis, the retained chain, the
//     kept fork branch;
//   - getpeerinfo addresses, the pins-only rule;
//   - the real peer manager's candidates reach new network groups;
//   - with a pin, the coin side's handshake (the work gate) is the pin's;
//   - a pin gets won blocks in full, a public peer compact;
//   - a hostname pin is one address;
//   - the dashboard's readings (the header tip, caught up) are the values
//     the io thread stores after a headers batch and at each tick;
//   - a delivered transaction counts on its peer's row with its bytes,
//     witness included.
// Rides dgb_work_source_test.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/coin_peer_pool.hpp>
#include <impl/dgb/coin/coin_peer_pool_p2p.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/header_ingest.hpp>
#include <impl/dgb/coin/header_sample_build.hpp>
#include <impl/dgb/coin/merkle_root.hpp>
#include <impl/dgb/coin/node_interface.hpp>
#include <impl/dgb/node.hpp>   // dgb::Config

#include <core/hash.hpp>
#include <core/netaddress.hpp>
#include <core/web_server.hpp>   // core::coin_peer_seeds_for_remote_viewer
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <gtest/gtest.h>

#include <boost/asio/io_context.hpp>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

using c2pool::dgb::HeaderChain;
using c2pool::dgb::LinkResult;
using c2pool::dgb::u256;
using dgb::coin::BlockHeaderType;
using dgb::coin::BlockType;
using dgb::coin::MutableTransaction;

namespace {

const c2pool::dgb::HeaderPolicy kScryptOnly{false, false};

uint256 id_of(const BlockHeaderType& h)
{
    auto packed = pack(h);
    return Hash(packed.get_span());
}

u256 u_of(const uint256& h)
{
    uint256 c = h;
    return u256::from_le_bytes(reinterpret_cast<const unsigned char*>(c.begin()));
}

uint256 hash_of(uint64_t n)
{
    uint256 h;
    h.SetHex("5a5a" + std::to_string(n));
    return h;
}

uint256 genesis()
{
    uint256 g;
    g.SetHex("7497ea1b465eb39f1c8f507bc877078fe016d6fcb6dfad3a64c98dcc6e1e8496");
    return g;
}

BlockHeaderType header_on(const uint256& prev, uint32_t t, int32_t version = 0x20000200)
{
    BlockHeaderType h;
    h.m_version = version;
    h.m_previous_block = prev;
    h.m_timestamp = t;
    h.m_bits = 0x1b0404cb;
    h.m_nonce = 0;
    return h;
}

// One pooled peer, as the pool sees it.
struct FakePeer;
struct Fakes {
    std::map<std::string, FakePeer*> live;   // by the dialed address
    std::vector<std::string> dialed;
};

struct FakePeer : dgb::coin::PoolPeer {
    FakePeer(Fakes* f, std::string addr, dgb::coin::PoolPeerHooks h)
        : fakes(f), key(std::move(addr)), hooks(std::move(h))
    {
        fakes->live[key] = this;
    }
    ~FakePeer() override
    {
        // A dropped connection goes at the next tick, maybe after its redial.
        const auto it = fakes->live.find(key);
        if (it != fakes->live.end() && it->second == this)
            fakes->live.erase(it);
    }

    bool handshaked() const override { return hs; }
    std::string subver() const override { return "/DigiByte:8.22.0/"; }
    uint32_t start_height() const override { return 100; }
    void send_getheaders(const std::vector<uint256>&, const uint256&) override { ++getheaders; }
    bool relay_block(const std::vector<unsigned char>&) override
    {
        ++relays;
        return true;
    }
    void request_block(const uint256&) override {}
    void request_tx(const uint256&) override {}
    // The ping after a won block: set while this peer owes its pong.
    bool won_block_waiting() const override { return !won_wait.empty(); }
    std::string won_block_wait_text() const override { return won_wait; }

    Fakes* fakes;
    std::string won_wait;
    std::string key;
    dgb::coin::PoolPeerHooks hooks;
    bool hs = true;
    int relays = 0;
    int getheaders = 0;
};

// The pool over a header chain, fake peers, no io_context (the test ticks).
struct Rig {
    Fakes fakes;
    HeaderChain chain{c2pool::dgb::dgb_live_header_params(false), 0};
    std::shared_ptr<c2pool::dgb::ForkBuffer> fork = std::make_shared<c2pool::dgb::ForkBuffer>();
    dgb::interfaces::Node node;
    std::vector<PeerEndpoint> offered;
    std::vector<std::string> gone;
    dgb::coin::CoinPeerPoolHost::Clock::time_point t =
        dgb::coin::CoinPeerPoolHost::Clock::time_point{} + std::chrono::hours(1);
    std::unique_ptr<dgb::coin::CoinPool<dgb::Config>> pool;

    Rig() { chain.set_policy(kScryptOnly); }

    dgb::coin::CoinPoolWiring<dgb::Config> wiring(size_t target = 3)
    {
        dgb::coin::CoinPoolWiring<dgb::Config> w;
        w.chain = &chain;
        w.genesis = genesis();
        w.fork = fork;
        w.node = &node;
        w.target = target;
        w.on_peer_gone = [this](const std::string& k) { gone.push_back(k); };
        w.dial = [this](const NetService& addr, dgb::coin::PoolPeerHooks hooks)
            -> std::unique_ptr<dgb::coin::PoolPeer> {
            fakes.dialed.push_back(addr.to_string());
            return std::make_unique<FakePeer>(&fakes, addr.to_string(), std::move(hooks));
        };
        w.candidates = [this](const std::set<std::string>&) { return offered; };
        w.now = [this]() { return t; };
        return w;
    }

    void start(dgb::coin::CoinPoolWiring<dgb::Config> w)
    {
        pool = std::make_unique<dgb::coin::CoinPool<dgb::Config>>(std::move(w));
        pool->start();
    }

    FakePeer* peer(const std::string& addr)
    {
        const auto it = fakes.live.find(addr);
        return it == fakes.live.end() ? nullptr : it->second;
    }
};

PeerEndpoint ep(const std::string& host, uint16_t port = 12024)
{
    return *PeerEndpoint::from(host, port);
}

} // namespace

// The pool's header id is the ingest's (SHA256d of the 80 bytes), whatever
// the algo; never the PoW digest.
TEST(DgbCoinPool, AHeadersPoolIdIsTheIngestsForEveryAlgo)
{
    // Scrypt, SHA256D, Groestl, Skein, Qubit, Odo.
    for (const int32_t algo : {0x0000, 0x0200, 0x0400, 0x0600, 0x0800, 0x0E00}) {
        const auto h = header_on(genesis(), 1790000000, 0x20000000 | algo);
        const auto s = c2pool::dgb::make_header_fields(h);
        EXPECT_EQ(u_of(dgb::coin::DgbPoolCoin::header_hash(h)), s.block_hash) << std::hex << algo;
        EXPECT_EQ(dgb::coin::DgbPoolCoin::header_hash(h), id_of(h));
    }
    static_assert(btc::coin::getheaders_version_v<dgb::coin::DgbPoolCoin> == 70019);
}

// The --coin-daemon pin: dialed, in a slot outside the target, never also a
// candidate; the candidates fill the target, each once.
TEST(DgbCoinPool, ThePinIsHeldOutsideTheTarget)
{
    Rig r;
    auto w = r.wiring(/*target=*/2);
    w.pins = {NetService("127.0.0.1", 12024)};
    r.offered = {ep("127.0.0.1"), ep("203.0.113.5"), ep("203.0.113.5"), ep("198.51.100.7"), ep("198.51.100.8")};
    r.start(std::move(w));

    const auto keys = r.pool->pool()->slot_keys();
    EXPECT_EQ(std::set<std::string>(keys.begin(), keys.end()),
              (std::set<std::string>{"127.0.0.1:12024", "203.0.113.5:12024", "198.51.100.7:12024"}));
    EXPECT_EQ(std::count(r.fakes.dialed.begin(), r.fakes.dialed.end(), "127.0.0.1:12024"), 1);
    EXPECT_TRUE(r.pool->is_pin("127.0.0.1:12024"));
    EXPECT_FALSE(r.pool->is_pin("203.0.113.5:12024"));

    // The pin's link drops: once the pool lets it go, it is dialed again.
    r.pool->pool()->tick();
    EXPECT_EQ(r.pool->live_count(), 3u);
    r.peer("127.0.0.1:12024")->hs = false;
    r.t += std::chrono::seconds(btc::coin::kCoinPoolTickSec);
    r.pool->pool()->tick();
    r.t += std::chrono::seconds(btc::coin::kCoinPoolLostGraceSec);
    r.pool->pool()->tick();
    EXPECT_EQ(std::count(r.fakes.dialed.begin(), r.fakes.dialed.end(), "127.0.0.1:12024"), 2);
    ASSERT_NE(r.peer("127.0.0.1:12024"), nullptr);
    EXPECT_TRUE(r.peer("127.0.0.1:12024")->hs);
}

// Pins only (--coin-p2p-exclusive, --regtest without discovery): no
// candidate is dialed.
TEST(DgbCoinPool, PinsOnlyDialsNothingElse)
{
    Rig r;
    auto w = r.wiring();
    w.pins = {NetService("127.0.0.1", 18444)};
    w.pins_only = true;
    r.offered = {ep("203.0.113.5"), ep("198.51.100.7")};
    r.start(std::move(w));
    EXPECT_EQ(r.fakes.dialed, (std::vector<std::string>{"127.0.0.1:18444"}));
    r.pool->pool()->tick();
    EXPECT_EQ(r.fakes.dialed.size(), 1u);

    EXPECT_TRUE(dgb::coin::coin_pool_pins_only(/*exclusive=*/true, false, false));
    EXPECT_TRUE(dgb::coin::coin_pool_pins_only(false, /*regtest=*/true, /*discover=*/false));
    EXPECT_FALSE(dgb::coin::coin_pool_pins_only(false, true, /*discover=*/true));
    EXPECT_FALSE(dgb::coin::coin_pool_pins_only(false, false, false));
}

// A won block goes to every pooled peer whose handshake is done, at once.
TEST(DgbCoinPool, AWonBlockGoesToEveryHandshakedPeer)
{
    Rig r;
    auto w = r.wiring(/*target=*/3);
    w.pins = {NetService("127.0.0.1", 12024)};
    r.offered = {ep("203.0.113.5"), ep("198.51.100.7"), ep("192.0.2.9")};
    r.start(std::move(w));
    ASSERT_NE(r.peer("192.0.2.9:12024"), nullptr);
    r.peer("192.0.2.9:12024")->hs = false;
    r.pool->pool()->tick();
    EXPECT_EQ(r.pool->live_count(), 3u);
    EXPECT_TRUE(r.pool->is_handshake_complete());

    r.pool->submit_block_p2p_raw(std::vector<unsigned char>(200, 0x42));
    for (const char* a : {"127.0.0.1:12024", "203.0.113.5:12024", "198.51.100.7:12024"}) {
        ASSERT_NE(r.peer(a), nullptr) << a;
        EXPECT_EQ(r.peer(a)->relays, 1) << a;
    }
    EXPECT_EQ(r.peer("192.0.2.9:12024")->relays, 0) << "its handshake is not done";

    // Stopped: no peer, nothing relayed.
    r.pool->stop();
    EXPECT_TRUE(r.fakes.live.empty());
    EXPECT_EQ(r.pool->live_count(), 0u);
    r.pool->submit_block_p2p_raw(std::vector<unsigned char>(200, 0x43));
}

// The stop's check over the pool (main_dgb's drain): not settled while a
// pooled peer owes the pong to the ping after a won block, with that peer's
// line; settled once none does, and once the pool is stopped.
TEST(DgbCoinPool, TheStopWaitsForAPeerThatOwesThePing)
{
    Rig r;
    auto w = r.wiring(/*target=*/3);
    w.pins = {NetService("127.0.0.1", 12024)};
    r.offered = {ep("203.0.113.5"), ep("198.51.100.7"), ep("192.0.2.9")};
    r.start(std::move(w));
    r.pool->pool()->tick();
    FakePeer* p = r.peer("203.0.113.5:12024");
    ASSERT_NE(p, nullptr);
    EXPECT_TRUE(r.pool->won_blocks_settled());
    EXPECT_TRUE(r.pool->won_block_wait_texts().empty());

    p->won_wait = "won block 01: 203.0.113.5:12024 has not answered the ping after it";
    EXPECT_FALSE(r.pool->won_blocks_settled());
    EXPECT_EQ(r.pool->won_block_wait_texts(), std::vector<std::string>{p->won_wait});

    p->won_wait.clear();
    EXPECT_TRUE(r.pool->won_blocks_settled());
    EXPECT_TRUE(r.pool->won_block_wait_texts().empty());

    p->won_wait = "won block 02: 203.0.113.5:12024 has not answered the ping after it";
    EXPECT_FALSE(r.pool->won_blocks_settled());
    r.pool->stop();   // the peers go with the pool
    EXPECT_TRUE(r.pool->won_blocks_settled()) << "stopped: no pool, nothing to wait for";
    EXPECT_TRUE(r.pool->won_block_wait_texts().empty());
}

// Each pooled peer's header score is its own: a liar's 80 points and an
// honest peer's 20 do not add up to a drop; the liar's 100th is, and the
// drop is asked for the liar (the sender the ingest reads); its later
// headers are ignored until its score is forgotten (the slot went).
TEST(DgbCoinPool, EachPooledPeerHasItsOwnHeaderScore)
{
    Rig r;
    auto state = std::make_shared<c2pool::dgb::HeaderIngestState>();
    std::vector<std::string> blamed;
    c2pool::dgb::HeaderIngestOptions opts;
    opts.genesis = u_of(genesis());
    opts.fork = r.fork;
    opts.state = state;
    auto w = r.wiring(/*target=*/2);
    r.offered = {ep("203.0.113.5"), ep("198.51.100.7")};
    w.on_peer_gone = [state, &r](const std::string& k) {
        r.gone.push_back(k);
        state->forget(k);
    };
    r.start(std::move(w));
    auto* pool = r.pool.get();
    opts.peer = [pool]() { return pool->current_peer(); };
    opts.on_misbehaving = [pool, &blamed](const std::string&) { blamed.push_back(pool->current_peer()); };
    auto sub = c2pool::dgb::wire_header_ingest(r.node, r.chain, opts);

    // Not a chain of parents: 20 points (the batch connects on genesis, so
    // the pool passes it on).
    const auto h1 = header_on(genesis(), 1790000000);
    const auto h2 = header_on(hash_of(7), 1790000015);
    const std::vector<BlockHeaderType> broken{h1, h2};
    auto* liar = r.peer("203.0.113.5:12024");
    auto* honest = r.peer("198.51.100.7:12024");
    ASSERT_NE(liar, nullptr);
    ASSERT_NE(honest, nullptr);

    for (int i = 0; i < 4; ++i)
        liar->hooks.headers(broken);
    honest->hooks.headers(broken);
    EXPECT_TRUE(blamed.empty()) << "one score for both peers";
    EXPECT_EQ(state->misbehavior, 20);
    EXPECT_EQ(state->peer, "198.51.100.7:12024");

    liar->hooks.headers(broken);
    ASSERT_EQ(blamed, (std::vector<std::string>{"203.0.113.5:12024"}));
    EXPECT_TRUE(state->drop_pending);
    liar->hooks.headers(broken);   // the peer being dropped: ignored
    EXPECT_EQ(blamed.size(), 1u);
    honest->hooks.headers(broken);   // the honest peer's own score: 40
    EXPECT_EQ(state->misbehavior, 40);
    EXPECT_EQ(blamed.size(), 1u);

    // The drop: the slot goes, its score with it.
    ASSERT_TRUE(r.pool->drop_peer("203.0.113.5:12024", "misbehaving on headers"));
    EXPECT_EQ(r.gone, std::vector<std::string>{"203.0.113.5:12024"});
    EXPECT_EQ(state->scores.count("203.0.113.5:12024"), 0u);
    EXPECT_EQ(state->misbehavior, 40) << "the honest peer's score is kept";
    sub->dispose();
}

// The scores kept aside are bounded; a peer forgotten starts again.
TEST(DgbCoinPool, HeaderScoresAreBounded)
{
    c2pool::dgb::HeaderIngestState s;
    for (size_t i = 0; i < c2pool::dgb::HeaderIngestState::kScoresCap + 10; ++i) {
        s.use_peer("p" + std::to_string(i));
        s.misbehavior = 20;
    }
    s.use_peer("last");
    EXPECT_EQ(s.scores.size(), c2pool::dgb::HeaderIngestState::kScoresCap);
    EXPECT_EQ(s.misbehavior, 0);
    EXPECT_EQ(s.scores.count("p0"), 0u) << "the first key in order goes first";
    s.use_peer("p265");   // kept aside, not evicted
    EXPECT_EQ(s.scores.count("p265"), 0u) << "the current score is not kept aside";
    EXPECT_EQ(s.misbehavior, 20);
    s.forget("p265");
    EXPECT_EQ(s.misbehavior, 0);
    s.use_peer("p264");
    EXPECT_EQ(s.misbehavior, 20);
    s.use_peer("p265");
    EXPECT_EQ(s.misbehavior, 0) << "forgotten";
}

// A pooled body belongs to its header.
TEST(DgbCoinPool, ABodyMustMatchItsHeader)
{
    MutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.hash.SetNull();
    cb.vin[0].prevout.index = 0xffffffffu;
    cb.vin[0].sequence = 0xffffffffu;
    cb.vout.resize(1);
    cb.vout[0].value = 72000000000;
    MutableTransaction spend;
    spend.vin.resize(1);
    spend.vin[0].prevout.hash = hash_of(11);
    spend.vin[0].prevout.index = 0;
    spend.vin[0].sequence = 0xffffffffu;
    spend.vout.resize(1);
    spend.vout[0].value = 1000;

    BlockType b;
    static_cast<BlockHeaderType&>(b) = header_on(genesis(), 1790000000);
    b.m_txs = {cb, spend};
    b.m_merkle_root = dgb::coin::build_block_merkle_root(
        std::vector<uint256>{dgb::coin::compute_txid(cb), dgb::coin::compute_txid(spend)});
    EXPECT_TRUE(dgb::coin::block_body_matches_header(b));

    BlockType wrong_root = b;
    wrong_root.m_merkle_root = hash_of(12);
    EXPECT_FALSE(dgb::coin::block_body_matches_header(wrong_root));

    BlockType no_coinbase_first = b;
    no_coinbase_first.m_txs = {spend, cb};
    no_coinbase_first.m_merkle_root = dgb::coin::build_block_merkle_root(
        std::vector<uint256>{dgb::coin::compute_txid(spend), dgb::coin::compute_txid(cb)});
    EXPECT_FALSE(dgb::coin::block_body_matches_header(no_coinbase_first));

    BlockType duplicated = b;
    duplicated.m_txs = {cb, spend, spend};
    duplicated.m_merkle_root = dgb::coin::build_block_merkle_root(std::vector<uint256>{
        dgb::coin::compute_txid(cb), dgb::coin::compute_txid(spend), dgb::coin::compute_txid(spend)});
    EXPECT_FALSE(dgb::coin::block_body_matches_header(duplicated));

    BlockType empty = b;
    empty.m_txs.clear();
    EXPECT_FALSE(dgb::coin::block_body_matches_header(empty));
}

// The pool's view of the header chain: genesis (not stored), a retained
// block, the kept fork branch; its heights are the chain's.
TEST(DgbCoinPool, ThePoolSeesGenesisTheChainAndTheForkBranch)
{
    HeaderChain chain;
    chain.set_policy(kScryptOnly);
    c2pool::dgb::ForkBuffer fork;
    std::vector<BlockHeaderType> a;
    uint256 prev = genesis();
    for (int i = 0; i < 5; ++i) {
        a.push_back(header_on(prev, 1790000000u + 15u * static_cast<uint32_t>(i)));
        prev = id_of(a.back());
        ASSERT_EQ(c2pool::dgb::ingest_linked(chain, fork, c2pool::dgb::make_header_sample(a.back()), u_of(genesis())),
                  LinkResult::APPENDED);
    }
    EXPECT_TRUE(dgb::coin::pool_has_header(chain, &fork, genesis(), genesis()));
    EXPECT_FALSE(dgb::coin::pool_has_header(chain, &fork, genesis(), uint256()));
    EXPECT_FALSE(dgb::coin::pool_has_header(chain, &fork, uint256(), uint256()));
    for (const auto& h : a)
        EXPECT_TRUE(dgb::coin::pool_has_header(chain, nullptr, genesis(), id_of(h)));
    EXPECT_FALSE(dgb::coin::pool_has_header(chain, &fork, genesis(), hash_of(13)));
    EXPECT_EQ(dgb::coin::pool_header_height(chain, id_of(a.back())), chain.tip_height());
    EXPECT_EQ(dgb::coin::pool_header_height(chain, id_of(a.front())), std::optional<uint32_t>(*chain.tip_height() - 4));
    EXPECT_EQ(dgb::coin::pool_header_height(chain, hash_of(13)), std::nullopt);

    c2pool::dgb::HeaderSample s;
    s.block_hash = u_of(hash_of(14));
    fork.headers.push_back(s);
    EXPECT_TRUE(dgb::coin::pool_has_header(chain, &fork, genesis(), hash_of(14)));
    EXPECT_FALSE(dgb::coin::pool_has_header(chain, nullptr, genesis(), hash_of(14)));
}

// getpeerinfo's "addr" (DigiByte Core): host:port, [v6]:port, a bare host.
TEST(DgbCoinPool, GetpeerinfoAddressesParse)
{
    const auto a = dgb::coin::parse_host_port("203.0.113.5:12024", 1);
    ASSERT_TRUE(a);
    EXPECT_EQ(a->to_string(), NetService("203.0.113.5", 12024).to_string());
    const auto b = dgb::coin::parse_host_port("203.0.113.5", 12024);
    ASSERT_TRUE(b);
    EXPECT_EQ(b->port(), 12024);
    const auto c = dgb::coin::parse_host_port("[2001:db8::1]:12026", 1);
    ASSERT_TRUE(c);
    EXPECT_EQ(c->address(), "2001:db8::1");
    EXPECT_EQ(c->port(), 12026);
    EXPECT_FALSE(dgb::coin::parse_host_port("203.0.113.5:0", 12024));
    EXPECT_FALSE(dgb::coin::parse_host_port("203.0.113.5:99999", 12024));
    EXPECT_FALSE(dgb::coin::parse_host_port("203.0.113.5:12a", 12024));
    EXPECT_FALSE(dgb::coin::parse_host_port("[2001:db8::1", 12024));
    EXPECT_FALSE(dgb::coin::parse_host_port("", 12024));
}

// The candidates come from the real peer manager deep enough to reach new
// groups: its best-scored peers share one /16 (it returns two of them), the
// next ones sit in four others. Target 4: one of the first and three others.
TEST(DgbCoinPool, TheManagersCandidatesReachNewGroups)
{
    boost::asio::io_context ioc;
    dgb::coin::DgbPeerManagerConfig cfg;
    // Its peer file goes to a directory of its own (written at stop()).
    const auto dir = std::filesystem::temp_directory_path()
                     / ("c2pool-dgb-pool-mgr-"
                        + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(dir);
    struct Gone {
        std::filesystem::path p;
        ~Gone() { std::filesystem::remove_all(p); }
    } gone{dir};
    dgb::coin::DgbCoinPeerManager mgr(ioc, "DGB", dir.string(), cfg);
    for (const char* host : {"8.8.0.1", "8.8.0.2", "8.8.0.3", "9.9.0.1", "23.5.0.1", "31.7.0.1", "45.1.0.1"})
        mgr.add_discovered_peer(NetService(host, 12024));
    ASSERT_EQ(mgr.peer_stats().total, 7);
    for (const char* key : {"8.8.0.1:12024", "8.8.0.2:12024", "8.8.0.3:12024"})
        mgr.record_broadcast_success(key);

    Rig r;
    auto w = r.wiring(/*target=*/4);
    w.candidates = nullptr;   // the manager's
    w.manager = &mgr;
    r.start(std::move(w));
    EXPECT_EQ(r.pool->pool()->slot_count(), 4u);
    std::set<std::string> groups;
    for (const auto& a : r.fakes.dialed)
        groups.insert(a.substr(0, a.find('.', a.find('.') + 1)));
    EXPECT_EQ(groups.size(), 4u);
    EXPECT_EQ(groups.count("8.8"), 1u);
}

// With a pin (the operator's digibyted) the coin side's handshake, which the
// work gate reads, is the pin's: public peers do not stand in for it. With
// no pin it is any pooled peer's.
TEST(DgbCoinPool, WithAPinTheCoinHandshakeIsThePins)
{
    Rig r;
    auto w = r.wiring(/*target=*/2);
    w.pins = {NetService("127.0.0.1", 12024)};
    r.offered = {ep("203.0.113.5"), ep("198.51.100.7")};
    r.start(std::move(w));
    EXPECT_TRUE(r.pool->pin_handshaked());
    EXPECT_TRUE(r.pool->is_handshake_complete());

    r.peer("127.0.0.1:12024")->hs = false;
    r.t += std::chrono::seconds(btc::coin::kCoinPoolTickSec);
    r.pool->poll();
    EXPECT_EQ(r.pool->live_count(), 2u);
    EXPECT_FALSE(r.pool->pin_handshaked());
    EXPECT_FALSE(r.pool->is_handshake_complete()) << "public peers stand in for digibyted";

    Rig n;
    auto w2 = n.wiring(/*target=*/2);
    n.offered = {ep("203.0.113.5"), ep("198.51.100.7")};
    n.start(std::move(w2));
    EXPECT_FALSE(n.pool->pin_handshaked());
    EXPECT_TRUE(n.pool->is_handshake_complete());
}

// A won block goes to a pin in full (a compact block it cannot rebuild waits
// on a getdata the driver answers once per connection only), to a public
// peer compact.
TEST(DgbCoinPool, APinGetsWonBlocksInFull)
{
    using dgb::coin::p2p::won_block_as_compact;
    EXPECT_TRUE(won_block_as_compact(/*full_block_relay=*/false, /*peer_cmpct=*/true, 2));
    EXPECT_FALSE(won_block_as_compact(true, true, 2)) << "a pin";
    EXPECT_FALSE(won_block_as_compact(false, true, 1));
    EXPECT_FALSE(won_block_as_compact(false, false, 2));

    const auto hdr = std::filesystem::path(DGB_MAIN_SRC).parent_path().parent_path() / "impl" / "dgb" / "coin"
                     / "coin_peer_pool_p2p.hpp";
    std::ifstream f(hdr);
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string s = ss.str();
    ASSERT_FALSE(s.empty()) << hdr;
    EXPECT_NE(s.find("if (pin) {\n                    d.enable_mempool_request();\n"
                     "                    d.set_full_block_relay(true);\n                }"),
              std::string::npos);
    EXPECT_EQ(s.find("set_full_block_relay(true)"), s.rfind("set_full_block_relay(true)")) << "pins only";
}

// A hostname pin (--coin-daemon localhost:PORT) is one address, the first it
// resolves to, IPv4 first: one digibyted, one slot.
TEST(DgbCoinPool, AHostnamePinIsOneAddress)
{
    boost::asio::io_context ioc;
    Rig r;
    auto w = r.wiring();
    w.ioc = &ioc;
    w.pins_only = true;
    w.pin_to_resolve = NetService("localhost", 12024);
    r.start(std::move(w));
    EXPECT_TRUE(r.fakes.dialed.empty());
    for (int i = 0; i < 50 && r.pool->pins().empty(); ++i)
        ioc.run_for(std::chrono::milliseconds(100));
    const auto pins = r.pool->pins();
    ASSERT_EQ(pins.size(), 1u) << "one digibyted, one slot";
    r.t += std::chrono::seconds(btc::coin::kCoinPoolTickSec);
    r.pool->poll();
    ASSERT_EQ(r.fakes.dialed.size(), 1u);
    EXPECT_NE(r.fakes.dialed.front().find(pins.front().address()), std::string::npos);
    const auto pin = PeerEndpoint::from(pins.front());
    ASSERT_TRUE(pin);
    EXPECT_TRUE(r.pool->is_pin(pin->to_string()));
    r.pool->stop();
}

// The dashboard's readings, read on the HTTP thread: the header tip and the
// caught-up flag the io thread stores after a headers batch and at each
// tick, never the chain itself.
TEST(DgbCoinPool, TheDashboardReadsTheStoredTipAndCaughtUp)
{
    Rig r;
    r.offered = {ep("203.0.113.5")};
    r.start(r.wiring(/*target=*/1));
    auto* pool = r.pool.get();
    c2pool::dgb::HeaderIngestOptions opts;
    opts.genesis = u_of(genesis());
    opts.fork = r.fork;
    opts.state = std::make_shared<c2pool::dgb::HeaderIngestState>();
    opts.peer = [pool]() { return pool->current_peer(); };
    auto sub = c2pool::dgb::wire_header_ingest(r.node, r.chain, opts);
    EXPECT_EQ(pool->tip_height(), std::nullopt) << "an empty chain";
    EXPECT_FALSE(pool->caught_up());

    std::vector<BlockHeaderType> batch;
    uint256 prev = genesis();
    for (int i = 0; i < 3; ++i) {
        batch.push_back(header_on(prev, 1790000000u + 15u * static_cast<uint32_t>(i)));
        prev = id_of(batch.back());
    }
    auto* peer = r.peer("203.0.113.5:12024");
    ASSERT_NE(peer, nullptr);
    peer->hooks.headers(batch);
    ASSERT_TRUE(r.chain.tip_height().has_value()) << "the batch was taken";
    EXPECT_EQ(pool->tip_height(), r.chain.tip_height()) << "stored after the batch";
    EXPECT_TRUE(pool->caught_up()) << "a batch short of a full one";

    // A header the chain took outside a batch: read from the next tick on.
    const auto before = pool->tip_height();
    const auto next = header_on(prev, 1790000045u);
    ASSERT_EQ(c2pool::dgb::ingest_linked(r.chain, *r.fork, c2pool::dgb::make_header_sample(next), u_of(genesis())),
              LinkResult::APPENDED);
    EXPECT_EQ(pool->tip_height(), before);
    r.t += std::chrono::seconds(btc::coin::kCoinPoolTickSec);
    pool->poll();
    EXPECT_EQ(pool->tip_height(), r.chain.tip_height());
    EXPECT_NE(pool->tip_height(), before);
    sub->dispose();
}

// A transaction asked of a peer and delivered counts on that peer's row, with
// its serialized bytes, witness included (DgbPoolCoin::tx_bytes; without it
// the shared pool leaves the byte count at 0).
TEST(DgbCoinPool, ADeliveredTxCountsItsBytesWitnessIncluded)
{
    Rig r;
    r.offered = {ep("203.0.113.5")};
    r.start(r.wiring(/*target=*/1));
    FakePeer* p = r.peer("203.0.113.5:12024");
    ASSERT_NE(p, nullptr);

    MutableTransaction mtx;
    mtx.version = 2;
    mtx.locktime = 0;
    dgb::coin::TxIn in;
    in.prevout.hash = hash_of(77);
    in.prevout.index = 1;
    in.sequence = 0xfffffffe;
    in.scriptWitness.stack = {std::vector<unsigned char>(72, 0x30),
                              std::vector<unsigned char>(33, 0x02)};
    mtx.vin.push_back(in);
    dgb::coin::TxOut out;
    out.value = 50'000;
    out.scriptPubKey.m_data = std::vector<unsigned char>(22, 0x00);
    mtx.vout.push_back(out);
    const dgb::coin::Transaction tx(mtx);
    ASSERT_TRUE(tx.HasWitness());
    const size_t full = pack(dgb::coin::TX_WITH_WITNESS(mtx)).size();
    const size_t base = pack(dgb::coin::TX_NO_WITNESS(mtx)).size();
    ASSERT_GT(full, base);

    ASSERT_TRUE(p->hooks.fetch(dgb::coin::DgbPoolCoin::txid(tx), /*is_block=*/false));
    p->hooks.tx(tx);
    r.pool->pool()->tick();   // the rows are published at a tick
    const auto rows = r.pool->rows();
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].tx_delivered, 1u);
    EXPECT_EQ(rows[0].tx_delivered_bytes, full) << "the witness bytes are not counted";
    EXPECT_EQ(rows[0].tx_asks_in_flight, 0u);
    r.pool->stop();
}

// /api/coin_peers in-use sets (dgb::coin::coin_peers_in_use, main_dgb's
// hook). A host-name --coin-daemon is pinned as given and as each address it
// resolved to: CoinPool::resolve_pin() registers that address with the
// manager (set_local_node), whose tried set is the lane's feed, so a viewer
// that is not direct local never gets it. A peer that is not protected is
// not pinned; the pool's rows are the connected set.
TEST(DgbCoinPool, TheInUseSetsPinTheResolvedPin)
{
    boost::asio::io_context ioc;
    dgb::coin::DgbPeerManagerConfig cfg;
    const auto dir = std::filesystem::temp_directory_path()
                     / ("c2pool-dgb-inuse-"
                        + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(dir);
    struct Gone {
        std::filesystem::path p;
        ~Gone() { std::filesystem::remove_all(p); }
    } gone{dir};
    dgb::coin::DgbCoinPeerManager mgr(ioc, "DGB", dir.string(), cfg);
    mgr.add_discovered_peer(NetService("46.1.2.3", 12024));
    const std::string given = "seed.example.org:12024";

    // Before the name resolves: the text as given only.
    auto u = dgb::coin::coin_peers_in_use({}, &mgr, given);
    EXPECT_EQ(u["dgb"]["pinned"], nlohmann::json::array({given})) << u.dump();
    EXPECT_EQ(u["dgb"]["connected"], nlohmann::json::array());

    // resolve_pin() hands the manager the address the name resolved to.
    ASSERT_TRUE(mgr.set_local_node(NetService("45.56.67.78", 12024)));
    btc::coin::CoinPeerRow row;
    row.addr = "44.55.66.77:12024";
    u = dgb::coin::coin_peers_in_use({row}, &mgr, given);
    EXPECT_EQ(u["dgb"]["pinned"], nlohmann::json::array({given, "45.56.67.78:12024"})) << u.dump();
    EXPECT_EQ(u["dgb"]["connected"], nlohmann::json::array({"44.55.66.77:12024"})) << u.dump();
    const nlohmann::json feed{
        {"dgb", nlohmann::json::array({"45.56.67.78:12024", "44.55.66.77:12024", "46.1.2.3:12024"})}};
    EXPECT_EQ(core::coin_peer_seeds_for_remote_viewer(feed, u),
              (nlohmann::json{{"dgb", nlohmann::json::array({"46.1.2.3:12024"})}}));
    // No manager: the text as given.
    EXPECT_EQ(dgb::coin::coin_peers_in_use({}, nullptr, given)["dgb"]["pinned"],
              nlohmann::json::array({given}));

    // Through the pool's own resolution of a host-name pin, the manager wired.
    Rig r;
    auto w = r.wiring();
    w.ioc = &ioc;
    w.pins_only = true;
    w.manager = &mgr;
    w.pin_to_resolve = NetService("localhost", 12024);
    r.start(std::move(w));
    for (int i = 0; i < 50 && r.pool->pins().empty(); ++i)
        ioc.run_for(std::chrono::milliseconds(100));
    const auto pins = r.pool->pins();
    ASSERT_EQ(pins.size(), 1u);
    const auto pin = PeerEndpoint::from(pins.front());
    ASSERT_TRUE(pin);
    const nlohmann::json pinned =
        dgb::coin::coin_peers_in_use(r.pool->rows(), &mgr, "localhost:12024")["dgb"]["pinned"];
    EXPECT_NE(std::find(pinned.begin(), pinned.end(), nlohmann::json(pin->to_string())), pinned.end())
        << pin->to_string() << " not in " << pinned.dump();
    r.pool->stop();
}
