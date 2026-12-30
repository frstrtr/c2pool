// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// coin_peer_pool_kat_test.cpp -- the BCH coin peer pool (coin_peer_pool.hpp,
// coin_peer_pool_p2p.hpp) over the shared btc::coin::BasicCoinPeerPool, with
// fake pooled peers (no sockets, a test clock) and a real HeaderChain of
// mined headers.
//
//   PoolKeepsItsTargetAndRefills: 20 slots; 3 lose their link for 91 s and
//     one never handshakes for 31 s: they are dropped and the pool is at 20
//     again.
//   PinsArePinned: the pin is a pinned peer (pinned_endpoints), not a
//     candidate; the pool dials it first, in a slot outside the target;
//     exclusive: the pin only.
//   UnservedBodyIsAskedOfAnotherPeer: the peer that announced the tip does
//     not serve its body and stays connected; 3 s later another peer is asked
//     and the body is delivered.
//   HeadersFailingPowDoNotMoveTheTip: a header that fails PoW is rejected;
//     the tip advances with a valid header from another peer.
//   StalledPeerIsRotatedOut: not caught up, one peer moved the tip and one
//     never did; after 40 s without progress the one that never did is
//     dropped.
//   WonBlockReachesEveryPeer: broadcast_block writes the block to all 20
//     handshaked peers.
//   WonBlockRelayIsReportedPerPeer: each handshaked peer's part in a won
//     block's relay reaches the block_relayed hook (written / returned false /
//     threw); the rows then carry the five reputation fields, kept by the mask.
//   WonBlockRelayWithoutAHookIsUnchanged: no hook, the relay as before.
//   SinglePeerRelayIsReported: the single transport's leg through
//     guarded_dual_broadcast's p2p_outcome (returned / threw / no sink).
//   WonBlockRelayIsReportedAfterTheLastPeer: by the order of the calls, every
//     peer's relay_block comes before the first report.
//   SinglePeerReportFollowsBothLegs: by the order of the calls, P2P, then
//     submitblock, then the report.
//   ConnectedMeansHandshaked: the connected report (the peer manager's
//     notify_connected) comes at the handshake, once; a dial alone is not.
//   RealDialReportsEachDial: the host's own dial (a real driver per slot)
//     reports each dial to the peer manager hook before it connects.
//   ManagerStampsTheDial: notify_dialing stamps the attempt, so the peer is
//     not drawn again within its backoff.
//   PeerAddressesParse: getpeerinfo "addr" strings (v4, [v6], no port) to
//     an endpoint; a bad or out-of-range port is no endpoint.
//   DaemonPoolGetsAnUnservedBody (EmbeddedDaemon in pool mode, 3 peers):
//     the first peer announces the tip and does not serve its body;
//     within 3 s another pooled peer is asked, and the body reaches the
//     daemon's full_block event. With a pool of one it never would. The body
//     asked for again (fetch_bodies) reaches full_block again. The peer
//     height the IBD gate reads is the median of the peers' heights, not one
//     peer's higher claim.
//   WonBlockLegsRunInParallel (EmbeddedDaemon in pool mode): with the
//     submitblock leg blocked for 5 s, broadcast_won_block returns and every
//     pooled peer has the block within 1 s, called on the io thread (the
//     stratum path) and from another thread (the think path, the pool leg
//     posted to the io thread); each submitblock leg starts within 1 s too.
//     The dashboard feeds count the 20 pooled peers.
//   PinHostnameIsResolved: a hostname --peer (localhost) is resolved and its
//     address dialed as the pin.
//   GossipIsBankedUnderItsSource: 5000 addresses gossiped by one peer fill at
//     most that source group's new buckets (64 buckets of 64).
//   InUseListsEveryPooledPeerAndTheResolvedPin (EmbeddedDaemon in pool
//     mode): the /api/coin_peers in-use sets list every pooled peer as
//     connected, so a remote viewer gets none of them, and a host-name pin
//     as given and as the address it resolved to.
//   SubmitblockLaunchFailureStillRelays: the submitblock thread cannot be
//     started; every pooled peer has the block, the failure is counted.
//   PeerHeightIsTheMedianOfSix: 6 peers at 6 heights: the lower median.
//   PinsOnlyRule: --coin-p2p-exclusive, or regtest without discovery.
//   ExclusiveLeavesDiscoveryUnarmed: enable_coin_pool(true) builds no peer
//     manager; enable_coin_pool(false) does.
//   PoolBackfillRunsFromTheTick: in pool mode backfill_tick asks the pooled
//     peers for the bodies above the ABLA cursor.
//   DeepBodiesOnlyFromFullNodes: of 3 pooled peers 2 are NODE_NETWORK_LIMITED;
//     a backfill body more than 288 blocks below the tip is asked only of the
//     NODE_NETWORK peer.
//   TxAnnouncementsAndDeliveriesReachTheRelaySink: a txid announcement is
//     noted with the announcer's key (BCH peers do not relay by wtxid) and
//     asked of it once; a delivery from the peer it was asked of reaches
//     on_tx_from with that peer's key; an unasked delivery does not; a txid
//     tx_wanted refuses is noted and not asked.
//   DaemonRelayedTxReachesTheMempool (EmbeddedDaemon in pool mode): a tx
//     announced and delivered by one peer is admitted by the admission
//     worker, its sender noted at the delivery (the announcement's record
//     pushed out first), and is not eligible (one group); another /16
//     announcing it makes it eligible; a refused tx is not asked again; a
//     txid in the refusal cache or in the mempool is not asked for.
// Headers are synthetic and mined on test-only params; no chain data is read.
//
// Rides the allowlisted bch_embedded_block_broadcast_test executable (its
// main() calls run_coin_peer_pool_checks()).
// ---------------------------------------------------------------------------

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <functional>
#include <filesystem>
#include <future>
#include <mutex>
#include <iostream>
#include <system_error>
#include <thread>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>   // getpid

#include "../coin/bchn_anchor_record.hpp"
#include "../coin/coin_peer_manager.hpp"
#include "../coin/coin_peer_pool_p2p.hpp"
#include "../coin/embedded_daemon.hpp"
#include "../coin/header_chain.hpp"
#include <core/web_server.hpp>   // core::coin_peer_seeds_for_remote_viewer
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ coin_peer_pool_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using Clock = std::chrono::steady_clock;
using bch::coin::BlockHeaderType;
using bch::coin::BlockType;
using bch::coin::CoinPeerPool;
using bch::coin::PoolPeer;
using bch::coin::PoolPeerHooks;
using Rec = bch::coin::BchnAnchorRecord;

Clock::time_point g_now = Clock::time_point{} + std::chrono::hours(1000);
void advance(int64_t s) { g_now += std::chrono::seconds(s); }

struct PoolConfig {
    bool m_testnet = false;
    bool m_testnet4 = false;
    struct P2P { std::vector<std::byte> prefix; NetService address; };
    struct Coin { P2P m_p2p; };
    Coin m_coin;
    Coin* coin() { return &m_coin; }
    const Coin* coin() const { return &m_coin; }
};

// A pooled peer driven by the test, standing in for a NodeP2P.
struct FakePeer;
std::map<std::string, FakePeer*> g_peers;
std::vector<std::string> g_dial_order;
std::vector<std::string>* g_call_log = nullptr;   // when set: "relay <key>" per relay_block call

struct FakePeer final : PoolPeer {
    std::string key;
    PoolPeerHooks hooks;
    std::atomic<bool> hs{false};
    uint32_t height = 0;
    uint64_t svc = 1;   // NODE_NETWORK
    std::vector<uint256> blocks_asked;
    int getheaders = 0;
    std::atomic<int> relayed{0};   // written on the io thread in the daemon test
    std::chrono::steady_clock::time_point relayed_at{};
    bool relay_refuses = false;   // relay_block returns false (not written)
    bool relay_throws = false;    // relay_block throws
    FakePeer(std::string k, PoolPeerHooks h) : key(std::move(k)), hooks(std::move(h))
    {
        g_peers[key] = this;
        g_dial_order.push_back(key);
    }
    ~FakePeer() override { g_peers.erase(key); }
    bool handshaked() const override { return hs; }
    std::string subver() const override { return "/fake/"; }
    uint32_t start_height() const override { return height; }
    uint64_t services() const override { return svc; }
    void send_getheaders(const std::vector<uint256>&, const uint256&) override { ++getheaders; }
    bool relay_block(const std::vector<unsigned char>&) override
    {
        if (g_call_log)
            g_call_log->push_back("relay " + key);
        if (relay_throws)
            throw std::runtime_error("link closed");
        relayed_at = std::chrono::steady_clock::now();   // before the count it is read after
        ++relayed;
        return hs && !relay_refuses;
    }
    void request_block(const uint256& h) override { blocks_asked.push_back(h); }
    void request_tx(const uint256&) override {}
    std::vector<uint256> txs_asked;   // the getdata the driver sends for a tx

    // As the driver: a headers message, then (an announcement) the getdata
    // the pool's fetch filter allows.
    void announce(const std::vector<BlockHeaderType>& hs_)
    {
        if (hooks.headers_message)
            hooks.headers_message(hs_.size());
        if (hooks.headers)
            hooks.headers(hs_);
        if (hs_.size() <= 3)
            for (const auto& h : hs_) {
                const uint256 bh = bch::coin::block_hash(h);
                if (hooks.fetch && hooks.fetch(bh, true))
                    blocks_asked.push_back(bh);
            }
    }
    void deliver(const BlockType& b) { if (hooks.full_block) hooks.full_block(b); }
    // As the driver: a tx inv, then the getdata the pool's fetch filter allows.
    bool announce_tx(const uint256& id)
    {
        const bool ask = hooks.fetch && hooks.fetch(id, false);
        if (ask)
            txs_asked.push_back(id);
        return ask;
    }
    void deliver_tx(const bch::coin::Transaction& tx) { if (hooks.tx) hooks.tx(tx); }
};

// A relayable tx (65+ bytes, push-only scriptSig), distinct per tag.
bch::coin::Transaction relay_tx(uint32_t tag, int32_t version = 2)
{
    bch::coin::MutableTransaction m;
    m.version = version;
    m.locktime = 0;
    bch::coin::TxIn in;
    in.prevout.hash = uint256S("cd00000000000000000000000000000000000000000000000000000000000000");
    in.prevout.index = tag;
    in.sequence = 0xffffffff;
    in.scriptSig.m_data = {0x04, 1, 2, 3, 4};
    m.vin.push_back(in);
    bch::coin::TxOut out;
    out.value = 1000;
    out.scriptPubKey.m_data.assign(25, 0x51);
    m.vout.push_back(out);
    return bch::coin::Transaction(m);
}

// The dial hook every test installs: a FakePeer for the address, returned as
// the pool's PoolPeer (a named function, so the conversion is one return).
std::unique_ptr<PoolPeer> dial_fake_peer(const NetService& addr, PoolPeerHooks hooks)
{
    std::unique_ptr<PoolPeer> peer = std::make_unique<FakePeer>(addr.to_string(), std::move(hooks));
    return peer;
}

FakePeer* peer(const std::string& k)
{
    auto it = g_peers.find(k);
    return it == g_peers.end() ? nullptr : it->second;
}

std::vector<PeerEndpoint> endpoints(int n, int first = 1)
{
    std::vector<PeerEndpoint> out;
    for (int i = first; i < first + n; ++i)
        out.push_back(*PeerEndpoint::from(NetService("1." + std::to_string(i) + ".0.1", 8333)));
    return out;
}

struct Rig {
    PoolConfig cfg;
    bch::coin::HeaderChain chain;
    std::vector<uint256> delivered;
    std::vector<std::string> connected;
    std::unique_ptr<CoinPeerPool> pool;
    uint256 root;
    uint32_t root_time;

    // A chain on test params rooted at the anchor record's height (time
    // `root_time`: old = not caught up), `pre` mined headers on it.
    Rig(size_t target, std::vector<PeerEndpoint> cands, uint32_t rtime, uint32_t pre,
        std::vector<NetService> pins = {}, bool exclusive = false,
        std::function<void(bch::coin::BchPoolWiring<PoolConfig>&)> extra = {})
        : chain(bch::test::minable_params(Rec::height, uint256S(std::string(Rec::hash)), rtime,
                                          rtime - 600)),
          root(uint256S(std::string(Rec::hash))), root_time(rtime)
    {
        CHECK(chain.init());
        if (pre > 0) {
            const auto run = bch::test::synth_chain(chain.params(), Rec::height, root, rtime, pre, 600, 31);
            CHECK(chain.add_headers(bch::test::headers_of(run)) == static_cast<int>(pre));
        }
        bch::coin::BchPoolWiring<PoolConfig> w;
        w.config = &cfg;
        w.chain = &chain;
        w.pins = std::move(pins);
        w.exclusive = exclusive;
        // As the peer manager's backoff: an endpoint dialed before is not
        // offered again.
        w.manager = [cands](const std::set<std::string>& ex) {
            std::vector<PeerEndpoint> out;
            for (const auto& ep : cands)
                if (!ex.count(ep.to_string())
                    && std::find(g_dial_order.begin(), g_dial_order.end(), ep.to_string())
                           == g_dial_order.end())
                    out.push_back(ep);
            return out;
        };
        w.connected = [this](const std::string& k) { connected.push_back(k); };
        w.on_full_block = [this](const BlockType& b) {
            delivered.push_back(bch::coin::block_hash(static_cast<const BlockHeaderType&>(b)));
        };
        w.now = []() { return g_now; };
        if (extra)
            extra(w);
        auto host = bch::coin::make_pool_host(std::move(w));
        host.dial = [](const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
            return dial_fake_peer(addr, std::move(hooks));
        };
        g_dial_order.clear();
        pool = std::make_unique<CoinPeerPool>(std::move(host), target, "[BCH-KAT]");
    }
    void handshake_all(uint32_t h)
    {
        for (auto& [k, p] : g_peers) { p->hs = true; p->height = h; }
    }
    // `n` mined blocks (coinbase bodies) on the current tip, times now-ish.
    std::vector<bch::test::SynthBlock> next_blocks(uint32_t n, uint32_t first_time)
    {
        const auto t = chain.tip();
        return bch::test::synth_chain<true>(chain.params(), t->height, t->block_hash,
                                            t->header.m_timestamp, n, 600, 41, first_time);
    }
};

void PoolKeepsItsTargetAndRefills()
{
    // A recent root: caught up (no header-progress failover inside this test).
    Rig r(20, endpoints(30), static_cast<uint32_t>(std::time(nullptr)) - 600, 0);
    r.pool->tick();
    CHECK(r.pool->slot_count() == 20);
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    // 3 lose their link: dropped once the lost grace (90 s) has passed.
    int n = 0;
    for (auto& [k, p] : g_peers)
        if (n++ < 3) p->hs = false;
    advance(1);
    r.pool->tick();
    CHECK(r.pool->slot_count() == 20);   // within the grace
    advance(90);
    r.pool->tick();
    CHECK(r.pool->slot_count() == 20);   // dropped and refilled
    CHECK(g_dial_order.size() == 23);
    // The 3 new slots never handshake: dropped after the dial timeout (30 s)
    // and refilled again.
    advance(30);
    r.pool->tick();
    CHECK(r.pool->slot_count() == 20);
    CHECK(g_dial_order.size() == 26);
}

void PinsArePinned()
{
    const NetService pin("2.2.0.1", 8333);
    auto cands = endpoints(5);
    std::set<std::string> none;
    auto manager = [cands](const std::set<std::string>& ex) {
        std::vector<PeerEndpoint> out;
        for (const auto& ep : cands)
            if (!ex.count(ep.to_string())) out.push_back(ep);
        return out;
    };
    const auto pinned = bch::coin::pinned_endpoints({pin, pin});
    CHECK(pinned.size() == 1 && pinned.front().to_string() == pin.to_string());
    const auto all = bch::coin::pool_candidates(none, false, manager);
    CHECK(all.size() == 5);   // the manager's; the pin is not a candidate
    CHECK(bch::coin::pool_candidates(none, true, manager).empty());   // exclusive
    const std::set<std::string> taken{all.front().to_string()};
    CHECK(bch::coin::pool_candidates(taken, false, manager).size() == 4);
    {
        Rig r(4, cands, Rec::time, 0, {pin});
        r.pool->tick();
        CHECK(!g_dial_order.empty() && g_dial_order.front() == pin.to_string());
        CHECK(r.pool->slot_count() == 5);   // 4 + the pin, outside the target
    }
    {
        Rig x(4, cands, Rec::time, 0, {pin}, /*exclusive=*/true);
        x.pool->tick();
        CHECK(x.pool->slot_count() == 1);
        CHECK(g_dial_order.size() == 1 && g_dial_order.front() == pin.to_string());
    }
}

void UnservedBodyIsAskedOfAnotherPeer()
{
    const uint32_t now_s = static_cast<uint32_t>(std::time(nullptr));
    Rig r(3, endpoints(3), now_s - 20 * 600, 0);
    r.pool->tick();
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    const auto blocks = r.next_blocks(1, now_s - 60);
    const auto keys = r.pool->slot_keys();
    CHECK(keys.size() == 3);
    FakePeer* announcer = peer(keys[0]);
    announcer->announce({static_cast<BlockHeaderType>(blocks[0].block)});
    CHECK(r.chain.height() == Rec::height + 1);
    CHECK(announcer->blocks_asked.size() == 1);   // the announcer is asked first and does not answer
    advance(3);
    r.pool->poll();
    FakePeer* second = nullptr;
    for (const auto& k : keys)
        if (auto* p = peer(k); p && p != announcer && !p->blocks_asked.empty())
            second = p;
    CHECK(second != nullptr);
    if (second)
        second->deliver(blocks[0].block);
    CHECK(r.delivered.size() == 1 && r.delivered[0] == blocks[0].hash);
    CHECK(peer(keys[0]) != nullptr);   // the announcer stayed connected
}

void HeadersFailingPowDoNotMoveTheTip()
{
    const uint32_t now_s = static_cast<uint32_t>(std::time(nullptr));
    Rig r(2, endpoints(2), now_s - 20 * 600, 0);
    r.pool->tick();
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    const auto keys = r.pool->slot_keys();
    auto good = r.next_blocks(1, now_s - 60);
    BlockHeaderType bad = static_cast<BlockHeaderType>(good[0].block);
    // A nonce whose hash is above the target: fails PoW.
    while (bch::coin::check_pow(bch::coin::block_hash(bad), bad.m_bits, r.chain.params().pow_limit))
        ++bad.m_nonce;
    peer(keys[0])->announce({bad});
    CHECK(r.chain.height() == Rec::height);
    peer(keys[1])->announce({static_cast<BlockHeaderType>(good[0].block)});
    CHECK(r.chain.height() == Rec::height + 1);
}

void StalledPeerIsRotatedOut()
{
    // Root time old: not caught up.
    Rig r(2, endpoints(3), Rec::time, 0);
    r.pool->tick();
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    const auto keys = r.pool->slot_keys();
    CHECK(keys.size() == 2);
    advance(5);
    const auto run = r.next_blocks(1, Rec::time + 600);
    peer(keys[1])->announce({static_cast<BlockHeaderType>(run[0].block)});
    CHECK(r.chain.height() == Rec::height + 1);
    for (int i = 0; i < 5; ++i) {
        advance(12);
        r.pool->tick();
    }
    const auto after = r.pool->slot_keys();
    CHECK(std::find(after.begin(), after.end(), keys[0]) == after.end());   // never moved the tip
    CHECK(std::find(after.begin(), after.end(), keys[1]) != after.end());
}

void WonBlockReachesEveryPeer()
{
    Rig r(20, endpoints(20), Rec::time, 0);
    r.pool->tick();
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    const std::vector<unsigned char> bytes(200, 0x5a);
    CHECK(r.pool->broadcast_block(bytes) == 20);
    int got = 0;
    for (auto& [k, p] : g_peers)
        got += p->relayed;
    CHECK(got == 20);
}

// A won block's relay, peer by peer (BasicCoinPeerPoolHost::block_relayed,
// wired as the daemon wires it to BchCoinPeerManager::record_block_relay):
// written, returned false, threw; a peer without a handshake is not asked
// and not reported; the same bytes again are not resent and not reported.
// The rows then carry the five fields, which the page's mask keeps.
void WonBlockRelayIsReportedPerPeer()
{
    boost::asio::io_context ioc;   // never run
    // Its own directory: the manager saves there at its end.
    const auto dir = std::filesystem::temp_directory_path()
                     / ("bch_pool_kat_relay_" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    bch::coin::BchCoinPeerManager mgr(ioc, "BCH", dir.string(), bch::coin::BchPeerManagerConfig{});
    const auto eps = endpoints(4, 50);
    for (const auto& ep : eps)
        mgr.add_discovered_peer(ep.to_net_service());
    std::vector<std::pair<std::string, bool>> reports;
    Rig r(4, eps, Rec::time, 0, {}, false, [&](bch::coin::BchPoolWiring<PoolConfig>& w) {
        w.block_relayed = [&](const std::string& k, bool written) {
            reports.emplace_back(k, written);
            mgr.record_block_relay(k, written);
        };
    });
    r.pool->tick();
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    CHECK(r.pool->live_count() == 4);
    const std::string k_ok = eps[0].to_string(), k_false = eps[1].to_string(),
                      k_throw = eps[2].to_string(), k_nohs = eps[3].to_string();
    FakePeer* pf = peer(k_false);
    FakePeer* pt = peer(k_throw);
    FakePeer* pn = peer(k_nohs);
    CHECK(pf && pt && pn);
    if (!pf || !pt || !pn)
        return;
    pf->relay_refuses = true;
    pt->relay_throws = true;
    pn->hs = false;
    const std::vector<unsigned char> bytes(200, 0x5b);
    CHECK(r.pool->broadcast_block(bytes) == 1);
    std::map<std::string, bool> got(reports.begin(), reports.end());
    CHECK(reports.size() == 3);
    CHECK(got.count(k_ok) && got[k_ok]);
    CHECK(got.count(k_false) && !got[k_false]);
    CHECK(got.count(k_throw) && !got[k_throw]);
    CHECK(!got.count(k_nohs));
    CHECK(r.pool->broadcast_block(bytes) == 1);   // within the dedup window: not resent
    CHECK(reports.size() == 3);

    // The rows of the three handshaked peers, as sync_status() builds them.
    pn->hs = true;
    r.pool->tick();
    const auto live = r.pool->rows();
    auto rows = btc::coin::coin_peer_rows(live, {});
    std::vector<std::string> keys;
    for (const auto& row : live)
        keys.push_back(row.addr);
    bch::coin::add_peer_reputation(rows.peers, keys, mgr.reputation_snapshot());
    core::mask_coin_peer_rows(rows.peers);
    CHECK(rows.peers.size() == 4);
    for (size_t i = 0; i < keys.size() && i < rows.peers.size(); ++i) {
        const auto& p = rows.peers[i];
        CHECK(p.value("protected", true) == false);
        CHECK(p.contains("score"));
        CHECK(p.value("source", std::string()) == "addr_crawl");
        if (keys[i] == k_ok) {
            CHECK(p.value("sent", -1) == 1 && p.value("success_pct", -1.0) == 100.0);
        } else if (keys[i] == k_false || keys[i] == k_throw) {
            CHECK(p.value("sent", -1) == 1 && p.value("success_pct", -1.0) == 0.0);
        } else {
            CHECK(p.value("sent", -1) == 0 && !p.contains("success_pct"));
        }
        CHECK(p.value("addr", std::string()) != keys[i]);   // the address is masked
    }
}

// With no block_relayed hook (BTC's and DGB's pools set none) the relay is
// as before: the same count, each peer asked once, nothing else called.
void WonBlockRelayWithoutAHookIsUnchanged()
{
    const auto eps = endpoints(3, 60);
    Rig r(3, eps, Rec::time, 0);
    r.pool->tick();
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    FakePeer* p0 = peer(eps[0].to_string());
    FakePeer* pf = peer(eps[1].to_string());
    FakePeer* pt = peer(eps[2].to_string());
    CHECK(p0 && pf && pt);
    if (!p0 || !pf || !pt)
        return;
    pf->relay_refuses = true;
    pt->relay_throws = true;
    const std::vector<unsigned char> bytes(200, 0x5c);
    CHECK(r.pool->broadcast_block(bytes) == 1);
    CHECK(p0->relayed == 1);
    CHECK(pf->relayed == 1);
    CHECK(pt->relayed == 0);
    CHECK(r.pool->live_count() == 3);   // a throwing peer is not dropped by the relay
}

// The pool reports after the last peer has the block: read by the order of
// the calls, every relay_block comes before the first report, so a report
// that waits or throws never holds back the next peer. A report that throws
// stops neither the other reports nor the count.
void WonBlockRelayIsReportedAfterTheLastPeer()
{
    const auto eps = endpoints(3, 70);
    std::vector<std::string> calls;
    int reports = 0;
    Rig r(3, eps, Rec::time, 0, {}, false, [&](bch::coin::BchPoolWiring<PoolConfig>& w) {
        w.block_relayed = [&](const std::string& k, bool) {
            calls.push_back("report " + k);
            if (++reports == 1)
                throw std::runtime_error("report");
        };
    });
    r.pool->tick();
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    CHECK(r.pool->live_count() == 3);
    g_call_log = &calls;
    const std::vector<unsigned char> bytes(200, 0x5d);
    size_t sent = 0;
    try {
        sent = r.pool->broadcast_block(bytes);
    } catch (...) {
        CHECK(false);   // a report that throws stays inside broadcast_block
    }
    g_call_log = nullptr;
    CHECK(sent == 3);
    CHECK(calls.size() == 6);
    for (size_t i = 0; i < calls.size(); ++i)
        CHECK(calls[i].rfind(i < 3 ? "relay " : "report ", 0) == 0);
    for (size_t i = 0; i < 3 && i + 3 < calls.size(); ++i)
        CHECK(calls[i + 3] == "report " + calls[i].substr(6));
}

// The single transport reports after BOTH legs: read by the order of the
// calls, P2P, then submitblock, then the report; also when the relay threw,
// and a report that throws changes neither leg nor the result.
void SinglePeerReportFollowsBothLegs()
{
    std::vector<std::string> calls;
    const auto relay = [&calls] { calls.push_back("p2p"); };
    const auto submit = [&calls] { calls.push_back("rpc"); return true; };
    const std::function<void(bool)> note = [&calls](bool w) {
        calls.push_back(w ? "report written" : "report not written");
    };
    auto ok = bch::coin::guarded_dual_broadcast(true, relay, true, submit, note);
    CHECK(ok.p2p_sent && ok.rpc_ok);
    CHECK((calls == std::vector<std::string>{"p2p", "rpc", "report written"}));
    calls.clear();
    auto thrown = bch::coin::guarded_dual_broadcast(
        true, [&calls] { calls.push_back("p2p"); throw std::runtime_error("link closed"); }, true,
        submit, note);
    CHECK(!thrown.p2p_sent && thrown.rpc_ok);
    CHECK((calls == std::vector<std::string>{"p2p", "rpc", "report not written"}));
    calls.clear();
    const std::function<void(bool)> bad = [&calls](bool) {
        calls.push_back("report");
        throw std::runtime_error("report");
    };
    auto still = bch::coin::guarded_dual_broadcast(true, relay, true, submit, bad);
    CHECK(still.p2p_sent && still.rpc_ok && std::string(still.landed_first) == "p2p");
    CHECK((calls == std::vector<std::string>{"p2p", "rpc", "report"}));
}

// The single-transport leg (guarded_dual_broadcast's p2p_outcome): true when
// the relay returned, false when it threw; not heard without a P2P sink; a
// report that throws changes nothing.
void SinglePeerRelayIsReported()
{
    std::vector<bool> heard;
    const std::function<void(bool)> note = [&heard](bool w) { heard.push_back(w); };
    int rpc = 0;
    auto submit = [&rpc] { ++rpc; return true; };
    auto ok = bch::coin::guarded_dual_broadcast(true, [] {}, true, submit, note);
    CHECK(ok.p2p_sent && ok.rpc_ok);
    CHECK(heard.size() == 1 && heard[0]);
    auto thrown = bch::coin::guarded_dual_broadcast(
        true, [] { throw std::runtime_error("link closed"); }, true, submit, note);
    CHECK(!thrown.p2p_sent && thrown.rpc_ok);
    CHECK(heard.size() == 2 && !heard[1]);
    auto none = bch::coin::guarded_dual_broadcast(false, [] {}, true, submit, note);
    CHECK(!none.p2p_sent && none.rpc_ok);
    CHECK(heard.size() == 2);
    const std::function<void(bool)> bad = [](bool) { throw std::runtime_error("report"); };
    auto still = bch::coin::guarded_dual_broadcast(true, [] {}, true, submit, bad);
    CHECK(still.p2p_sent && still.rpc_ok && std::string(still.landed_first) == "p2p");
    CHECK(rpc == 4);
    auto plain = bch::coin::guarded_dual_broadcast(true, [] {}, false, submit);   // no report
    CHECK(plain.p2p_sent && rpc == 4);
}

void ConnectedMeansHandshaked()
{
    Rig r(2, endpoints(2), Rec::time, 0);
    r.pool->tick();
    advance(5);
    r.pool->tick();
    CHECK(r.connected.empty());   // dialed, no handshake yet
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    CHECK(r.connected.size() == 2);
    advance(12);
    r.pool->tick();
    CHECK(r.connected.size() == 2);   // once per slot
}

// The host's own dial (not a test dial): a real driver per slot, and the
// dialing report for each, before the connect. Closed 127.0.0.1 ports: every
// dial is refused at once.
void RealDialReportsEachDial()
{
    using namespace std::chrono_literals;
    boost::asio::io_context io;
    PoolConfig cfg;
    bch::coin::HeaderChain chain(bch::test::minable_params(
        Rec::height, uint256S(std::string(Rec::hash)), Rec::time, Rec::time - 600));
    CHECK(chain.init());
    std::vector<PeerEndpoint> cands;
    for (int i = 0; i < 3; ++i) {
        boost::asio::ip::tcp::acceptor a(io, boost::asio::ip::tcp::endpoint(
                                                 boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = a.local_endpoint().port();
        a.close();   // nothing listens there now
        if (auto ep = PeerEndpoint::from(NetService("127.0.0.1", port)))
            cands.push_back(*ep);
    }
    CHECK(cands.size() == 3);
    std::vector<std::string> dialing;
    bch::coin::BchPoolWiring<PoolConfig> w;
    w.ioc = &io;
    w.config = &cfg;
    w.chain = &chain;
    w.manager = [cands](const std::set<std::string>& ex) {
        std::vector<PeerEndpoint> out;
        for (const auto& ep : cands)
            if (!ex.count(ep.to_string())) out.push_back(ep);
        return out;
    };
    w.dialing = [&dialing](const std::string& k) { dialing.push_back(k); };
    {
        CoinPeerPool pool(bch::coin::make_pool_host(std::move(w)), 3, "[BCH-KAT]");
        pool.tick();
        CHECK(pool.slot_count() == 3);
        CHECK(dialing.size() == 3);
        for (const auto& ep : cands)
            CHECK(std::find(dialing.begin(), dialing.end(), ep.to_string()) != dialing.end());
    }
    io.run_for(300ms);   // the refused dials complete; the dropped drivers go
}

void ManagerStampsTheDial()
{
    boost::asio::io_context io;
    bch::coin::BchPeerManagerConfig cfg;
    cfg.valid_ports = {8333};
    bch::coin::BchCoinPeerManager m(io, "BCH", std::string(), cfg);
    const NetService a("3.3.0.1", 8333);
    const NetService b("4.4.0.1", 8333);
    m.add_discovered_peer(a, std::string());
    m.add_discovered_peer(b, std::string());
    const std::set<std::string> none;
    auto drawn = [&](const NetService& x) {
        for (const auto& ep : m.get_peers_to_connect(none))
            if (ep.to_string() == x.to_string())
                return true;
        return false;
    };
    CHECK(drawn(a) && drawn(b));
    m.notify_dialing(a.to_string());
    CHECK(!drawn(a));   // within its backoff from the dial
    CHECK(drawn(b));
}

void PeerAddressesParse()
{
    using bch::coin::parse_host_port;
    const auto a = parse_host_port("1.2.3.4:8333", 18333);
    CHECK(a && a->to_string() == NetService("1.2.3.4", 8333).to_string());
    const auto b = parse_host_port("1.2.3.4", 8333);
    CHECK(b && b->port() == 8333);
    const auto c = parse_host_port("[2001:db8::1]:18333", 8333);
    CHECK(c && c->port() == 18333);
    const auto d = parse_host_port("[2001:db8::1]", 8333);
    CHECK(d && d->port() == 8333);
    CHECK(!parse_host_port("1.2.3.4:abc", 8333));
    CHECK(!parse_host_port("1.2.3.4:70000", 8333));
    CHECK(!parse_host_port("1.2.3.4:0", 8333));
    CHECK(!parse_host_port("1.2.3.4:", 8333));
    CHECK(!parse_host_port("[2001:db8::1]x8333", 8333));
    CHECK(!parse_host_port("[2001:db8::1", 8333));
    CHECK(!parse_host_port("", 8333));
}

struct DaemonConfig {
    bool m_testnet = false;
    bool m_testnet4 = false;
    struct P2P { std::vector<std::byte> prefix; NetService address; };
    struct Coin { P2P m_p2p; };
    Coin m_coin;
    const Coin* coin() const { return &m_coin; }
};

void DaemonPoolGetsAnUnservedBody()
{
    const uint32_t now_s = static_cast<uint32_t>(std::time(nullptr));
    const uint32_t rtime = now_s - 20 * 600;
    const uint256 anchor = uint256S(std::string(Rec::hash));
    using Daemon = bch::coin::EmbeddedDaemon<DaemonConfig>;
    boost::asio::io_context ioc;   // never run: the pool is ticked by hand
    DaemonConfig cfg;
    Daemon d(&ioc, &cfg, 0,
             Daemon::TestChainParams{bch::test::minable_params(Rec::height, anchor, rtime, rtime - 600)});
    d.enable_coin_pool();
    const auto cands = endpoints(3, 200);
    d.set_coin_pool_candidates([cands](const std::set<std::string>& ex) {
        std::vector<PeerEndpoint> out;
        for (const auto& ep : cands)
            if (!ex.count(ep.to_string())) out.push_back(ep);
        return out;
    });
    d.set_coin_pool_dial([](const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
        return dial_fake_peer(addr, std::move(hooks));
    });
    std::vector<uint256> bodies;
    d.node().full_block.subscribe([&bodies](const BlockType& b) {
        bodies.push_back(bch::coin::block_hash(static_cast<const BlockHeaderType&>(b)));
    });
    CHECK(d.arm_p2p_no_rpc());
    CHECK(d.coin_pool() != nullptr);
    if (!d.coin_pool()) {
        d.stop();
        return;
    }
    for (auto& [k, p] : g_peers) {
        p->hs = true;
        p->height = Rec::height;
    }
    if (auto* p = peer(cands[0].to_string()))
        p->height = Rec::height + 8;   // one peer's claim above the others
    d.coin_pool()->tick();
    d.publish_coin_pool_peer_tip();
    CHECK(d.chain().peer_tip_height() == Rec::height);   // the median, not that claim
    const auto t = d.chain().tip();
    CHECK(t.has_value());
    if (!t) {
        d.stop();
        return;
    }
    const auto blocks = bch::test::synth_chain<true>(d.chain().params(), t->height, t->block_hash,
                                                     t->header.m_timestamp, 1, 600, 51, now_s - 60);
    FakePeer* announcer = peer(cands[0].to_string());
    CHECK(announcer != nullptr);
    if (!announcer) {
        d.stop();
        return;
    }
    announcer->announce({static_cast<BlockHeaderType>(blocks[0].block)});
    CHECK(d.chain().height() == Rec::height + 1);
    CHECK(announcer->blocks_asked.size() == 1);
    std::this_thread::sleep_for(std::chrono::milliseconds(3100));   // the tip body re-ask (3 s)
    d.coin_pool()->poll();
    FakePeer* other = nullptr;
    for (const auto& ep : cands)
        if (auto* p = peer(ep.to_string()); p && p != announcer && !p->blocks_asked.empty())
            other = p;
    CHECK(other != nullptr);
    if (other)
        other->deliver(blocks[0].block);
    CHECK(bodies.size() == 1 && bodies[0] == blocks[0].hash);
    CHECK(peer(cands[0].to_string()) != nullptr);   // the announcer stayed connected
    // Asked for again (an ABLA rewind, a connector re-request): delivered again.
    std::map<FakePeer*, size_t> before;
    for (const auto& ep : cands)
        if (auto* p = peer(ep.to_string()))
            before[p] = p->blocks_asked.size();
    CHECK(d.coin_pool()->fetch_bodies({blocks[0].hash}) == 1);
    FakePeer* again = nullptr;
    for (auto& [p, n] : before)
        if (p->blocks_asked.size() > n)
            again = p;
    CHECK(again != nullptr);
    if (again)
        again->deliver(blocks[0].block);
    CHECK(bodies.size() == 2 && bodies[1] == blocks[0].hash);
    d.stop();
}

struct IoRunner {
    boost::asio::io_context& ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard;
    std::thread t;
    explicit IoRunner(boost::asio::io_context& c)
        : ioc(c), guard(boost::asio::make_work_guard(c)), t([&c] { c.run(); }) {}
    void halt() { guard.reset(); ioc.stop(); if (t.joinable()) t.join(); }
    ~IoRunner() { halt(); }
};

void WonBlockLegsRunInParallel()
{
    using namespace std::chrono_literals;
    boost::asio::io_context ioc;
    DaemonConfig cfg;              // no --peer: the pool's candidates only
    bch::coin::EmbeddedDaemon<DaemonConfig> d(&ioc, &cfg, 0);
    d.enable_coin_pool();
    const auto cands = endpoints(20, 100);
    d.set_coin_pool_candidates([cands](const std::set<std::string>& ex) {
        std::vector<PeerEndpoint> out;
        for (const auto& ep : cands)
            if (!ex.count(ep.to_string())) out.push_back(ep);
        return out;
    });
    d.set_coin_pool_dial([](const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
        return dial_fake_peer(addr, std::move(hooks));
    });
    std::mutex mu;
    std::vector<std::chrono::steady_clock::time_point> rpc_started;
    std::atomic<int> rpc_done{0};
    d.set_won_block_rpc_submit([&](const std::string&) {
        {
            std::lock_guard<std::mutex> l(mu);
            rpc_started.push_back(std::chrono::steady_clock::now());
        }
        std::this_thread::sleep_for(5s);
        ++rpc_done;
        return true;
    });
    CHECK(d.arm_p2p_no_rpc());   // pool mode: the pool starts, dials 20
    CHECK(d.coin_pool() != nullptr);
    if (!d.coin_pool()) {
        d.stop();
        return;
    }
    CHECK(d.coin_pool()->slot_count() == 20);
    for (auto& [k, p] : g_peers)
        p->hs = true;
    d.coin_pool()->tick();
    CHECK(d.coin_pool()->live_count() == 20);
    // The dashboard reads the pool: 20 peers, the P2P route, a row each.
    const auto topo = d.dashboard_topology();
    CHECK(topo["embedded_peers"].get<int>() == 20);
    CHECK(topo["broadcast_route"].get<std::string>() == "p2p");
    CHECK(d.sync_status()["peers"].size() == 20);
    CHECK(d.connected_peer().has_value());

    auto relayed_n = [](int n, std::chrono::steady_clock::time_point since) {
        int got = 0;
        for (auto& [k, p] : g_peers)
            if (p->relayed.load() == n && p->relayed_at - since < 1s)
                ++got;
        return got;
    };
    IoRunner run(ioc);

    // From the io thread (the stratum submit path): the pool leg runs there.
    const std::vector<unsigned char> bytes_a(300, 0x3c);
    const auto t0 = std::chrono::steady_clock::now();
    bch::coin::BlockBroadcast ra;
    std::chrono::steady_clock::duration took_a{};
    {
        std::promise<void> done;
        boost::asio::post(ioc, [&] {
            ra = d.broadcast_won_block(bytes_a, std::string(600, 'a'));
            took_a = std::chrono::steady_clock::now() - t0;
            done.set_value();
        });
        auto fut = done.get_future();
        CHECK(fut.wait_for(2s) == std::future_status::ready);
        fut.wait();   // the posted call writes ra / took_a: never leave before it ends
    }
    CHECK(took_a < 1s);
    CHECK(ra.p2p_peers == 20 && ra.p2p_sent && ra.rpc_dispatched);
    CHECK(relayed_n(1, t0) == 20);

    // From another thread (the share tracker's think pool): the pool leg is
    // posted to the io thread; every peer has the block within 1 s.
    const std::vector<unsigned char> bytes_b(300, 0x3d);
    const auto t1 = std::chrono::steady_clock::now();
    const auto rb = d.broadcast_won_block(bytes_b, std::string(600, 'b'));
    CHECK(std::chrono::steady_clock::now() - t1 < 1s);
    CHECK(rb.p2p_peers == 20 && rb.p2p_sent && rb.rpc_dispatched);
    const auto end = t1 + 1s;
    while (relayed_n(2, t1) < 20 && std::chrono::steady_clock::now() < end)
        std::this_thread::sleep_for(10ms);
    CHECK(relayed_n(2, t1) == 20);

    // Both submitblock legs started at once and are still running.
    for (int i = 0; i < 100; ++i) {
        {
            std::lock_guard<std::mutex> l(mu);
            if (rpc_started.size() == 2)
                break;
        }
        std::this_thread::sleep_for(10ms);
    }
    {
        std::lock_guard<std::mutex> l(mu);
        CHECK(rpc_started.size() == 2);
        if (rpc_started.size() == 2) {
            CHECK(rpc_started[0] - t0 < 1s);
            CHECK(rpc_started[1] - t1 < 1s);
        }
    }
    CHECK(rpc_done.load() == 0);
    run.halt();   // the io thread first, then the daemon (as at shutdown)
    d.stop();     // joins the submitblock workers
    CHECK(rpc_done.load() == 2);
}

void PinHostnameIsResolved()
{
    using namespace std::chrono_literals;
    boost::asio::io_context ioc;
    DaemonConfig cfg;
    cfg.m_coin.m_p2p.address = NetService("localhost", 18444);   // /etc/hosts, no DNS server
    bch::coin::EmbeddedDaemon<DaemonConfig> d(&ioc, &cfg, 0);
    d.enable_coin_pool(/*exclusive=*/true);
    std::vector<std::string> dialed;
    d.set_coin_pool_dial([&dialed](const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
        dialed.push_back(addr.to_string());
        return dial_fake_peer(addr, std::move(hooks));
    });
    CHECK(d.arm_p2p_no_rpc());
    CHECK(dialed.empty());   // not resolved yet: nothing to dial
    ioc.run_for(2s);         // the resolution (and the pool's own polls)
    if (d.coin_pool())
        d.coin_pool()->tick();
    bool v4 = false;
    for (const auto& k : dialed)
        v4 = v4 || k == NetService("127.0.0.1", 18444).to_string();
    CHECK(v4);   // the pin's address, dialed first
    d.stop();
}

void GossipIsBankedUnderItsSource()
{
    boost::asio::io_context io;
    bch::coin::BchPeerManagerConfig cfg;
    cfg.valid_ports = {8333};
    bch::coin::BchCoinPeerManager m(io, "BCH", std::string(), cfg);
    std::vector<NetService> addrs;
    for (int a = 11; a < 100 && addrs.size() < 5000; ++a)
        for (int b = 0; b < 256 && addrs.size() < 5000; ++b)
            addrs.emplace_back(std::to_string(a) + "." + std::to_string(b) + ".1.1", 8333);
    bch::coin::bank_gossip(m, addrs, NetService("5.5.5.5", 8333));
    const size_t banked = m.addrman().size();
    CHECK(banked > 0);
    CHECK(banked <= static_cast<size_t>(core::CoinAddrMan::NEW_BUCKETS_PER_SOURCE_GROUP)
                        * core::CoinAddrMan::BUCKET_SIZE);
}

template <typename D>
void fill_daemon_pool(D& d, const std::vector<PeerEndpoint>& cands)
{
    d.set_coin_pool_candidates([cands](const std::set<std::string>& ex) {
        std::vector<PeerEndpoint> out;
        for (const auto& ep : cands)
            if (!ex.count(ep.to_string())) out.push_back(ep);
        return out;
    });
    d.set_coin_pool_dial([](const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
        return dial_fake_peer(addr, std::move(hooks));
    });
}

void SubmitblockLaunchFailureStillRelays()
{
    using namespace std::chrono_literals;
    boost::asio::io_context ioc;
    DaemonConfig cfg;
    bch::coin::EmbeddedDaemon<DaemonConfig> d(&ioc, &cfg, 0);
    d.enable_coin_pool();
    const auto cands = endpoints(3, 120);
    fill_daemon_pool(d, cands);
    d.set_won_block_rpc_submit([](const std::string&) { return true; });
    d.set_rpc_launcher([](std::function<void()>) -> std::future<void> {
        throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
    });
    CHECK(d.arm_p2p_no_rpc());
    if (!d.coin_pool()) {
        d.stop();
        return;
    }
    for (auto& [k, p] : g_peers)
        p->hs = true;
    d.coin_pool()->tick();
    bch::coin::BlockBroadcast r;
    {
        IoRunner run(ioc);
        std::promise<void> done;
        boost::asio::post(ioc, [&] {
            r = d.broadcast_won_block(std::vector<unsigned char>(200, 0x41), std::string(400, 'c'));
            done.set_value();
        });
        auto fut = done.get_future();
        CHECK(fut.wait_for(2s) == std::future_status::ready);
        fut.wait();
    }
    CHECK(r.p2p_peers == 3 && r.p2p_sent);
    CHECK(!r.rpc_dispatched);
    CHECK(d.rpc_launch_failures() == 1);
    int got = 0;
    for (const auto& ep : cands)
        if (auto* p = peer(ep.to_string()); p && p->relayed.load() == 1)
            ++got;
    CHECK(got == 3);
    d.stop();
}

void PeerHeightIsTheMedianOfSix()
{
    boost::asio::io_context ioc;
    DaemonConfig cfg;
    bch::coin::EmbeddedDaemon<DaemonConfig> d(&ioc, &cfg, 0);
    d.enable_coin_pool();
    const auto cands = endpoints(6, 130);
    fill_daemon_pool(d, cands);
    CHECK(d.arm_p2p_no_rpc());
    if (!d.coin_pool()) {
        d.stop();
        return;
    }
    const uint32_t h0 = Rec::height;
    for (size_t i = 0; i < cands.size(); ++i)
        if (auto* p = peer(cands[i].to_string())) {
            p->hs = true;
            p->height = h0 + static_cast<uint32_t>(i);   // h0 .. h0+5
        }
    d.coin_pool()->tick();
    d.publish_coin_pool_peer_tip();
    CHECK(d.chain().peer_tip_height() == h0 + 2);   // not h0, h0+3 nor h0+5
    d.stop();
}

void PinsOnlyRule()
{
    using bch::coin::coin_pool_pins_only;
    CHECK(coin_pool_pins_only(true, false, false));
    CHECK(coin_pool_pins_only(true, true, false));
    CHECK(coin_pool_pins_only(false, true, false));    // regtest, no discovery
    CHECK(!coin_pool_pins_only(false, true, true));    // regtest with discovery
    CHECK(!coin_pool_pins_only(false, false, false));  // mainnet default
    CHECK(!coin_pool_pins_only(false, false, true));
}

void ExclusiveLeavesDiscoveryUnarmed()
{
    boost::asio::io_context ioc;
    DaemonConfig cfg;
    {
        bch::coin::EmbeddedDaemon<DaemonConfig> d(&ioc, &cfg, 0);
        d.enable_coin_pool(/*exclusive=*/true);
        CHECK(!d.coin_p2p_discover_armed());
    }
    {
        bch::coin::EmbeddedDaemon<DaemonConfig> d(&ioc, &cfg, 0);
        d.enable_coin_pool(/*exclusive=*/false);
        CHECK(d.coin_p2p_discover_armed());
    }
}

void PoolBackfillRunsFromTheTick()
{
    const uint32_t now_s = static_cast<uint32_t>(std::time(nullptr));
    const uint256 anchor = uint256S(std::string(Rec::hash));
    using Daemon = bch::coin::EmbeddedDaemon<DaemonConfig>;
    boost::asio::io_context ioc;
    DaemonConfig cfg;
    Daemon d(&ioc, &cfg, 0,
             Daemon::TestChainParams{bch::test::minable_params(Rec::height, anchor, Rec::time,
                                                               Rec::mediantime)});
    d.enable_coin_pool();
    const auto cands = endpoints(3, 140);
    fill_daemon_pool(d, cands);
    d.arm_p2p_no_rpc();
    if (!d.coin_pool()) {
        d.stop();
        CHECK(false);
        return;
    }
    const auto blocks = bch::test::synth_chain<true>(d.chain().params(), Rec::height, anchor,
                                                     Rec::time, 20, 600, 61, now_s - 20 * 600);
    CHECK(d.chain().add_headers(bch::test::headers_of(blocks)) == 20);
    for (auto& [k, p] : g_peers)
        p->hs = true;
    d.coin_pool()->tick();
    d.backfill_tick();
    bool asked_first = false;
    for (const auto& ep : cands)
        if (auto* p = peer(ep.to_string()))
            for (const auto& h : p->blocks_asked)
                asked_first = asked_first || h == blocks[0].hash;
    CHECK(asked_first);   // the body above the ABLA cursor (the root)
    d.stop();
}

void DeepBodiesOnlyFromFullNodes()
{
    const uint32_t now_s = static_cast<uint32_t>(std::time(nullptr));
    const uint256 anchor = uint256S(std::string(Rec::hash));
    using Daemon = bch::coin::EmbeddedDaemon<DaemonConfig>;
    boost::asio::io_context ioc;
    DaemonConfig cfg;
    Daemon d(&ioc, &cfg, 0,
             Daemon::TestChainParams{bch::test::minable_params(Rec::height, anchor, Rec::time,
                                                               Rec::mediantime)});
    d.enable_coin_pool();
    const auto cands = endpoints(3, 160);
    fill_daemon_pool(d, cands);
    d.arm_p2p_no_rpc();
    if (!d.coin_pool()) {
        d.stop();
        CHECK(false);
        return;
    }
    constexpr uint32_t kBlocks = 300;
    const auto blocks = bch::test::synth_chain<true>(d.chain().params(), Rec::height, anchor,
                                                     Rec::time, kBlocks, 600, 67, now_s - kBlocks * 600);
    CHECK(d.chain().add_headers(bch::test::headers_of(blocks)) == static_cast<int>(kBlocks));
    const std::string full = cands[0].to_string();
    for (auto& [k, p] : g_peers) {
        p->hs = true;
        p->svc = k == full ? (1u | 1024u) : 1024u;   // NODE_NETWORK_LIMITED only
    }
    d.coin_pool()->tick();
    d.backfill_tick();
    // The deep bodies: more than 288 below the tip (Rec::height + kBlocks).
    std::set<uint256> deep;
    for (uint32_t i = 0; i < kBlocks; ++i)
        if (Rec::height + 1 + i + 288 < Rec::height + kBlocks)
            deep.insert(blocks[i].hash);
    bool full_asked_first = false;
    for (const auto& ep : cands) {
        auto* p = peer(ep.to_string());
        if (!p)
            continue;
        for (const auto& h : p->blocks_asked) {
            if (ep.to_string() == full)
                full_asked_first = full_asked_first || h == blocks[0].hash;
            else
                CHECK(!deep.count(h));   // a limited peer is never asked a deep body
        }
    }
    CHECK(full_asked_first);
    d.stop();
}


// /api/coin_peers in-use sets (EmbeddedDaemon::coin_peers_in_use, the hook
// pool_entrypoint.hpp gives MiningInterface::set_coin_peers_in_use_fn). In
// pool mode every pooled peer is connected, and each one reaches the peer
// manager's tried set (notify_connected), which is the lane's feed. So every
// row is "connected", not the first row alone: a viewer that is not direct
// local gets none of them. A host-name --peer is pinned as given and as the
// address it resolved to.
void InUseListsEveryPooledPeerAndTheResolvedPin()
{
    using namespace std::chrono_literals;
    {
        boost::asio::io_context ioc;
        DaemonConfig cfg;          // no --peer; discovery armed, as mainnet's default
        bch::coin::EmbeddedDaemon<DaemonConfig> d(&ioc, &cfg, 0);
        d.enable_coin_pool();
        const auto cands = endpoints(6, 140);
        fill_daemon_pool(d, cands);
        CHECK(d.arm_p2p_no_rpc());
        if (!d.coin_pool()) {
            d.stop();
            return;
        }
        for (auto& [k, p] : g_peers)
            p->hs = true;
        d.coin_pool()->tick();
        CHECK(d.coin_pool()->rows().size() == cands.size());

        const nlohmann::json in_use = d.coin_peers_in_use();
        std::set<std::string> connected;
        for (const auto& c : in_use["bch"]["connected"])
            connected.insert(c.get<std::string>());
        nlohmann::json feed_arr = nlohmann::json::array();
        for (const auto& ep : cands) {
            CHECK(connected.count(ep.to_string()) == 1);   // each pooled peer
            feed_arr.push_back(ep.to_string());
        }
        CHECK(connected.size() == cands.size());
        CHECK(in_use["bch"]["pinned"].empty());

        // The feed holds the pooled peers (the tried set) and one public
        // peer not in use: a remote viewer gets only that one.
        const std::string spare = "1.200.0.1:8333";
        feed_arr.push_back(spare);
        const nlohmann::json remote =
            core::coin_peer_seeds_for_remote_viewer(nlohmann::json{{"bch", feed_arr}}, in_use);
        CHECK(remote == (nlohmann::json{{"bch", nlohmann::json::array({spare})}}));
        d.stop();
    }
    {
        boost::asio::io_context ioc;
        DaemonConfig cfg;
        cfg.m_coin.m_p2p.address = NetService("localhost", 18444);   // /etc/hosts, no DNS server
        bch::coin::EmbeddedDaemon<DaemonConfig> d(&ioc, &cfg, 0);
        d.enable_coin_pool(/*exclusive=*/true);
        d.set_coin_pool_dial([](const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
            return dial_fake_peer(addr, std::move(hooks));
        });
        CHECK(d.arm_p2p_no_rpc());
        // Before the name resolves: the text as given only.
        CHECK(d.coin_peers_in_use()["bch"]["pinned"]
              == nlohmann::json::array({NetService("localhost", 18444).to_string()}));
        ioc.run_for(2s);   // the resolution
        const nlohmann::json pinned = d.coin_peers_in_use()["bch"]["pinned"];
        const auto has = [&pinned](const std::string& k) {
            return std::find(pinned.begin(), pinned.end(), nlohmann::json(k)) != pinned.end();
        };
        CHECK(has(NetService("localhost", 18444).to_string()));
        CHECK(has(NetService("127.0.0.1", 18444).to_string()));   // the resolved pin
        d.stop();
    }
}

void TxAnnouncementsAndDeliveriesReachTheRelaySink()
{
    std::vector<std::pair<uint256, std::string>> announced;
    std::vector<std::pair<std::string, uint256>> from;
    std::set<uint256> unwanted;
    Rig r(2, endpoints(2), Rec::time, 0, {}, false, [&](bch::coin::BchPoolWiring<PoolConfig>& w) {
        w.on_tx_announced = [&](const uint256& id, const std::string& k) { announced.emplace_back(id, k); };
        w.on_tx_from = [&](const std::string& k, const bch::coin::Transaction& tx) {
            from.emplace_back(k, bch::coin::BchPoolCoin::txid(tx));
        };
        w.tx_wanted = [&](const uint256& id) { return !unwanted.count(id); };
    });
    r.pool->tick();
    r.handshake_all(Rec::height);
    advance(1);
    r.pool->tick();
    CHECK(g_peers.size() == 2);
    if (g_peers.size() != 2)
        return;
    FakePeer* a = g_peers.begin()->second;
    FakePeer* b = std::next(g_peers.begin())->second;
    const auto tx = relay_tx(1);
    const uint256 id = bch::coin::BchPoolCoin::txid(tx);
    CHECK(!a->wtxidrelay());   // a BCH peer announces by txid
    CHECK(a->announce_tx(id));
    CHECK(announced.size() == 1 && announced[0].first == id && announced[0].second == a->key);
    CHECK(!b->announce_tx(id));   // asked of `a` already
    CHECK(announced.size() == 2 && announced[1].second == b->key);
    a->deliver_tx(tx);
    CHECK(from.size() == 1 && from[0].first == a->key && from[0].second == id);
    a->deliver_tx(tx);
    CHECK(from.size() == 1);   // passed on once
    const auto tx2 = relay_tx(2);
    const uint256 id2 = bch::coin::BchPoolCoin::txid(tx2);
    unwanted.insert(id2);
    CHECK(!b->announce_tx(id2));
    CHECK(announced.size() == 3 && announced[2].first == id2 && announced[2].second == b->key);
    b->deliver_tx(tx2);   // never asked for
    CHECK(from.size() == 1);
}

void DaemonRelayedTxReachesTheMempool()
{
    const uint32_t now_s = static_cast<uint32_t>(std::time(nullptr));
    const uint32_t rtime = now_s - 20 * 600;
    const uint256 anchor = uint256S(std::string(Rec::hash));
    using Daemon = bch::coin::EmbeddedDaemon<DaemonConfig>;
    boost::asio::io_context ioc;   // never run: the pool is ticked by hand
    DaemonConfig cfg;
    Daemon d(&ioc, &cfg, 0,
             Daemon::TestChainParams{bch::test::minable_params(Rec::height, anchor, rtime, rtime - 600)});
    d.enable_coin_pool();
    const auto cands = endpoints(2, 210);   // 1.210.0.1, 1.211.0.1: two /16 groups
    d.set_coin_pool_candidates([cands](const std::set<std::string>& ex) {
        std::vector<PeerEndpoint> out;
        for (const auto& ep : cands)
            if (!ex.count(ep.to_string())) out.push_back(ep);
        return out;
    });
    d.set_coin_pool_dial([](const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
        return dial_fake_peer(addr, std::move(hooks));
    });
    CHECK(d.arm_p2p_no_rpc());
    CHECK(d.coin_pool() != nullptr);
    if (!d.coin_pool()) {
        d.stop();
        return;
    }
    for (auto& [k, p] : g_peers) {
        p->hs = true;
        p->height = Rec::height;
    }
    d.coin_pool()->tick();
    FakePeer* a = peer(cands[0].to_string());
    FakePeer* b = peer(cands[1].to_string());
    CHECK(a && b);
    if (!a || !b) {
        d.stop();
        return;
    }
    auto& pool = d.mempool();
    CHECK(pool.relay_quorum_enabled());
    // Waits for the admission worker (at most 5 s).
    auto settle = [&](auto&& done) {
        for (int i = 0; i < 500 && !done(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        return done();
    };

    const auto tx = relay_tx(3);
    const uint256 id = bch::coin::BchPoolCoin::txid(tx);
    CHECK(a->announce_tx(id));
    CHECK(pool.relay_quorum().group_count(id) == 1);
    // 5000 more ids first noted by `a` push the announcement's record out
    // (max_pending_per_peer): the delivery notes its sender again.
    for (uint32_t i = 0; i < 5000; ++i)
        pool.note_relay(bch::coin::BchPoolCoin::txid(relay_tx(1000 + i)), a->key);
    CHECK(pool.relay_quorum().group_count(id) == 0);
    a->deliver_tx(tx);
    CHECK(settle([&] { return pool.contains(id); }));
    CHECK(d.relay_admit_count(bch::coin::RelayAdmit::added) == 1);
    CHECK(pool.relay_quorum().group_count(id) == 1);
    CHECK(!pool.relay_eligible(id));
    CHECK(!b->announce_tx(id));   // tracked: noted, not asked
    CHECK(pool.relay_eligible(id));   // a second /16

    const auto bad = relay_tx(4, /*version=*/3);
    const uint256 bad_id = bch::coin::BchPoolCoin::txid(bad);
    CHECK(b->announce_tx(bad_id));
    b->deliver_tx(bad);
    CHECK(settle([&] { return pool.refused(bad_id); }));
    CHECK(d.relay_admit_count(bch::coin::RelayAdmit::refused) == 1);
    CHECK(!pool.contains(bad_id));

    // A txid the pool does not track yet is asked for only if the mempool
    // wants it (tx_wanted): not one in the refusal cache, not one it holds.
    const auto bad2 = relay_tx(5, /*version=*/3);
    CHECK(pool.add_relayed_tx(bch::coin::MutableTransaction(bad2), nullptr) == bch::coin::RelayAdmit::refused);
    CHECK(!a->announce_tx(bch::coin::BchPoolCoin::txid(bad2)));
    const auto held = relay_tx(6);
    CHECK(pool.add_tx(bch::coin::MutableTransaction(held)));
    CHECK(!a->announce_tx(bch::coin::BchPoolCoin::txid(held)));
    CHECK(a->announce_tx(bch::coin::BchPoolCoin::txid(relay_tx(7))));   // a new txid is asked
    CHECK(d.relay_queue_depth() == 0 && d.relay_queue_dropped() == 0);
    d.stop();
}
} // namespace

// A case with its name on the output: "[OK] <name>" or "[FAIL] <name>" (an
// exception fails it and is not passed on).
void named_case(const char* name, void (*fn)())
{
    const int before = failures;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "FAIL: exception: " << e.what() << " @ coin_peer_pool_kat_test.cpp\n";
        ++failures;
    }
    std::cout << (failures == before ? "[OK] " : "[FAIL] ") << name << "\n";
}

int run_coin_peer_pool_checks()
{
    failures = 0;
    PoolKeepsItsTargetAndRefills();
    PinsArePinned();
    UnservedBodyIsAskedOfAnotherPeer();
    HeadersFailingPowDoNotMoveTheTip();
    StalledPeerIsRotatedOut();
    WonBlockReachesEveryPeer();
    named_case("CoinPeerPool.WonBlockRelayIsReportedPerPeer", WonBlockRelayIsReportedPerPeer);
    named_case("CoinPeerPool.WonBlockRelayWithoutAHookIsUnchanged", WonBlockRelayWithoutAHookIsUnchanged);
    named_case("CoinPeerPool.SinglePeerRelayIsReported", SinglePeerRelayIsReported);
    named_case("CoinPeerPool.WonBlockRelayIsReportedAfterTheLastPeer", WonBlockRelayIsReportedAfterTheLastPeer);
    named_case("CoinPeerPool.SinglePeerReportFollowsBothLegs", SinglePeerReportFollowsBothLegs);
    ConnectedMeansHandshaked();
    RealDialReportsEachDial();
    ManagerStampsTheDial();
    PeerAddressesParse();
    DaemonPoolGetsAnUnservedBody();
    WonBlockLegsRunInParallel();
    PinHostnameIsResolved();
    GossipIsBankedUnderItsSource();
    SubmitblockLaunchFailureStillRelays();
    PeerHeightIsTheMedianOfSix();
    PinsOnlyRule();
    ExclusiveLeavesDiscoveryUnarmed();
    PoolBackfillRunsFromTheTick();
    DeepBodiesOnlyFromFullNodes();
    InUseListsEveryPooledPeerAndTheResolvedPin();
    TxAnnouncementsAndDeliveriesReachTheRelaySink();
    DaemonRelayedTxReachesTheMempool();
    if (failures == 0)
        std::cout << "coin_peer_pool_kat_test: ALL PASS\n";
    else
        std::cerr << "coin_peer_pool_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
