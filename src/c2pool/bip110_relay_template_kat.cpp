// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// bip110_relay_template_kat -- relayed transactions through the coin peer
// pool (CoinPeerPool over real drivers, make_pool_peer, each on a loopback
// connection under a routable slot key), the announce quorum (as
// main_bip110 wires it: on_tx_announced, on_tx_from, relay_quorum_key), the
// mempool and the stratum work source's template (Bip110WorkSource,
// frozen_txids). Every peer negotiates wtxidrelay (BIP 339):
//   - a transaction whose wtxid peers in two /16s announced is in the
//     template;
//   - one announced from one /16 is not, nor its eligible child;
//   - a copy without witness data of a transaction with witness data,
//     announced and delivered by one /16, with MSG_TX announcements of its
//     txid from two /16s (ignored after wtxidrelay): not selected, and a
//     copy with witness data no peer delivered does not replace it;
//   - a peer without NODE_WITNESS does not count: with one other /16's
//     announcement the transaction is not selected;
//   - an arrival not asked of its connection does not reach the mempool;
//   - a work source with no eligibility rule takes no relayed transaction;
//   - the getwork template (TemplateBuilder) takes none.
// Runs inside the allowlisted bip110_m3_serving_kat executable.
// ---------------------------------------------------------------------------
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <unistd.h>

#include <boost/asio.hpp>

#include <core/coin/tx_announce_quorum.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/netaddress.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>
#include <core/random.hpp>

#include <impl/bip110/coin/block_assembler.hpp>
#include <impl/bip110/coin/coin_peer_pool.hpp>
#include <impl/bip110/coin/coin_peer_pool_p2p.hpp>
#include <impl/bip110/coin/header_chain.hpp>
#include <impl/bip110/coin/mempool.hpp>
#include <impl/bip110/coin/p2p_node.hpp>
#include <impl/bip110/coin/template_builder.hpp>
#include <impl/bip110/coin/witness_alternates.hpp>
#include <impl/bip110/pool/config_pool.hpp>
#include <impl/bip110/stratum/work_source.hpp>

#include "bip110_kat_headers.hpp"

namespace {

int g_fail = 0;
void expect(const char* name, bool cond)
{
    std::printf("  [%s] %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) ++g_fail;
}

constexpr int64_t COIN = 100'000'000;

uint256 fund_of(uint8_t b)
{
    uint256 h;
    for (int i = 0; i < 32; ++i) h.data()[i] = static_cast<unsigned char>(0x70 + b + i);
    return h;
}

bip110::coin::MutableTransaction spend(const uint256& prev, uint32_t idx, int64_t value)
{
    bip110::coin::MutableTransaction tx;
    tx.version = 2;
    bip110::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = idx;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    bip110::coin::TxOut out;
    out.value = value;
    tx.vout.push_back(out);
    return tx;
}

/// What NodeP2P reads from its config: the network magic.
struct KatConfig {
    struct P2P {
        std::vector<std::byte> prefix{std::byte{0xf9}, std::byte{0xbe}, std::byte{0xb4}, std::byte{0xd9}};
        NetService address;
    };
    struct Coin {
        P2P m_p2p;
        bool m_testnet{false};
    };
    Coin m_coin;
    Coin* coin() { return &m_coin; }
};
using KatNode = bip110::coin::p2p::NodeP2P<KatConfig>;

} // namespace

int run_relay_template_kat()
{
    using namespace bip110::coin;
    std::printf("(20) relayed transactions in the template: the pool, the announce quorum, the work source\n");

    const std::string path = "/tmp/bip110_kat_relay_tpl_" + std::to_string(::getpid());
    core::coin::UTXOViewDB db(path);
    db.open();
    core::coin::UTXOViewCache utxo(&db);

    BTCChainParams params = BTCChainParams::regtest();
    HeaderChain chain(params);
    // A tip whose median-time-past window holds 11 real headers (the regtest
    // root is a null header), so the template's finality cutoff is known.
    expect("[20] header chain init, 11 headers mined",
           chain.init() && kat_extend_chain(chain, 11, 1'600'000'000, 600) && chain.tip()->height == 11);

    // The node's pieces as main_bip110 wires them.
    Mempool pool;
    pool.set_utxo(&utxo);
    core::coin::TxAnnounceQuorum quorum;
    pool.set_on_added([&quorum](const uint256&, const uint256& w) { quorum.set_pooled(w, true); });
    pool.set_on_removed([&quorum](const uint256&, const uint256& w) { quorum.forget(w); });
    WitnessAlternates alternates;
    auto eligible = [&quorum](const uint256& w) { return quorum.eligible(w); };

    // The coin peer pool: four loopback listeners, one pooled connection each.
    boost::asio::io_context ioc;
    KatConfig cfg;
    struct Listener {
        boost::asio::ip::tcp::acceptor acc;
        boost::asio::ip::tcp::socket   sock;
        bool                           accepted{false};
        explicit Listener(boost::asio::io_context& c)
            : acc(c, {boost::asio::ip::make_address("127.0.0.1"), 0}), sock(c) {}
    };
    std::vector<std::unique_ptr<Listener>> listeners;
    for (int i = 0; i < 4; ++i) {
        listeners.push_back(std::make_unique<Listener>(ioc));
        Listener* l = listeners.back().get();
        l->acc.async_accept(l->sock, [l](const boost::system::error_code& ec) { l->accepted = !ec; });
    }
    // The slot keys the pool sees (A, B in two /16s; S in A's /16; D), each
    // dialed on its own loopback listener.
    const std::vector<std::string> hosts = {"1.2.3.4", "5.6.7.8", "1.2.200.7", "9.9.9.9"};
    std::map<std::string, uint16_t> port_of;   // slot key -> listener port
    for (size_t i = 0; i < hosts.size(); ++i)
        port_of[NetService(hosts[i], 8333).to_string()] = listeners[i]->acc.local_endpoint().port();
    std::map<std::string, KatNode*> drivers;    // by slot key
    std::map<std::string, PoolPeer*> pooled;    // the pool's connections, by slot key
    CoinPeerPoolHost h;
    h.dial = [&](const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
        auto p = make_pool_peer<KatConfig>(&ioc, &cfg, NetService("127.0.0.1", port_of.at(addr.to_string())),
                                           std::move(hooks),
                                           [&drivers, key = addr.to_string()](KatNode& d) { drivers[key] = &d; });
        pooled[addr.to_string()] = p.get();
        return p;
    };
    h.candidates = [&hosts](const std::set<std::string>& exclude) {
        std::vector<PeerEndpoint> out;
        for (const auto& host : hosts) {
            auto ep = PeerEndpoint::from(host, 8333);
            if (ep && !exclude.count(ep->to_string()))
                out.push_back(*ep);
        }
        return out;
    };
    h.netgroup = [](const PeerEndpoint& ep) { return ep.to_string(); };
    h.has_header = [](const uint256&) { return false; };
    h.header_height = [](const uint256&) -> std::optional<uint32_t> { return std::nullopt; };
    h.locator = [] { return std::vector<uint256>{}; };
    h.tip = [] { return uint256(); };
    h.height = [] { return uint32_t{0}; };
    h.caught_up = [] { return true; };
    h.on_headers = [](const std::vector<BlockHeaderType>&) {};
    h.on_tx = [&](const Transaction& t) {
        MutableTransaction mtx(t);
        if (alternates.offer(pool, mtx)) return;
        pool.add_tx(mtx, &utxo);
    };
    h.on_tx_announced = [&quorum](const uint256& wtxid, const std::string& key) {
        quorum.note(wtxid, btc::coin::relay_quorum_key(key, std::nullopt));
    };
    h.on_tx_from = [&quorum](const std::string& key, const Transaction& tx) {
        quorum.note(Bip110PoolCoin::wtxid(tx), btc::coin::relay_quorum_key(key, std::nullopt));
    };
    h.now = [] { return std::chrono::steady_clock::now(); };
    CoinPeerPool peers(std::move(h), 8, "[KAT]");
    peers.tick();
    auto all_accepted = [&listeners] {
        for (const auto& l : listeners)
            if (!l->accepted) return false;
        return true;
    };
    for (int i = 0; i < 100 && !all_accepted(); ++i)
        ioc.run_for(std::chrono::milliseconds(20));
    ioc.run_for(std::chrono::milliseconds(50));
    expect("[20] four pooled connections, each a real driver on a loopback connection",
           all_accepted() && drivers.size() == 4);
    if (drivers.size() != 4) {
        db.close();
        return g_fail;
    }

    // Each driver is one peer: A, B (two /16s), S (A's /16), and D, whose
    // version lacks NODE_WITNESS. Each version is 70016, and each peer sends
    // wtxidrelay before its verack (negotiated).
    const uint64_t kWitness = uint64_t{1} << 3;
    const uint64_t fork = 1 | p2p::COIN_NODE_BLAKE2B;
    struct Peer {
        KatNode* d;
        NetService from;
    };
    auto peer_at = [&](size_t i) {
        const NetService ns(hosts[i], 8333);
        return Peer{drivers.at(ns.to_string()), ns};
    };
    const Peer A = peer_at(0), B = peer_at(1), S = peer_at(2), D = peer_at(3);
    for (const Peer* p : {&A, &B, &S, &D}) {
        const uint64_t services = p == &D ? fork : (fork | kWitness);
        p->d->handle(p2p::message_version::make_raw(70016, services, core::timestamp(),
                                                    addr_t{services, NetService("127.0.0.1", 8333)},
                                                    addr_t{services, NetService("0.0.0.0", 8333)},
                                                    core::random::random_nonce(), "/kat:1.0/", 100),
                     p->from);
        p->d->handle(p2p::message_wtxidrelay::make_raw(), p->from);
    }
    expect("[20] every driver negotiated wtxidrelay; D lacks NODE_WITNESS",
           A.d->wtxidrelay_negotiated() && B.d->wtxidrelay_negotiated() && S.d->wtxidrelay_negotiated()
               && D.d->wtxidrelay_negotiated() && A.d->peer_has_witness() && !D.d->peer_has_witness());
    {
        // The pool's connection (the stopping wrapper) reports its peer's
        // services: every version here carries NODE_NETWORK.
        const PoolPeer* pa = pooled.at(A.from.to_string());
        const PoolPeer* pd = pooled.at(D.from.to_string());
        expect("[20] a pooled connection reports its peer's services (NODE_NETWORK: serves_all_blocks)",
               pa->services() == (fork | kWitness) && pd->services() == fork
                   && serves_all_blocks(*pa) && serves_all_blocks(*pd));
    }
    using p2p::inventory_type;
    auto inv = [](const Peer& p, inventory_type::inv_type t, const uint256& id) {
        p.d->handle(p2p::message_inv::make_raw({inventory_type(t, id)}), p.from);
    };
    auto deliver = [](const Peer& p, const MutableTransaction& tx) {
        p.d->handle(p2p::message_tx::make_raw(tx), p.from);
    };
    for (uint8_t k = 0; k < 6; ++k)
        utxo.add_coin(core::coin::Outpoint(fund_of(k), 0), core::coin::Coin(COIN, OPScript{}, 1, false));

    // T2: its wtxid announced from A and B (no witness: wtxid == txid); A
    // was asked and delivers it.
    const auto t2 = spend(fund_of(0), 0, COIN - 1000);
    inv(A, inventory_type::wtx, compute_wtxid(t2));
    inv(B, inventory_type::wtx, compute_wtxid(t2));
    deliver(A, t2);
    // T3: announced from A and S (one /16); T4 spends T3, announced from A and B.
    const auto t3 = spend(fund_of(1), 0, COIN - 1000);
    inv(A, inventory_type::wtx, compute_wtxid(t3));
    inv(S, inventory_type::wtx, compute_wtxid(t3));
    deliver(A, t3);
    const auto t4 = spend(compute_txid(t3), 0, COIN - 2000);
    inv(A, inventory_type::wtx, compute_wtxid(t4));
    inv(B, inventory_type::wtx, compute_wtxid(t4));
    deliver(A, t4);
    // T1, with witness data: its txid announced (MSG_TX) from A and B; A
    // announces and delivers the copy without witness data (its wtxid is
    // its txid); B announces the copy with witness data, which is then
    // offered as an alternate.
    auto t1 = spend(fund_of(2), 0, COIN - 1000);
    t1.vin[0].scriptWitness.stack = {std::vector<unsigned char>(72, 0x30), std::vector<unsigned char>(33, 0x02)};
    auto bare = t1;
    bare.vin[0].scriptWitness.stack.clear();
    inv(A, inventory_type::tx, compute_txid(t1));
    inv(B, inventory_type::tx, compute_txid(t1));
    inv(A, inventory_type::wtx, compute_wtxid(bare));
    inv(B, inventory_type::wtx, compute_wtxid(t1));
    deliver(A, bare);
    const bool offered = alternates.offer(pool, t1);
    alternates.resolve(pool, &utxo, eligible);
    // T5: announced from D (asked; no NODE_WITNESS) and from B; D delivers it.
    const auto t5 = spend(fund_of(3), 0, COIN - 1000);
    inv(D, inventory_type::wtx, compute_wtxid(t5));
    inv(B, inventory_type::wtx, compute_wtxid(t5));
    deliver(D, t5);
    // T6: never announced; B sends it.
    const auto t6 = spend(fund_of(4), 0, COIN - 1000);
    deliver(B, t6);

    expect("[20] the mempool holds T2, T3, T4, T5 and the copy of T1 without witness data",
           pool.contains(compute_txid(t2)) && pool.contains(compute_txid(t3)) && pool.contains(compute_txid(t4))
           && pool.contains(compute_txid(t5)) && pool.wtxid_of(compute_txid(t1)) == compute_wtxid(bare)
           && offered);
    expect("[20] an arrival not asked of its connection does not reach the mempool",
           !pool.contains(compute_txid(t6)) && pool.size() == 5);

    // The stratum work source's template (the single-miner path, serving on).
    auto make_ws = [&](bool with_rule) {
        auto ws = std::make_shared<bip110::stratum::Bip110WorkSource>(
            chain, /*is_testnet=*/false, [](const std::vector<unsigned char>&, uint32_t) { return false; });
        ws->set_regtest(true);
        ws->set_share_target(0x207fffff, 0x207fffff);
        ws->set_donation_script(bip110::pool::PoolConfig::get_donation_script(36));
        ws->set_mempool(&pool, /*serve=*/true, [] { return true; });
        if (with_rule) ws->set_tx_eligibility(eligible);
        return ws;
    };
    std::vector<unsigned char> payout = {0x00, 0x14};
    payout.insert(payout.end(), 20, 0x44);
    auto template_of = [&](const std::shared_ptr<bip110::stratum::Bip110WorkSource>& ws) {
        const auto ids = ws->frozen_txids(ws->build_connection_coinbase(uint256::ZERO, "00000000", payout, {}).coinb1);
        return std::set<uint256>(ids.begin(), ids.end());
    };
    const auto sel = template_of(make_ws(true));
    std::printf("      template: %zu relayed transaction(s)\n", sel.size());
    expect("[20] T2, announced from two /16s, is in the template", sel.count(compute_txid(t2)) == 1);
    expect("[20] T3, from one /16, is not; nor its child T4", !sel.count(compute_txid(t3)) && !sel.count(compute_txid(t4)));
    expect("[20] a copy without witness data of T1, from one /16 (MSG_TX of its txid from two /16s ignored): "
           "not selected", !sel.count(compute_txid(t1)));
    expect("[20] T5, announced and delivered by a peer without NODE_WITNESS and announced from one other /16: "
           "not selected", !sel.count(compute_txid(t5)));
    expect("[20] a work source with no eligibility rule takes no relayed transaction", template_of(make_ws(false)).empty());

    // The getwork template takes none.
    const auto wd = TemplateBuilder::build_template(chain, pool);
    expect("[20] the getwork template carries no mempool transaction", wd && wd->m_txs.empty() && pool.size() == 5);

    db.close();
    std::string rm = "rm -rf " + path;
    (void)!std::system(rm.c_str());
    return g_fail;
}
