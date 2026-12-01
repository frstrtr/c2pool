// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Relay eligibility at template selection (ltc::coin::Mempool with
// enable_relay_quorum, over core::coin::TxAnnounceQuorum; rides share_test).
// A relayed tx reaches a template only once its announcers qualify: the
// protected peer (the node's own daemon of the chain, while handshaked), or
// peers in 2 distinct network groups. Admission is unchanged.
//   - a tx one peer relayed never reaches the DOGE template or the LTC
//     selection; noted by a second group it does;
//   - the protected peer alone qualifies a tx; another single peer does not;
//   - 1 peer / 2 peers in one /16 / 2 peers in distinct /16s;
//   - a child of an ineligible parent waits with it;
//   - the quorum's records follow the pool on every removal path (confirm,
//     conflict, eviction, expiry, remove_tx).
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"

#include <impl/ltc/coin/template_builder.hpp>
#include <impl/ltc/coin/requested_txs.hpp>

#include <fstream>
#include <sstream>

namespace {

constexpr uint32_t TIP = 5'000'001;

uint256 tag_hash(uint8_t a, uint8_t b)
{
    uint256 h;
    h.data()[0] = a;
    h.data()[1] = b;
    h.data()[31] = 0x71;
    return h;
}

bool in_template(const nlohmann::json& t, const uint256& txid)
{
    for (const auto& e : t["transactions"])
        if (e.value("txid", std::string()) == txid.GetHex() || e.value("hash", std::string()) == txid.GetHex())
            return true;
    return false;
}

bool selected(const Mempool& pool, const uint256& txid)
{
    const auto [sel, fees] = pool.get_sorted_txs_with_fees(ltc::coin::TemplateBuilder::MAX_BLOCK_WEIGHT);
    for (const auto& s : sel)
        if (compute_txid(s.tx) == txid) return true;
    return false;
}

// A pool with a view holding one spendable coin per tag, the quorum on.
struct Rig {
    core::coin::UTXOViewCache view{nullptr};
    Mempool pool;
    explicit Rig(core::coin::ChainLimits limits = core::coin::LTC_LIMITS) : pool(limits)
    {
        pool.set_utxo(&view);
        pool.set_tip_height(TIP);
        pool.enable_relay_quorum(true);
    }
    // A priced spend of a fresh coin; admitted, nobody noted it yet.
    MutableTransaction add(uint8_t tag, int64_t fee = 100000)
    {
        const Outpoint op(tag_hash(0x60, tag), 0);
        view.add_coin(op, coin_of(100000000, TIP - 200, false, tag));
        auto tx = spend(op.txid, op.index, 100000000 - fee, tag);
        EXPECT_FALSE(pool.admit(tx, &view).has_value());
        return tx;
    }
};

} // namespace

// The required case: a tx one peer relayed never reaches a template, LTC
// selection and DOGE template alike; a second group makes it eligible.
TEST(MempoolRelayQuorum, ATxOnePeerRelayedNeverReachesATemplate)
{
    {
        Rig r;
        const auto tx = r.add(0x01, /*fee=*/90000000);   // a huge fee: it would sort first
        const auto id = txid_of(tx);
        r.pool.note_relay(id, "1.2.3.4:9333");
        EXPECT_FALSE(selected(r.pool, id)) << "LTC: one relaying peer";
        EXPECT_GE(r.pool.reject_stats_json()["relay_ineligible_skipped"].get<uint64_t>(), 1u);
        r.pool.note_relay(id, "5.6.7.8:9333");
        EXPECT_TRUE(selected(r.pool, id)) << "LTC: a second network group";
    }
    {
        DogeTip tip(DogeTip::header_at(TIP), TIP);
        Rig r(core::coin::DOGE_LIMITS);
        const auto tx = r.add(0x02, /*fee=*/90000000);
        const auto id = txid_of(tx);
        r.pool.note_relay(id, "1.2.3.4:22556");
        tip.clean(r.pool);
        EXPECT_FALSE(in_template(tip.build(r.pool), id)) << "DOGE: one relaying peer";
        r.pool.note_relay(id, "5.6.7.8:22556");
        EXPECT_TRUE(in_template(tip.build(r.pool), id)) << "DOGE: a second network group";
    }
}

TEST(MempoolRelayQuorum, TheProtectedPeerAloneQualifies)
{
    Rig r;
    r.pool.set_relay_protected(std::string("192.168.86.197:9333"));
    const auto a = txid_of(r.add(0x03));
    const auto b = txid_of(r.add(0x04));
    r.pool.note_relay(a, "192.168.86.197:9333");
    r.pool.note_relay(b, "192.168.86.198:9333");
    EXPECT_TRUE(selected(r.pool, a)) << "the daemon's own slot";
    EXPECT_FALSE(selected(r.pool, b)) << "another single peer";
}

// A hybrid node's start: the local daemon answers BIP35 `mempool` with its
// whole pool (invs, then txs, all from the protected slot). Every one is
// eligible at once: the daemon path loses no fees.
TEST(MempoolRelayQuorum, ADaemonMempoolSyncIsAllEligible)
{
    Rig r;
    const std::string daemon = "192.168.86.197:9333";
    r.pool.set_relay_protected(daemon);
    std::vector<uint256> ids;
    for (uint8_t i = 0; i < 20; ++i) {
        const auto id = txid_of(r.add(static_cast<uint8_t>(0x20 + i)));
        r.pool.note_relay(id, daemon);
        ids.push_back(id);
    }
    const auto [sel, fees] = r.pool.get_sorted_txs_with_fees(ltc::coin::TemplateBuilder::MAX_BLOCK_WEIGHT);
    EXPECT_EQ(sel.size(), ids.size()) << "every tx of the daemon's pool is eligible";
    EXPECT_EQ(r.pool.reject_stats_json()["relay_ineligible_skipped"].get<uint64_t>(), 0u);
}

TEST(MempoolRelayQuorum, OnePeerTwoInOneSlash16TwoDistinct)
{
    Rig r;
    const auto one = txid_of(r.add(0x05));
    const auto same = txid_of(r.add(0x06));
    const auto two = txid_of(r.add(0x07));
    r.pool.note_relay(one, "1.2.3.4:9333");
    r.pool.note_relay(same, "1.2.3.4:9333");
    r.pool.note_relay(same, "1.2.99.4:9333");
    r.pool.note_relay(two, "1.2.3.4:9333");
    r.pool.note_relay(two, "1.3.3.4:9333");
    EXPECT_FALSE(selected(r.pool, one));
    EXPECT_FALSE(selected(r.pool, same)) << "one /16";
    EXPECT_TRUE(selected(r.pool, two));
}

TEST(MempoolRelayQuorum, AChildOfAnIneligibleParentWaitsWithIt)
{
    Rig r;
    const auto parent = r.add(0x08);
    const auto pid = txid_of(parent);
    auto child = spend(pid, 0, parent.vout[0].value - 100000, 0x09);
    ASSERT_FALSE(r.pool.admit(child, &r.view).has_value());
    const auto cid = txid_of(child);
    r.pool.note_relay(pid, "1.2.3.4:9333");                       // parent: one peer
    r.pool.note_relay(cid, "1.2.3.4:9333");
    r.pool.note_relay(cid, "1.3.3.4:9333");                       // child: eligible itself
    EXPECT_FALSE(selected(r.pool, pid));
    EXPECT_FALSE(selected(r.pool, cid)) << "a child without its parent";
    r.pool.note_relay(pid, "1.3.3.4:9333");
    EXPECT_TRUE(selected(r.pool, pid));
    EXPECT_TRUE(selected(r.pool, cid));
}

// forget() on every removal path: the quorum holds no record of a tx the pool
// no longer has.
TEST(MempoolRelayQuorum, QuorumRecordsFollowThePool)
{
    Rig r;
    const auto a = r.add(0x0a);
    const auto b = r.add(0x0b);
    const auto c = r.add(0x0c);
    for (const auto* tx : {&a, &b, &c}) {
        r.pool.note_relay(txid_of(*tx), "1.2.3.4:9333");
        r.pool.note_relay(txid_of(*tx), "1.3.3.4:9333");
    }
    ASSERT_EQ(r.pool.relay_quorum().size(), 3u);

    r.pool.remove_tx(txid_of(a));                                   // explicit removal
    EXPECT_EQ(r.pool.relay_quorum().size(), 2u);

    BlockType blk;                                                   // b confirms
    blk.m_txs.push_back(coinbase(TIP + 1, 0x7f));
    blk.m_txs.push_back(b);
    r.pool.remove_for_block(blk);
    EXPECT_EQ(r.pool.relay_quorum().size(), 1u);

    BlockType blk2;                                                  // c's input spent by another tx: conflict
    blk2.m_txs.push_back(coinbase(TIP + 2, 0x7e));
    blk2.m_txs.push_back(spend(c.vin[0].prevout.hash, c.vin[0].prevout.index, 1000, 0x7d));
    r.pool.remove_for_block(blk2);
    EXPECT_EQ(r.pool.relay_quorum().size(), 0u);
    EXPECT_EQ(r.pool.size(), 0u);
}

// Off (the default): selection is unchanged for a pool fed directly.
TEST(MempoolRelayQuorum, OffByDefault)
{
    core::coin::UTXOViewCache view(nullptr);
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_utxo(&view);
    pool.set_tip_height(TIP);
    EXPECT_FALSE(pool.relay_quorum_enabled());
    const Outpoint op(tag_hash(0x61, 1), 0);
    view.add_coin(op, coin_of(100000000, TIP - 200, false, 1));
    auto tx = spend(op.txid, op.index, 99900000, 1);
    ASSERT_FALSE(pool.admit(tx, &view).has_value());
    EXPECT_TRUE(selected(pool, txid_of(tx)));
}

// The coin driver keeps the tx hashes it asked for: a `tx` nobody asked for
// is dropped; an asked one is taken once; unanswered requests expire.
TEST(MempoolRelayQuorum, RequestedTxsTakeOnceExpireAndBound)
{
    ltc::coin::RequestedTxs r;
    const auto t0 = ltc::coin::RequestedTxs::Clock::now();
    const auto a = tag_hash(0x90, 1), b = tag_hash(0x90, 2);
    EXPECT_FALSE(r.take(a, t0)) << "never asked for";
    r.add(a, t0);
    EXPECT_TRUE(r.take(a, t0 + std::chrono::seconds(1)));
    EXPECT_FALSE(r.take(a, t0 + std::chrono::seconds(2))) << "taken once";
    r.add(b, t0);
    EXPECT_FALSE(r.take(b, t0 + ltc::coin::RequestedTxs::kExpiry)) << "expired";
    EXPECT_EQ(r.size(), 0u);
}

namespace {
std::string read_src(const std::string& rel)
{
    std::ifstream f(std::string(C2POOL_IMPL_DIR) + "/" + rel);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}
} // namespace

// The wiring, pinned at its source: the driver's tx handler takes the hash
// from its requested set before it delivers; both pools are gated and fed
// the relaying peer; the local daemon exists only when configured.
TEST(MempoolRelayQuorum, WiringPins)
{
    const auto p2p = read_src("ltc/coin/p2p_node.hpp");
    const auto h = p2p.find("ADD_P2P_HANDLER(tx)");
    ASSERT_NE(h, std::string::npos);
    const auto body = p2p.substr(h, p2p.find("ADD_P2P_HANDLER(block)", h) - h);
    const auto take = body.find("m_requested_txs.take(");
    const auto deliver = body.find("new_tx.happened(");
    ASSERT_NE(take, std::string::npos) << "the tx handler delivers what nobody asked for";
    ASSERT_NE(deliver, std::string::npos);
    EXPECT_LT(take, deliver);

    const auto main = read_src("../c2pool/main_ltc.cpp");
    EXPECT_NE(main.find("embedded_pool->enable_relay_quorum(true);"), std::string::npos);
    EXPECT_NE(main.find("doge_pool->enable_relay_quorum(true);"), std::string::npos);
    size_t notes = 0;
    for (size_t at = main.find("pool->note_relay(ltc::coin::compute_txid(mtx), peer_key);");
         at != std::string::npos;
         at = main.find("pool->note_relay(ltc::coin::compute_txid(mtx), peer_key);", at + 1))
        ++notes;
    EXPECT_EQ(notes, 2u) << "LTC and DOGE relayed txs are noted";
    const auto target = main.find("c2pool::ltc_doge::local_daemon_target(");
    const auto fill = main.find("if (coind_p2p_port == -1)", target);
    ASSERT_NE(target, std::string::npos);
    EXPECT_LT(target, fill) << "the daemon is decided before the port default fills in";
    EXPECT_NE(main.find("bool has_local_daemon = ltc_daemon_target.has_value();"), std::string::npos);
}
