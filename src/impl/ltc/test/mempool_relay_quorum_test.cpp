// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Relay eligibility at template selection (ltc::coin::Mempool with
// enable_relay_quorum, over core::coin::TxAnnounceQuorum; rides share_test).
// A relayed tx reaches a template only once its senders qualify: the
// protected peer (the node's own daemon of the chain, while handshaked), or
// peers in 2 distinct network groups. Keyed by wtxid: the stored copy is
// what must qualify. Admission is unchanged. (The txs here without witness
// data have wtxid == txid.)
//   - a tx one peer relayed never reaches the DOGE template or the LTC
//     selection; noted by a second group it does;
//   - the protected peer alone qualifies a tx; another single peer does not;
//   - 1 peer / 2 peers in one /16 / 2 peers in distinct /16s;
//   - a child of an ineligible parent waits with it;
//   - the quorum's records follow the pool on every removal path (confirm,
//     conflict, eviction, expiry, remove_tx), an orphan's when it is evicted
//     or a block takes it, a refused tx's (but a duplicate's and a parked
//     orphan's), every one on clear();
//   - a copy with other witness data stored first is never selected, however
//     many senders qualify the copy sent after it.
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"

#include <impl/ltc/coin/template_builder.hpp>
#include <impl/ltc/coin/relay_note.hpp>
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
    // A priced spend of a fresh coin (with witness data: its wtxid is not
    // its txid); admitted, nobody noted it yet.
    MutableTransaction add(uint8_t tag, int64_t fee = 100000, bool witness = false)
    {
        const Outpoint op(tag_hash(0x60, tag), 0);
        view.add_coin(op, coin_of(100000000, TIP - 200, false, tag));
        auto tx = spend(op.txid, op.index, 100000000 - fee, tag);
        if (witness)
            tx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));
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

// A record eligible before its tx enters the pool (the daemon's note comes
// first) is marked pooled when the tx is admitted: it is not among the
// eligible records the bound evicts first.
TEST(MempoolRelayQuorum, ARecordNotedBeforeAdmissionIsMarkedPooled)
{
    Rig r;
    const std::string daemon = "192.168.86.197:9333";
    r.pool.set_relay_protected(daemon);
    const Outpoint op(tag_hash(0x60, 0x40), 0);
    r.view.add_coin(op, coin_of(100000000, TIP - 200, false, 0x40));
    const auto tx = spend(op.txid, op.index, 99900000, 0x40);
    r.pool.note_relay(compute_wtxid(tx), daemon);
    ASSERT_TRUE(r.pool.relay_quorum().eligible(compute_wtxid(tx)));
    EXPECT_EQ(r.pool.relay_quorum().eligible_unpooled(), 1u) << "eligible, not in the pool yet";
    ASSERT_FALSE(r.pool.admit(tx, &r.view).has_value());
    EXPECT_EQ(r.pool.relay_quorum().eligible_unpooled(), 0u) << "admitted, still counted outside the pool";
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
    const auto a = r.add(0x0a, 100000, /*witness=*/true);
    const auto b = r.add(0x0b);
    const auto c = r.add(0x0c);
    ASSERT_NE(compute_wtxid(a), txid_of(a));
    for (const auto* tx : {&a, &b, &c}) {
        r.pool.note_relay(compute_wtxid(*tx), "1.2.3.4:9333");
        r.pool.note_relay(compute_wtxid(*tx), "1.3.3.4:9333");
    }
    ASSERT_EQ(r.pool.relay_quorum().size(), 3u);
    EXPECT_EQ(r.pool.relay_quorum().eligible_unpooled(), 0u) << "the pool holds all three";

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

namespace {

// A broadcaster as note_relayed_tx sees it: its live local daemon key.
struct LiveKey {
    std::optional<std::string> key;
    std::optional<std::string> live_local_daemon_key() const { return key; }
};

// What main_ltc's on_new_tx does with the copy `peer` sent: note it, then
// admit it (a later copy of a stored txid is a duplicate).
void deliver(Rig& r, const LiveKey& bc, const std::string& peer, const MutableTransaction& tx)
{
    ltc::coin::note_relayed_tx(r.pool, bc, peer, tx);
    (void)r.pool.admit(tx, &r.view);
}

} // namespace

// The stored copy is what must qualify (keyed by wtxid). A copy stored
// first is selected once 2 groups sent it. A copy of the same txid with
// other witness data, stored first, is never selected, though the copy sent
// after it comes from 2 /16s and from the handshaked daemon: those copies
// are refused as duplicates, and their notes qualify their own wtxid, not
// the stored one.
TEST(MempoolRelayQuorum, AnotherWitnessCopyStoredFirstIsNeverSelected)
{
    const std::string daemon = "192.168.86.197:9333";
    const LiveKey bc{daemon};
    auto segwit = [](Rig& r, uint8_t tag, std::vector<unsigned char> item) {
        const Outpoint op(tag_hash(0x62, tag), 0);
        r.view.add_coin(op, coin_of(100000000, TIP - 200, false, tag));
        auto tx = spend(op.txid, op.index, 99900000, tag);
        tx.vin[0].scriptWitness.stack.push_back(std::move(item));
        tx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(33, 0x02));
        return tx;
    };
    {
        Rig r;
        const auto sent = segwit(r, 1, std::vector<unsigned char>(72, 0x30));
        ASSERT_NE(compute_wtxid(sent), txid_of(sent));
        deliver(r, bc, "1.2.3.4:9333", sent);
        deliver(r, bc, "5.6.7.8:9333", sent);
        EXPECT_TRUE(selected(r.pool, txid_of(sent))) << "the copy stored and sent by 2 groups";
    }
    {
        Rig r;
        const auto sent = segwit(r, 2, std::vector<unsigned char>(72, 0x30));
        auto other = sent;
        other.vin[0].scriptWitness.stack[0] = std::vector<unsigned char>(72, 0x00);
        ASSERT_EQ(txid_of(other), txid_of(sent));
        ASSERT_NE(compute_wtxid(other), compute_wtxid(sent));
        deliver(r, bc, "9.9.9.9:9333", other);                        // stored first
        deliver(r, bc, "1.2.3.4:9333", sent);
        deliver(r, bc, "5.6.7.8:9333", sent);
        deliver(r, bc, daemon, sent);
        ASSERT_TRUE(r.pool.contains(txid_of(sent)));
        EXPECT_FALSE(selected(r.pool, txid_of(sent))) << "the stored copy is not the one that qualified";
        EXPECT_TRUE(r.pool.relay_quorum().eligible(compute_wtxid(sent)));
        EXPECT_EQ(r.pool.relay_quorum().eligible_unpooled(), 1u) << "its record: eligible, not the pool's copy";
        EXPECT_FALSE(r.pool.relay_quorum().eligible(compute_wtxid(other)));
    }
}

// A copy without its witness data (its wtxid is its txid) stored first is
// never selected: the full copy that 2 /16s and the handshaked daemon send
// after it is refused as a duplicate, and its notes qualify the full copy's
// wtxid, never the stored copy's.
TEST(MempoolRelayQuorum, ACopyWithoutItsWitnessStoredFirstIsNeverSelected)
{
    const std::string daemon = "192.168.86.197:9333";
    const LiveKey bc{daemon};
    Rig r;
    const Outpoint op(tag_hash(0x64, 1), 0);
    r.view.add_coin(op, coin_of(100000000, TIP - 200, false, 1));
    auto full = spend(op.txid, op.index, 99900000, 1);
    full.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));
    full.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(33, 0x02));
    auto bare = full;
    bare.vin[0].scriptWitness.stack.clear();
    ASSERT_FALSE(bare.HasWitness());
    ASSERT_EQ(compute_wtxid(bare), txid_of(bare));
    ASSERT_EQ(txid_of(bare), txid_of(full));
    ASSERT_NE(compute_wtxid(full), txid_of(full));
    deliver(r, bc, "9.9.9.9:9333", bare);                           // stored first
    deliver(r, bc, "1.2.3.4:9333", full);
    deliver(r, bc, "5.6.7.8:9333", full);
    deliver(r, bc, daemon, full);
    ASSERT_TRUE(r.pool.contains(txid_of(full)));
    EXPECT_EQ(r.pool.get_entry(txid_of(full))->wtxid, txid_of(full)) << "the stored copy is the one without witness";
    EXPECT_FALSE(selected(r.pool, txid_of(full))) << "the full copy's notes do not qualify the stored copy";
    EXPECT_TRUE(r.pool.relay_quorum().eligible(compute_wtxid(full)));
    EXPECT_FALSE(r.pool.relay_quorum().eligible(txid_of(full)));
}

// An orphan that leaves for good (evicted past the orphan bound, or taken by
// a block) takes its relay record with it; clear() takes every record.
TEST(MempoolRelayQuorum, OrphanDropsAndClearForgetRecords)
{
    TempDb t;
    core::coin::SyncState st;
    st.anchor_height = 0;                                          // a set built from genesis
    st.strict = 1;
    st.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(st));
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_utxo(t.cache.get());
    pool.set_tip_height(TIP);
    pool.enable_relay_quorum(true);
    std::vector<MutableTransaction> orphans;
    for (unsigned i = 0; i <= Mempool::MAX_ORPHANS; ++i) {         // one past the bound
        uint256 parent = tag_hash(0x63, static_cast<uint8_t>(i & 0xff));
        parent.data()[2] = static_cast<uint8_t>(i >> 8);
        auto tx = spend(parent, 0, 1000, static_cast<uint8_t>(i));
        tx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));   // wtxid != txid
        pool.note_relay(compute_wtxid(tx), "1.2.3.4:9333");
        pool.note_relay(compute_wtxid(tx), "1.3.3.4:9333");
        const auto rej = pool.admit(tx, t.cache.get());
        ASSERT_TRUE(rej.has_value());
        ASSERT_STREQ(Mempool::reject_code_name(rej->code), "missing_inputs");
        orphans.push_back(tx);
    }
    EXPECT_EQ(pool.orphan_count(), Mempool::MAX_ORPHANS);
    EXPECT_EQ(pool.relay_quorum().size(), Mempool::MAX_ORPHANS) << "the evicted orphan's record stayed";

    const MutableTransaction* parked = nullptr;
    for (const auto& o : orphans)
        if (pool.is_orphan(txid_of(o))) { parked = &o; break; }
    ASSERT_NE(parked, nullptr);
    BlockType blk;
    blk.m_txs.push_back(coinbase(TIP + 1, 0x7c));
    blk.m_txs.push_back(*parked);
    pool.remove_for_block(blk);
    EXPECT_EQ(pool.orphan_count(), Mempool::MAX_ORPHANS - 1);
    EXPECT_EQ(pool.relay_quorum().size(), Mempool::MAX_ORPHANS - 1) << "the confirmed orphan's record stayed";

    pool.clear();
    EXPECT_EQ(pool.relay_quorum().size(), 0u);
}

// A refused tx keeps no relay record (two groups noted it: an eligible
// record without a pool entry), but for a duplicate and a parked orphan; an
// orphan refused when promoted loses its record too.
TEST(MempoolRelayQuorum, ARefusedTxKeepsNoRelayRecord)
{
    TempDb t;
    core::coin::SyncState st;
    st.anchor_height = 0;                                          // a set built from genesis
    st.strict = 1;
    st.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(st));
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_utxo(t.cache.get());
    pool.set_tip_height(TIP);
    pool.enable_relay_quorum(true);
    auto noted = [&](const MutableTransaction& tx) {
        pool.note_relay(compute_wtxid(tx), "1.2.3.4:9333");
        pool.note_relay(compute_wtxid(tx), "1.3.3.4:9333");
        return pool.admit(tx, t.cache.get());
    };
    auto has_record = [&](const MutableTransaction& tx) {
        return pool.relay_quorum().eligible(compute_wtxid(tx));
    };
    const Outpoint a(tag_hash(0x64, 1), 0);
    t.cache->add_coin(a, coin_of(100000000, TIP - 200, false, 1));

    auto over = spend(a.txid, a.index, 200000000, 1);              // outputs above inputs
    ASSERT_TRUE(noted(over).has_value());
    EXPECT_FALSE(has_record(over)) << "inputs_invalid kept its record";

    const auto ok = spend(a.txid, a.index, 99000000, 2);
    ASSERT_FALSE(noted(ok).has_value());
    EXPECT_TRUE(has_record(ok));
    const auto dup = noted(ok);
    ASSERT_TRUE(dup.has_value());
    EXPECT_STREQ(Mempool::reject_code_name(dup->code), "duplicate");
    EXPECT_TRUE(has_record(ok)) << "a duplicate's notes qualify the stored copy";

    // An orphan keeps its record while it waits; refused when promoted (not
    // final in the next block by then), it loses it; promoted into the pool,
    // its record is marked pooled.
    auto parent = spend(tag_hash(0x64, 2), 0, 99000000, 3);
    TxOut second;
    second.value = 500000;
    second.scriptPubKey.m_data = {0x51};
    parent.vout.push_back(second);
    t.cache->add_coin(Outpoint(tag_hash(0x64, 2), 0), coin_of(100000000, TIP - 200, false, 3));
    const auto child_ok = spend(txid_of(parent), 1, 400000, 5);
    ASSERT_STREQ(Mempool::reject_code_name(noted(child_ok)->code), "missing_inputs");
    auto child = spend(txid_of(parent), 0, 98000000, 4);
    child.locktime = TIP + 5;
    child.vin[0].sequence = 0xfffffffe;
    const auto parked = noted(child);
    ASSERT_TRUE(parked.has_value());
    ASSERT_STREQ(Mempool::reject_code_name(parked->code), "missing_inputs");
    EXPECT_TRUE(has_record(child)) << "a parked orphan lost its record";
    pool.set_lock_time_cutoff(TIP + 1, 1'600'000'000);
    ASSERT_FALSE(pool.admit(parent, t.cache.get()).has_value());   // promotes the child: not final
    EXPECT_FALSE(pool.contains(txid_of(child)));
    EXPECT_FALSE(pool.is_orphan(txid_of(child)));
    EXPECT_FALSE(has_record(child)) << "the refused promotion kept its record";
    EXPECT_TRUE(pool.contains(txid_of(child_ok)));
    EXPECT_TRUE(has_record(child_ok));
    EXPECT_EQ(pool.relay_quorum().eligible_unpooled(), 0u) << "the promoted orphan's record is not marked pooled";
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

    // Past the bound the oldest request goes.
    ltc::coin::RequestedTxs big;
    auto nth = [](size_t i) {
        uint256 h;
        h.data()[0] = 0x91;
        h.data()[1] = static_cast<uint8_t>(i);
        h.data()[2] = static_cast<uint8_t>(i >> 8);
        h.data()[3] = static_cast<uint8_t>(i >> 16);
        return h;
    };
    for (size_t i = 0; i <= ltc::coin::RequestedTxs::kMaxEntries; ++i)
        big.add(nth(i), t0 + std::chrono::microseconds(i));
    EXPECT_EQ(big.size(), ltc::coin::RequestedTxs::kMaxEntries);
    EXPECT_FALSE(big.take(nth(0), t0 + std::chrono::seconds(60))) << "the oldest request stayed past the bound";
    EXPECT_TRUE(big.take(nth(1), t0 + std::chrono::seconds(60)));
    EXPECT_TRUE(big.take(nth(ltc::coin::RequestedTxs::kMaxEntries), t0 + std::chrono::seconds(60)));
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
    for (size_t at = main.find("ltc::coin::note_relayed_tx(*pool, *bc, peer_key, mtx);");
         at != std::string::npos;
         at = main.find("ltc::coin::note_relayed_tx(*pool, *bc, peer_key, mtx);", at + 1))
        ++notes;
    EXPECT_EQ(notes, 2u) << "LTC and DOGE relayed txs are noted";
    EXPECT_EQ(main.find("note_relay(ltc::coin::compute_txid"), std::string::npos) << "a note keyed by txid";
    EXPECT_NE(main.find("c2pool::ltc_doge::merged_daemon_target("), std::string::npos)
        << "the merged chain's daemon is not decided by merged_daemon_target";
    EXPECT_NE(main.find("cfg.p2p_address = target ? target->first : std::string();"), std::string::npos)
        << "the merged chain's daemon is not merged_daemon_target's";
    {
        std::istringstream lines(main);
        std::string line;
        while (std::getline(lines, line))
            if (line.find("cfg.p2p_address =") != std::string::npos)
                EXPECT_EQ(line.find("rpc_host"), std::string::npos) << "a daemon address from the RPC host: " << line;
    }
    const auto target = main.find("c2pool::ltc_doge::local_daemon_target(");
    const auto fill = main.find("if (coind_p2p_port == -1)", target);
    ASSERT_NE(target, std::string::npos);
    EXPECT_LT(target, fill) << "the daemon is decided before the port default fills in";
    EXPECT_NE(main.find("bool has_local_daemon = ltc_daemon_target.has_value();"), std::string::npos);
}
