// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Relay eligibility in the BTC mempool (btc::coin::Mempool with
// enable_relay_quorum, over core::coin::TxAnnounceQuorum). A relayed tx
// reaches a template only once its senders qualify: the protected peer (the
// configured local daemon), or peers in 2 distinct network groups, every
// non-routable peer one group (btc::coin::relay_quorum_key). Keyed by the
// stored copy's wtxid. Admission is unchanged.
//   - a tx one peer relayed reaches no template path (the fee-aware
//     selection, the FIFO selection, TemplateBuilder); a second group does;
//   - the protected peer alone qualifies a tx (a daemon's whole mempool at
//     once); another single peer does not;
//   - 1 peer / 2 in one /16 / 2 non-routable peers / 2 distinct /16s;
//   - another witness copy qualified never selects the stored one;
//   - a child of an ineligible parent waits with it on both selections;
//   - the records follow the pool (remove_tx, a block's confirm and
//     conflict, clear) and a record noted first is marked pooled;
//   - with the quorum off every priced tx is selected as before;
//   - what main_btc notes (relay_notes.hpp): a delivered copy under its
//     wtxid, a daemon's copy under the daemon's key;
//   - a pooled tx turning eligible bumps the epoch: a cached work template
//     picks it up;
//   - the pool holds at most max_txs txs (the quorum's record bound).
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/basic_coin_peer_pool.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/relay_notes.hpp>
#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace {

using btc::coin::Mempool;
using btc::coin::MutableTransaction;
using btc::coin::TxIn;
using btc::coin::TxOut;
using btc::coin::compute_txid;
using btc::coin::relay_wtxid_of;

uint256 tag_hash(uint8_t tag)
{
    uint256 h;
    h.data()[0] = 0x60;
    h.data()[1] = tag;
    h.data()[31] = 0x71;
    return h;
}

MutableTransaction spend(const uint256& prev, uint32_t index, int64_t value, uint8_t tag)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    TxIn in;
    in.prevout.hash  = prev;
    in.prevout.index = index;
    in.sequence      = 0xffffffff;
    tx.vin.push_back(in);
    TxOut out;
    out.value = value;
    out.scriptPubKey.m_data.assign(22, tag);
    tx.vout.push_back(out);
    return tx;
}

// A pool with a view holding one spendable coin per tag, the quorum on.
struct Rig {
    core::coin::UTXOViewCache view{nullptr};
    Mempool pool;
    explicit Rig(bool quorum = true)
    {
        pool.set_utxo(&view);
        pool.enable_relay_quorum(quorum);
    }
    // A priced spend of a fresh coin (with witness data, its wtxid is not
    // its txid); admitted, nobody noted it yet.
    MutableTransaction add(uint8_t tag, int64_t fee = 100000, bool witness = false)
    {
        core::coin::Coin c;
        c.value  = 100000000;
        c.height = 1;
        c.scriptPubKey.m_data.assign(22, 0x51);
        view.add_coin(core::coin::Outpoint(tag_hash(tag), 0), c);
        auto tx = spend(tag_hash(tag), 0, 100000000 - fee, tag);
        if (witness)
            tx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));
        EXPECT_TRUE(pool.add_tx(tx, &view));
        return tx;
    }
};

bool selected(const Mempool& pool, const uint256& txid)
{
    const auto [sel, fees] = pool.get_sorted_txs_with_fees(4'000'000);
    for (const auto& s : sel)
        if (compute_txid(s.tx) == txid)
            return true;
    return false;
}

bool fifo_selected(const Mempool& pool, const uint256& txid)
{
    for (const auto& tx : pool.get_sorted_txs(4'000'000))
        if (compute_txid(tx) == txid)
            return true;
    return false;
}

bool in_template(const Mempool& pool, const uint256& txid)
{
    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());
    EXPECT_TRUE(chain.init());
    const auto wd = btc::coin::TemplateBuilder::build_template(chain, pool);
    EXPECT_TRUE(wd.has_value());
    for (const auto& e : wd->m_data.at("transactions"))
        if (e.value("txid", std::string()) == txid.GetHex())
            return true;
    return false;
}

}  // namespace

// The required case: a tx one peer relayed reaches no template path; a second
// network group makes it eligible on all of them.
TEST(BtcRelayQuorum, ATxOnePeerRelayedNeverReachesATemplate)
{
    Rig r;
    const auto tx = r.add(0x01, /*fee=*/90000000);   // a huge fee: it would sort first
    const auto id = compute_txid(tx);
    r.pool.note_relay(relay_wtxid_of(tx), "1.2.3.4:8333");
    EXPECT_FALSE(selected(r.pool, id));
    EXPECT_FALSE(fifo_selected(r.pool, id));
    EXPECT_FALSE(in_template(r.pool, id));
    EXPECT_GE(r.pool.relay_ineligible_skipped(), 1u);
    r.pool.note_relay(relay_wtxid_of(tx), "5.6.7.8:8333");
    EXPECT_TRUE(selected(r.pool, id));
    EXPECT_TRUE(fifo_selected(r.pool, id));
    EXPECT_TRUE(in_template(r.pool, id));
}

TEST(BtcRelayQuorum, TheProtectedPeerAloneQualifies)
{
    Rig r;
    const std::string daemon = "127.0.0.1:8333";
    r.pool.set_relay_protected(daemon);
    const auto a = r.add(0x03);
    const auto b = r.add(0x04);
    r.pool.note_relay(relay_wtxid_of(a), btc::coin::relay_quorum_key(daemon, daemon));
    r.pool.note_relay(relay_wtxid_of(b), btc::coin::relay_quorum_key("44.1.0.7:8333", daemon));
    EXPECT_TRUE(selected(r.pool, compute_txid(a))) << "the configured daemon";
    EXPECT_FALSE(selected(r.pool, compute_txid(b))) << "another single peer";
}

// The daemon's whole mempool (BIP35: invs then txs, all from it) is eligible
// at once: the daemon path loses no fees.
TEST(BtcRelayQuorum, ADaemonMempoolSyncIsAllEligible)
{
    Rig r;
    const std::string daemon = "127.0.0.1:8333";
    r.pool.set_relay_protected(daemon);
    for (uint8_t i = 0; i < 20; ++i)
        r.pool.note_relay(relay_wtxid_of(r.add(static_cast<uint8_t>(0x20 + i))), daemon);
    const auto [sel, fees] = r.pool.get_sorted_txs_with_fees(4'000'000);
    EXPECT_EQ(sel.size(), 20u);
    EXPECT_EQ(r.pool.relay_ineligible_skipped(), 0u);
}

// One peer, two in one /16, two non-routable peers (one group, whatever
// their ports), two distinct /16s.
TEST(BtcRelayQuorum, OnePeerOneSlash16NonRoutableAndTwoGroups)
{
    Rig r;
    const auto one   = r.add(0x05);
    const auto same  = r.add(0x06);
    const auto local = r.add(0x07);
    const auto two   = r.add(0x08);
    auto note = [&](const MutableTransaction& tx, const std::string& key) {
        r.pool.note_relay(relay_wtxid_of(tx), btc::coin::relay_quorum_key(key, std::nullopt));
    };
    note(one, "1.2.3.4:8333");
    note(same, "1.2.3.4:8333");
    note(same, "1.2.99.4:8333");
    note(local, "127.0.0.1:18444");
    note(local, "127.0.0.1:18445");
    note(local, "192.168.1.7:8333");
    note(local, "10.0.0.9:8333");
    note(two, "1.2.3.4:8333");
    note(two, "1.3.3.4:8333");
    EXPECT_FALSE(selected(r.pool, compute_txid(one)));
    EXPECT_FALSE(selected(r.pool, compute_txid(same))) << "one /16";
    EXPECT_FALSE(selected(r.pool, compute_txid(local))) << "every non-routable peer is one group";
    EXPECT_TRUE(selected(r.pool, compute_txid(two)));
    note(local, "44.1.0.7:8333");
    EXPECT_TRUE(selected(r.pool, compute_txid(local))) << "non-routable and a routable /16: two groups";
}

TEST(BtcRelayQuorum, TheQuorumKeyFoldsNonRoutablePeers)
{
    using btc::coin::kRelayNonRoutableKey;
    using btc::coin::relay_quorum_key;
    EXPECT_EQ(relay_quorum_key("127.0.0.1:18444", std::nullopt), kRelayNonRoutableKey);
    EXPECT_EQ(relay_quorum_key("192.168.1.2:8333", std::nullopt), kRelayNonRoutableKey);
    EXPECT_EQ(relay_quorum_key("100.64.0.1:8333", std::nullopt), kRelayNonRoutableKey);
    EXPECT_EQ(relay_quorum_key("fd00::1:8333", std::nullopt), kRelayNonRoutableKey);
    EXPECT_EQ(relay_quorum_key("[::1]:8333", std::nullopt), kRelayNonRoutableKey);
    EXPECT_EQ(relay_quorum_key("44.1.0.7:8333", std::nullopt), "44.1.0.7:8333");
    EXPECT_EQ(relay_quorum_key("2a01:4f8::1:8333", std::nullopt), "2a01:4f8::1:8333");
    // An IPv6 address that carries an IPv4 one: routable by the IPv4's class.
    EXPECT_EQ(relay_quorum_key("::ffff:44.1.0.7:8333", std::nullopt), "::ffff:44.1.0.7:8333");
    EXPECT_EQ(relay_quorum_key("::ffff:192.168.1.1:8333", std::nullopt), kRelayNonRoutableKey);
    EXPECT_EQ(relay_quorum_key("64:ff9b::102:304:8333", std::nullopt), "64:ff9b::102:304:8333");
    EXPECT_EQ(relay_quorum_key("2002:102:304::1:8333", std::nullopt), "2002:102:304::1:8333");
    // The protected daemon keeps its own key, non-routable or not.
    EXPECT_EQ(relay_quorum_key("127.0.0.1:8333", std::string("127.0.0.1:8333")), "127.0.0.1:8333");
    EXPECT_EQ(relay_quorum_key("127.0.0.1:8334", std::string("127.0.0.1:8333")), kRelayNonRoutableKey);
}

// The stored copy is what must qualify: another witness copy of the same tx,
// qualified by any number of groups, never selects it.
TEST(BtcRelayQuorum, AnotherWitnessCopyNeverQualifiesTheStoredOne)
{
    Rig r;
    const auto stored = r.add(0x0b, 100000, /*witness=*/true);
    auto other = stored;
    other.vin[0].scriptWitness.stack[0].assign(73, 0x31);
    ASSERT_EQ(compute_txid(other), compute_txid(stored));
    ASSERT_NE(relay_wtxid_of(other), relay_wtxid_of(stored));
    r.pool.note_relay(relay_wtxid_of(other), "1.2.3.4:8333");
    r.pool.note_relay(relay_wtxid_of(other), "1.3.3.4:8333");
    r.pool.note_relay(relay_wtxid_of(other), "1.4.3.4:8333");
    EXPECT_FALSE(selected(r.pool, compute_txid(stored)));
    r.pool.note_relay(relay_wtxid_of(stored), "1.2.3.4:8333");
    r.pool.note_relay(relay_wtxid_of(stored), "1.3.3.4:8333");
    EXPECT_TRUE(selected(r.pool, compute_txid(stored)));
}

TEST(BtcRelayQuorum, AChildOfAnIneligibleParentWaitsWithIt)
{
    Rig r;
    const auto parent = r.add(0x0c);
    const auto pid = compute_txid(parent);
    const auto child = spend(pid, 0, parent.vout[0].value - 100000, 0x0d);
    ASSERT_TRUE(r.pool.add_tx(child, &r.view));
    const auto cid = compute_txid(child);
    r.pool.note_relay(relay_wtxid_of(parent), "1.2.3.4:8333");   // parent: one peer
    r.pool.note_relay(relay_wtxid_of(child), "1.2.3.4:8333");
    r.pool.note_relay(relay_wtxid_of(child), "1.3.3.4:8333");    // child: eligible itself
    EXPECT_FALSE(selected(r.pool, pid));
    EXPECT_FALSE(selected(r.pool, cid)) << "a child without its parent";
    EXPECT_FALSE(fifo_selected(r.pool, cid)) << "FIFO: a child without its parent";
    r.pool.note_relay(relay_wtxid_of(parent), "1.3.3.4:8333");
    EXPECT_TRUE(selected(r.pool, pid));
    EXPECT_TRUE(selected(r.pool, cid));
    EXPECT_TRUE(fifo_selected(r.pool, cid));
}

// The quorum holds no record of a tx the pool no longer has.
TEST(BtcRelayQuorum, QuorumRecordsFollowThePool)
{
    Rig r;
    const auto a = r.add(0x0e, 100000, /*witness=*/true);
    const auto b = r.add(0x0f);
    const auto c = r.add(0x10);
    for (const auto* tx : {&a, &b, &c}) {
        r.pool.note_relay(relay_wtxid_of(*tx), "1.2.3.4:8333");
        r.pool.note_relay(relay_wtxid_of(*tx), "1.3.3.4:8333");
    }
    ASSERT_EQ(r.pool.relay_quorum().size(), 3u);
    EXPECT_EQ(r.pool.relay_quorum().eligible_unpooled(), 0u) << "the pool holds all three";

    r.pool.remove_tx(compute_txid(a));   // explicit removal
    EXPECT_EQ(r.pool.relay_quorum().size(), 2u);

    btc::coin::BlockType blk;            // b confirms
    blk.m_txs.push_back(b);
    r.pool.remove_for_block(blk);
    EXPECT_EQ(r.pool.relay_quorum().size(), 1u);

    btc::coin::BlockType blk2;           // c's input spent by another tx: a conflict
    blk2.m_txs.push_back(spend(c.vin[0].prevout.hash, c.vin[0].prevout.index, 1000, 0x7d));
    r.pool.remove_for_block(blk2);
    EXPECT_EQ(r.pool.relay_quorum().size(), 0u);
    EXPECT_EQ(r.pool.size(), 0u);

    const auto d = r.add(0x11);
    r.pool.note_relay(relay_wtxid_of(d), "1.2.3.4:8333");
    ASSERT_EQ(r.pool.relay_quorum().size(), 1u);
    r.pool.clear();
    EXPECT_EQ(r.pool.relay_quorum().size(), 0u);
}

// A record that qualified before its tx entered the pool (the daemon's note
// came first) is marked pooled on admission.
TEST(BtcRelayQuorum, ARecordNotedBeforeAdmissionIsMarkedPooled)
{
    Rig r;
    const std::string daemon = "127.0.0.1:8333";
    r.pool.set_relay_protected(daemon);
    core::coin::Coin coin;
    coin.value  = 100000000;
    coin.height = 1;
    coin.scriptPubKey.m_data.assign(22, 0x51);
    r.view.add_coin(core::coin::Outpoint(tag_hash(0x40), 0), coin);
    const auto tx = spend(tag_hash(0x40), 0, 99900000, 0x40);
    r.pool.note_relay(relay_wtxid_of(tx), daemon);
    ASSERT_TRUE(r.pool.relay_quorum().eligible(relay_wtxid_of(tx)));
    EXPECT_EQ(r.pool.relay_quorum().eligible_unpooled(), 1u);
    ASSERT_TRUE(r.pool.add_tx(tx, &r.view));
    EXPECT_EQ(r.pool.relay_quorum().eligible_unpooled(), 0u);
}

// With the quorum off (the default) every priced tx is selected as before.
TEST(BtcRelayQuorum, OffSelectsAsBefore)
{
    Rig r(/*quorum=*/false);
    const auto tx = r.add(0x12);
    EXPECT_FALSE(r.pool.relay_quorum_enabled());
    EXPECT_TRUE(selected(r.pool, compute_txid(tx)));
    EXPECT_TRUE(fifo_selected(r.pool, compute_txid(tx)));
    EXPECT_EQ(r.pool.relay_ineligible_skipped(), 0u);
}

// What main_btc notes: a delivered copy under its own wtxid (never its
// txid), by the deliverer's quorum key; a daemon's copy under the daemon's
// key (protected); nothing for a daemon-less node's new_tx.
TEST(BtcRelayQuorum, MainsNotesAreTheCopysWtxid)
{
    Rig r;
    const auto tx = r.add(0x13, 100000, /*witness=*/true);
    ASSERT_NE(compute_txid(tx), relay_wtxid_of(tx));
    btc::coin::note_relay_delivery(r.pool, "1.2.3.4:8333", tx, std::nullopt);
    btc::coin::note_relay_delivery(r.pool, "1.3.3.4:8333", tx, std::nullopt);
    EXPECT_EQ(r.pool.relay_quorum().group_count(compute_txid(tx)), 0u) << "never under the txid";
    EXPECT_TRUE(selected(r.pool, compute_txid(tx)));

    Rig d;
    const std::string daemon = "127.0.0.1:8333";
    d.pool.set_relay_protected(daemon);
    const auto a = d.add(0x14, 100000, /*witness=*/true);
    const auto b = d.add(0x15);
    btc::coin::note_daemon_tx(d.pool, a, daemon);
    btc::coin::note_daemon_tx(d.pool, b, std::nullopt);
    EXPECT_TRUE(selected(d.pool, compute_txid(a)));
    EXPECT_FALSE(selected(d.pool, compute_txid(b)));
    EXPECT_EQ(d.pool.relay_quorum().size(), 1u);

    btc::coin::note_relay_announcement(d.pool, relay_wtxid_of(b), "127.0.0.1:18444", daemon);
    btc::coin::note_relay_announcement(d.pool, relay_wtxid_of(b), "192.168.1.9:8333", daemon);
    EXPECT_FALSE(selected(d.pool, compute_txid(b))) << "two non-routable peers: one group";
}

// A pooled tx that turns eligible bumps the epoch, so the work source's
// cached template (keyed on it) is built again and carries the tx.
TEST(BtcRelayQuorum, ACachedTemplatePicksUpATxThatTurnedEligible)
{
    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());
    ASSERT_TRUE(chain.init());
    Rig r;
    const auto tx = r.add(0x16);
    const auto id = compute_txid(tx);
    btc::stratum::BTCWorkSource ws(chain, r.pool, /*is_testnet=*/true,
                                   [](const std::vector<unsigned char>&, uint32_t) { return true; });
    auto has = [&](const nlohmann::json& t) {
        for (const auto& e : t.at("transactions"))
            if (e.value("txid", std::string()) == id.GetHex())
                return true;
        return false;
    };
    r.pool.note_relay(relay_wtxid_of(tx), "1.2.3.4:8333");
    const uint64_t e0 = r.pool.epoch();
    EXPECT_FALSE(has(ws.get_current_work_template()));
    EXPECT_EQ(r.pool.epoch(), e0) << "still not eligible: nothing changed";
    r.pool.note_relay(relay_wtxid_of(tx), "1.3.3.4:8333");
    EXPECT_GT(r.pool.epoch(), e0);
    EXPECT_TRUE(has(ws.get_current_work_template()));
}

// The pool holds at most max_txs txs (by default the quorum's record bound):
// past it the oldest goes.
TEST(BtcRelayQuorum, ThePoolHoldsAtMostTheQuorumsBound)
{
    Rig r;
    EXPECT_EQ(r.pool.max_txs(), core::coin::TxAnnounceQuorum::Config{}.max_entries);
    r.pool.set_max_txs(3);
    std::vector<uint256> ids;
    for (uint8_t i = 0; i < 4; ++i)
        ids.push_back(compute_txid(r.add(static_cast<uint8_t>(0x30 + i))));
    EXPECT_EQ(r.pool.size(), 3u);
    EXPECT_FALSE(r.pool.contains(ids[0])) << "the oldest went";
    EXPECT_TRUE(r.pool.contains(ids[3]));
}
