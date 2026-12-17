// SPDX-License-Identifier: AGPL-3.0-or-later
// Relayed transaction admission KAT (rides bch_embedded_block_broadcast_test;
// main() calls run_relay_admission_checks()):
//   - relay_refusal: BCHN's consensus and policy rules, each at its bound;
//   - the fee floor: at admission when priced, and once a relayed tx is
//     priced later; a tx not relayed keeps its place;
//   - the refusal cache: a refused txid is not wanted and not taken again
//     until the next tip; at most kMaxRefusedTxids, the oldest dropped;
//   - the relay quorum: one network group is not eligible, two are; the
//     protected key is; every non-routable peer is one group; off, every
//     priced tx is selected; a removed tx's record goes;
//   - the admission queue: per-peer and total caps by count and bytes, the
//     drops counted, round-robin pop;
//   - a txid announcement is noted for a coin whose txid covers every byte
//     (BCH) only; the BTC, DGB and BIP110 pool coins declare no such trait.
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <core/coin/utxo_view_cache.hpp>
#include <core/uint256.hpp>

#include "../coin/block.hpp"
#include "../coin/coin_peer_pool.hpp"
#include "../coin/mempool.hpp"
#include "../coin/transaction.hpp"
#include "../coin/tx_admission.hpp"
#include "../coin/tx_admission_queue.hpp"

namespace {

using bch::coin::MutableTransaction;
using bch::coin::RelayAdmit;

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ relay_admission_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

void run_case(const char* name, void (*fn)())
{
    const int before = failures;
    fn();
    std::cout << (failures == before ? "  PASS  " : "  FAIL  ") << name << "\n";
}

uint256 coin_hash(uint32_t i)
{
    std::ostringstream o;
    o << std::hex << std::setw(8) << std::setfill('0') << i;
    return uint256S("ab" + std::string(54, '0') + o.str());
}

// A one-input one-output tx: scriptSig `sig`, a scriptPubKey of `spk` bytes.
MutableTransaction make_tx(const uint256& prev, uint32_t index, int64_t value,
                           std::vector<unsigned char> sig = {0x04, 1, 2, 3, 4}, size_t spk = 25)
{
    MutableTransaction tx;
    tx.version = 2;
    tx.locktime = 0;
    bch::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = index;
    in.sequence = 0xffffffff;
    in.scriptSig.m_data = std::move(sig);
    tx.vin.push_back(in);
    bch::coin::TxOut out;
    out.value = value;
    out.scriptPubKey.m_data.assign(spk, 0x51);
    tx.vout.push_back(out);
    return tx;
}

uint32_t bytes_of(const MutableTransaction& tx) { return bch::coin::compute_tx_byte_size(tx); }

// A tx of exactly `target` serialized bytes (the scriptPubKey sized to fit).
MutableTransaction tx_of_size(uint32_t target)
{
    int64_t spk = target > 100 ? int64_t(target) - 100 : 0;
    for (int i = 0; i < 8; ++i) {
        auto tx = make_tx(coin_hash(7), 0, 1000, {0x04, 1, 2, 3, 4}, size_t(spk));
        const int64_t n = bytes_of(tx);
        if (n == target)
            return tx;
        spk += int64_t(target) - n;
    }
    CHECK(!"tx_of_size: no fit");
    return make_tx(coin_hash(7), 0, 1000);
}

std::string refusal(const MutableTransaction& tx)
{
    const char* r = bch::coin::relay_refusal(tx, bytes_of(tx));
    return r ? r : "";
}

std::vector<unsigned char> pushdata2(size_t n)
{
    std::vector<unsigned char> s{0x4d, static_cast<unsigned char>(n & 0xff), static_cast<unsigned char>(n >> 8)};
    s.resize(3 + n, 0x07);
    return s;
}

// ─── relay_refusal ──────────────────────────────────────────────────────────

void SizeBoundsAreBchnsBounds()
{
    const auto at65 = make_tx(coin_hash(1), 0, 1000, {0x04, 1, 2, 3, 4}, 0);
    CHECK(bytes_of(at65) == 65);
    CHECK(refusal(at65).empty());
    const auto at64 = make_tx(coin_hash(1), 0, 1000, {0x03, 1, 2, 3}, 0);
    CHECK(bytes_of(at64) == 64);
    CHECK(refusal(at64) == "bad-txns-undersize");

    CHECK(refusal(tx_of_size(100'000)).empty());
    CHECK(refusal(tx_of_size(100'001)) == "tx-size");
    CHECK(refusal(tx_of_size(1'000'000)) == "tx-size");
    CHECK(refusal(tx_of_size(1'000'001)) == "bad-txns-oversize");
}

void VersionIsOneOrTwo()
{
    auto tx = make_tx(coin_hash(2), 0, 1000);
    for (int32_t v : {1, 2}) {
        tx.version = v;
        CHECK(refusal(tx).empty());
    }
    for (int32_t v : {0, 3, -1}) {
        tx.version = v;
        CHECK(refusal(tx) == "bad-txns-version");
    }
}

void ScriptSigIsPushOnlyAndBounded()
{
    CHECK(refusal(make_tx(coin_hash(3), 0, 1000, pushdata2(9'997))).empty());   // 10000 bytes
    CHECK(refusal(make_tx(coin_hash(3), 0, 1000, pushdata2(9'998))) == "scriptsig-size");
    // OP_16 and OP_RESERVED count as pushes; OP_DUP and OP_NOP do not.
    CHECK(refusal(make_tx(coin_hash(3), 0, 1000, {0x04, 1, 2, 3, 4, 0x60})).empty());
    CHECK(refusal(make_tx(coin_hash(3), 0, 1000, {0x04, 1, 2, 3, 4, 0x50})).empty());
    CHECK(refusal(make_tx(coin_hash(3), 0, 1000, {0x04, 1, 2, 3, 4, 0x76})) == "scriptsig-not-pushonly");
    CHECK(refusal(make_tx(coin_hash(3), 0, 1000, {0x04, 1, 2, 3, 4, 0x61})) == "scriptsig-not-pushonly");
    // An incomplete push.
    CHECK(refusal(make_tx(coin_hash(3), 0, 1000, {0x05, 1, 2, 3, 4})) == "scriptsig-not-pushonly");
    CHECK(refusal(make_tx(coin_hash(3), 0, 1000, {0x04, 1, 2, 3, 4, 0x4c})) == "scriptsig-not-pushonly");
    CHECK(bch::coin::script_push_only({0x4c, 0x02, 9, 9, 0x4e, 1, 0, 0, 0, 9}));
    CHECK(!bch::coin::script_push_only({0x4e, 2, 0, 0, 0, 9}));
}

void InputsAndOutputsFollowBchn()
{
    auto none_in = make_tx(coin_hash(4), 0, 1000);
    none_in.vin.clear();
    CHECK(refusal(none_in) == "bad-txns-vin-empty");
    auto none_out = make_tx(coin_hash(4), 0, 1000);
    none_out.vout.clear();
    CHECK(refusal(none_out) == "bad-txns-vout-empty");
    CHECK(refusal(make_tx(coin_hash(4), 0, -1)) == "bad-txns-vout-negative");
    CHECK(refusal(make_tx(coin_hash(4), 0, bch::coin::kMaxMoney)).empty());
    CHECK(refusal(make_tx(coin_hash(4), 0, bch::coin::kMaxMoney + 1)) == "bad-txns-vout-toolarge");
    auto two = make_tx(coin_hash(4), 0, bch::coin::kMaxMoney);
    two.vout.push_back(two.vout[0]);
    CHECK(refusal(two) == "bad-txns-txouttotal-toolarge");

    auto cb = make_tx(uint256(), 0xffffffffu, 1000);
    CHECK(refusal(cb) == "bad-tx-coinbase");
    auto null_in = make_tx(coin_hash(4), 0, 1000);
    null_in.vin.push_back(null_in.vin[0]);
    null_in.vin[1].prevout.hash = uint256();
    null_in.vin[1].prevout.index = 0xffffffffu;
    CHECK(refusal(null_in) == "bad-txns-prevout-null");
    auto dup = make_tx(coin_hash(4), 0, 1000);
    dup.vin.push_back(dup.vin[0]);
    CHECK(refusal(dup) == "bad-txns-inputs-duplicate");
    auto two_in = make_tx(coin_hash(4), 0, 1000);
    two_in.vin.push_back(two_in.vin[0]);
    two_in.vin[1].prevout.index = 1;
    CHECK(refusal(two_in).empty());
}

// ─── Fee floor and refusal cache ────────────────────────────────────────────

void FloorAtAdmission()
{
    core::coin::UTXOViewCache utxo(nullptr);
    utxo.add_coin(core::coin::Outpoint(coin_hash(100), 0), core::coin::Coin(10'000, {}, 1, false));
    bch::coin::Mempool pool;
    pool.set_tip_height(200);
    auto low = make_tx(coin_hash(100), 0, 0);
    const uint32_t n = bytes_of(low);
    CHECK(bch::coin::min_relay_fee(n) == n);   // 1000 sat per 1000 bytes
    low.vout[0].value = 10'000 - int64_t(n - 1);
    const char* why = nullptr;
    CHECK(pool.add_relayed_tx(low, &utxo, &why) == RelayAdmit::refused);
    CHECK(why && std::string(why) == "min relay fee not met");
    CHECK(!pool.contains(bch::coin::compute_txid(low)));
    CHECK(!pool.tx_wanted(bch::coin::compute_txid(low)));
    auto ok = low;
    ok.vout[0].value = 10'000 - int64_t(n);
    CHECK(pool.add_relayed_tx(ok, &utxo) == RelayAdmit::added);
    const uint256 id = bch::coin::compute_txid(ok);
    CHECK(pool.contains(id));
    CHECK(pool.get_entry(id) && pool.get_entry(id)->fee == n);
    CHECK(pool.add_relayed_tx(ok, &utxo) == RelayAdmit::duplicate);
    CHECK(!pool.tx_wanted(id));   // in the pool
    pool.remove_tx(id);
    CHECK(pool.tx_wanted(id));
}

void FloorOncePriced()
{
    core::coin::UTXOViewCache utxo(nullptr);
    bch::coin::Mempool pool;
    pool.set_tip_height(200);
    auto relayed = make_tx(coin_hash(101), 0, 0);
    relayed.vout[0].value = 10'000 - int64_t(bytes_of(relayed) - 1);
    const uint256 rid = bch::coin::compute_txid(relayed);
    CHECK(pool.add_relayed_tx(relayed, nullptr) == RelayAdmit::added);   // unpriced
    CHECK(pool.unpriced_count() == 1);
    // A tx BCHN or a block sent (add_tx) is not held to the relay floor.
    auto local = make_tx(coin_hash(102), 0, 0);
    local.vout[0].value = 10'000 - int64_t(bytes_of(local) - 1);
    const uint256 lid = bch::coin::compute_txid(local);
    CHECK(pool.add_tx(local));
    utxo.add_coin(core::coin::Outpoint(coin_hash(101), 0), core::coin::Coin(10'000, {}, 1, false));
    utxo.add_coin(core::coin::Outpoint(coin_hash(102), 0), core::coin::Coin(10'000, {}, 1, false));
    pool.recompute_unknown_fees(&utxo);
    CHECK(!pool.contains(rid));
    CHECK(pool.refused(rid));
    CHECK(pool.contains(lid));
}

void RefusedUntilTheNextTip()
{
    bch::coin::Mempool pool;
    auto bad = make_tx(coin_hash(103), 0, 1000);
    bad.version = 3;
    const uint256 id = bch::coin::compute_txid(bad);
    CHECK(pool.tx_wanted(id));
    const char* why = nullptr;
    CHECK(pool.add_relayed_tx(bad, nullptr, &why) == RelayAdmit::refused);
    CHECK(why && std::string(why) == "bad-txns-version");
    CHECK(!pool.tx_wanted(id));
    CHECK(pool.add_relayed_tx(bad, nullptr) == RelayAdmit::known_refused);
    CHECK(pool.refused_count() == 1);
    bch::coin::BlockType block;
    pool.remove_for_block(block);   // a new tip
    CHECK(pool.refused_count() == 0);
    CHECK(pool.tx_wanted(id));
    CHECK(pool.add_relayed_tx(bad, nullptr) == RelayAdmit::refused);   // asked again, refused again
}

void RefusalCacheIsBounded()
{
    bch::coin::Mempool pool;
    uint256 first, last;
    for (uint32_t i = 0; i <= bch::coin::kMaxRefusedTxids; ++i) {
        auto t = make_tx(coin_hash(i), 0, 1000);
        t.version = 3;
        pool.add_relayed_tx(t, nullptr);
        if (i == 0)
            first = bch::coin::compute_txid(t);
        last = bch::coin::compute_txid(t);
    }
    CHECK(pool.refused_count() == bch::coin::kMaxRefusedTxids);
    CHECK(!pool.refused(first));   // the oldest went
    CHECK(pool.refused(last));
}

// ─── Relay quorum ───────────────────────────────────────────────────────────

struct Priced {
    bch::coin::Mempool pool;
    uint256 id;
    explicit Priced(bool quorum, uint32_t tag)
    {
        pool.enable_relay_quorum(quorum);
        const auto tx = make_tx(coin_hash(200 + tag), 0, 1000);
        id = bch::coin::compute_txid(tx);
        CHECK(pool.add_tx(tx));
        pool.set_tx_fee(id, 500);
    }
    size_t selected() { return pool.get_sorted_txs_with_fees(1'000'000).first.size(); }
};

void OneGroupIsNotEligibleTwoAre()
{
    Priced p(true, 1);
    CHECK(!p.pool.relay_eligible(p.id));
    CHECK(p.selected() == 0);
    CHECK(p.pool.relay_ineligible_skipped() == 1);
    p.pool.note_relay(p.id, "1.2.0.1:8333");
    CHECK(!p.pool.relay_eligible(p.id));
    p.pool.note_relay(p.id, "1.2.200.7:8333");   // the same /16
    CHECK(!p.pool.relay_eligible(p.id));
    CHECK(p.selected() == 0);
    p.pool.note_relay(p.id, "1.3.0.1:8333");
    CHECK(p.pool.relay_eligible(p.id));
    CHECK(p.selected() == 1);
    p.pool.remove_tx(p.id);
    CHECK(p.pool.relay_quorum().group_count(p.id) == 0);   // its record went with it
}

void ProtectedKeyIsEligible()
{
    Priced p(true, 2);
    p.pool.set_relay_protected(std::string("bchn-rpc"));
    CHECK(btc::coin::relay_quorum_key("bchn-rpc", std::string("bchn-rpc")) == "bchn-rpc");
    p.pool.note_relay(p.id, "bchn-rpc");
    CHECK(p.pool.relay_eligible(p.id));
    CHECK(p.selected() == 1);
}

void NonRoutablePeersAreOneGroup()
{
    Priced p(true, 3);
    const auto a = btc::coin::relay_quorum_key("192.168.1.5:8333", std::nullopt);
    const auto b = btc::coin::relay_quorum_key("10.0.0.7:8333", std::nullopt);
    CHECK(a == b);
    p.pool.note_relay(p.id, a);
    p.pool.note_relay(p.id, b);
    CHECK(!p.pool.relay_eligible(p.id));
    CHECK(p.selected() == 0);
}

void QuorumOffSelectsEveryPricedTx()
{
    Priced p(false, 4);
    CHECK(p.pool.relay_eligible(p.id));
    CHECK(p.selected() == 1);
    CHECK(p.pool.relay_ineligible_skipped() == 0);
}

// ─── Admission queue ────────────────────────────────────────────────────────

void QueueCapsAndRoundRobin()
{
    using Q = bch::coin::TxAdmissionQueue;
    CHECK(Q::kPerPeer == 5000);
    const auto tx = make_tx(coin_hash(300), 0, 1000);
    Q q(Q::Limits{2, 1000, 3, 10'000});
    CHECK(q.push("a", tx, 100));
    CHECK(q.push("a", tx, 100));
    CHECK(!q.push("a", tx, 100));   // per peer, by count
    CHECK(q.dropped() == 1);
    CHECK(q.push("b", tx, 100));
    CHECK(!q.push("c", tx, 100));   // all peers, by count
    CHECK(q.size() == 3 && q.dropped() == 2 && q.size_of("c") == 0);
    std::string order;
    while (auto item = q.pop())
        order += item->peer;
    CHECK(order == "aba");
    CHECK(q.size() == 0 && q.bytes() == 0);

    Q qb(Q::Limits{10, 500, 10, 800});
    CHECK(qb.push("a", tx, 500));
    CHECK(!qb.push("a", tx, 1));    // per peer, by bytes
    CHECK(qb.push("b", tx, 300));
    CHECK(!qb.push("c", tx, 1));    // all peers, by bytes
    CHECK(qb.bytes() == 800 && qb.dropped() == 2);
}

// ─── Announcement trait ─────────────────────────────────────────────────────

struct WitnessCoin {};   // a coin without the trait (BTC, DGB)

std::string read_source(const std::string& rel)
{
    std::ifstream in(std::string(BCH_RELAY_SRC_DIR) + "/" + rel);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void TxidAnnouncementsNotedForBchOnly()
{
    CHECK(btc::coin::coin_txid_covers_all_bytes<bch::coin::BchPoolCoin>);
    CHECK(!btc::coin::coin_txid_covers_all_bytes<WitnessCoin>);
    CHECK(btc::coin::tx_announcement_noted<bch::coin::BchPoolCoin>(false, true));
    CHECK(btc::coin::tx_announcement_noted<WitnessCoin>(true, true));
    CHECK(!btc::coin::tx_announcement_noted<WitnessCoin>(false, true));
    CHECK(!btc::coin::tx_announcement_noted<WitnessCoin>(true, false));
    for (const char* f : {"impl/btc/coin/coin_peer_pool.hpp", "impl/dgb/coin/coin_peer_pool.hpp",
                          "impl/bip110/coin/coin_peer_pool.hpp"}) {
        const std::string src = read_source(f);
        CHECK(!src.empty());
        CHECK(src.find("kTxidCoversAllBytes") == std::string::npos);
    }
}

} // namespace

int run_relay_admission_checks()
{
    failures = 0;
    run_case("[1] size bounds are BCHN's bounds", SizeBoundsAreBchnsBounds);
    run_case("[2] version is 1 or 2", VersionIsOneOrTwo);
    run_case("[3] scriptSig is push-only and bounded", ScriptSigIsPushOnlyAndBounded);
    run_case("[4] inputs and outputs follow BCHN", InputsAndOutputsFollowBchn);
    run_case("[5] fee floor at admission", FloorAtAdmission);
    run_case("[6] fee floor once priced", FloorOncePriced);
    run_case("[7] refused until the next tip", RefusedUntilTheNextTip);
    run_case("[8] refusal cache is bounded", RefusalCacheIsBounded);
    run_case("[9] one group not eligible, two are", OneGroupIsNotEligibleTwoAre);
    run_case("[10] protected key is eligible", ProtectedKeyIsEligible);
    run_case("[11] non-routable peers are one group", NonRoutablePeersAreOneGroup);
    run_case("[12] quorum off selects every priced tx", QuorumOffSelectsEveryPricedTx);
    run_case("[13] queue caps and round-robin", QueueCapsAndRoundRobin);
    run_case("[14] txid announcements noted for BCH only", TxidAnnouncementsNotedForBchOnly);
    if (failures == 0)
        std::cout << "relay_admission_kat_test: ALL PASS\n";
    else
        std::cerr << "relay_admission_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
