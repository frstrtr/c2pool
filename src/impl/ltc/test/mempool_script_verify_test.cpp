// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The LTC/DOGE pool's script checks and Core relay policy bounds (rides
// share_test), with spends signed by libsecp256k1 (script_spend_fixtures):
//   - a tx is checked on the pool's own worker thread against the coins it
//     spends (the UTXO view's, or an in-pool parent's outputs) under the
//     flags of the block being built; a template takes it only once its
//     scripts passed (valid P2PKH, P2WPKH, two-input P2TR key path, DOGE
//     P2PKH) and never a tx whose scripts fail, nor one placed in the pool
//     past admission;
//   - a failure under the mandatory flags (P2SH) drops its sender, an
//     orphan's too; a failure only under the block's other flags (a
//     witness spend) refuses the tx and keeps its sender;
//   - a tx with a missing prevout is never checked and never selected, and
//     never goes into the recent refusals;
//   - Core's bounds: weight (Litecoin above 400,000, Dogecoin at it or
//     above) and sigop cost above 16,000; refusals are remembered by wtxid
//     until the tip changes;
//   - a copy delivered without its witness data does not hold the txid
//     (refused under the witness flag, remembered by its own wtxid);
//   - a result for a tx no longer in the pool as checked (txid, wtxid and
//     generation) is not applied; a pool destroyed with checks pending
//     applies none and drops no peer;
//   - required and not set, the pool's templates take no tx; main_ltc sets
//     both pools, main_dgb requires them on its aux DOGE pool;
//   - a tx is checked again when it needs it: priced after admission
//     (its coin in the view at the next block, or its in-pool parent
//     arriving), admitted while the next height was unknown, or verified
//     under the flags below an activation the next block reaches (left out
//     until then); that check names the tx's sender (its bounds; dropped on
//     a failure under the mandatory flags), one that does not fit is taken
//     at the next block, and a tx found above the sigop bound then leaves
//     the pool;
//   - the check queue: at most MAX_SCRIPT_JOBS_PER_PEER checks and
//     MAX_SCRIPT_JOB_BYTES_PER_PEER bytes wait per sender, MAX_SCRIPT_JOBS
//     and MAX_SCRIPT_JOB_BYTES in all; the live local daemon is bounded by
//     the totals only; a sender's slots are free again once its checks ran;
//     an orphan whose promotion meets a bound stays an orphan, keeps its
//     relay record and is taken at the next block;
//   - get_sorted_txs keeps the same script rules.
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"
#include "script_spend_fixtures.hpp"

#include <core/coin/script_verify.hpp>
#include <impl/doge/coin/script_flags.hpp>
#include <impl/ltc/coin/script_flags.hpp>
#include <impl/ltc/coin/template_builder.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <fstream>
#include <limits>
#include <sstream>
#include <thread>

namespace {

namespace sf = script_fixtures;
using Kind = sf::Kind;

constexpr uint32_t LTC_TIP = 3'000'000;    // every LTC flag active at tip+1
constexpr uint32_t DOGE_TIP = 5'900'000;   // every DOGE flag active at tip+1
constexpr int64_t COIN = 100'000'000;

uint256 coin_txid(uint8_t a, uint8_t b)
{
    uint256 h;
    h.data()[0] = a;
    h.data()[1] = b;
    h.data()[31] = 0x5c;
    return h;
}

sf::Prevout pv(const uint256& txid, uint32_t n)
{
    sf::Prevout p;
    std::copy(txid.data(), txid.data() + 32, p.txid.begin());
    p.index = n;
    return p;
}

MutableTransaction tx_of(const std::vector<uint8_t>& bytes)
{
    PackStream ps(std::vector<unsigned char>(bytes.begin(), bytes.end()));
    MutableTransaction tx;
    ps >> TX_WITH_WITNESS(tx);
    return tx;
}

core::coin::Coin coin_at(Kind kind, uint8_t seed, int64_t amount, uint32_t height)
{
    core::coin::Coin c;
    c.value = amount;
    c.scriptPubKey.m_data = sf::script_for(kind, seed);
    c.height = height;
    return c;
}

bool selected(const Mempool& pool, const MutableTransaction& tx)
{
    for (const auto& s : pool.get_sorted_txs_with_fees(ltc::coin::TemplateBuilder::MAX_BLOCK_WEIGHT).first)
        if (compute_txid(s.tx) == compute_txid(tx))
            return true;
    return false;
}

uint64_t code_count(const Mempool& pool, Mempool::Reject::Code c)
{
    return pool.reject_stats().by_code[c].load();
}

std::string code_of(const std::optional<Mempool::Reject>& r)
{
    return r ? std::string(Mempool::reject_code_name(r->code)) : std::string("admitted");
}

/// A pool over an in-memory (partial) view, at a tip where every flag of its
/// chain is active, with script checks on and dropped peers recorded.
struct Rig {
    bool doge;
    uint32_t tip;
    std::mutex mu;                      // before the pool: its worker's callback outlives neither
    std::vector<std::string> dropped;
    core::coin::UTXOViewCache view{nullptr};
    Mempool pool;
    explicit Rig(bool is_doge, Mempool::ScriptVerifyFn verify = core::coin::verify_tx_scripts)
        : doge(is_doge), tip(is_doge ? DOGE_TIP : LTC_TIP),
          pool(is_doge ? core::coin::DOGE_LIMITS : core::coin::LTC_LIMITS)
    {
        pool.set_utxo(&view);
        pool.set_tip_height(tip);
        pool.set_script_flags(
            [d = doge](uint32_t h) { return d ? doge::coin::doge_script_flags(h) : ltc::coin::ltc_script_flags(h); },
            std::move(verify));
        pool.set_on_drop_peer([this](const std::string& p) {
            std::lock_guard<std::mutex> lock(mu);
            dropped.push_back(p);
        });
    }
    std::vector<std::string> drops()
    {
        std::lock_guard<std::mutex> lock(mu);
        return dropped;
    }
    /// A coin of `kind` locked to `seed` at a fresh outpoint.
    uint256 fund(Kind kind, uint8_t seed, int64_t amount, uint8_t tag, uint32_t n = 0)
    {
        const uint256 t = coin_txid(tag, static_cast<uint8_t>(n));
        view.add_coin(Outpoint(t, n), coin_at(kind, seed, amount, tip - 200));
        return t;
    }
    /// A signed spend of one funded coin (or several) to one P2PKH output.
    MutableTransaction spend_of(Kind kind, uint8_t seed, uint8_t tag, size_t n_inputs = 1, bool bad = false,
                                int64_t signed_amount = -1)
    {
        sf::SpendSpec s;
        s.kind = kind;
        s.seed = seed;
        s.amount = COIN;
        for (size_t i = 0; i < n_inputs; ++i)
            s.prevouts.push_back(pv(fund(kind, seed, COIN, tag, static_cast<uint32_t>(i)), static_cast<uint32_t>(i)));
        s.outputs = {{Kind::p2pkh, 0x70, COIN * static_cast<int64_t>(n_inputs) - 10'000}};
        s.bad_signature = bad;
        s.signed_amount = signed_amount;
        return tx_of(sf::signed_spend(s));
    }
};

/// How long a check waits at the gate, and a test for a check to enter it.
constexpr std::chrono::seconds GATE_DEADLINE{30};

/// A script check that waits at a gate: each call enters, then returns only
/// once the test opened the gate for it (calls in order). Every wait has a
/// deadline, so a test whose count of checks is off fails by name instead of
/// hanging:
///   - wait_entered fails the test at GATE_DEADLINE and opens the gate;
///   - a check that waits out GATE_DEADLINE opens the gate for all, and the
///     Gate fails the test when it goes (after the pool, so the worker is
///     joined by then).
struct Gate {
    std::mutex mu;
    std::condition_variable cv;
    int entered = 0;
    int opened = 0;
    bool timed_out = false;   // a check waited out GATE_DEADLINE
    ~Gate()
    {
        std::lock_guard<std::mutex> lock(mu);
        EXPECT_FALSE(timed_out) << "a script check waited " << GATE_DEADLINE.count()
                                << " s at the gate: the test opened it for fewer checks than ran";
    }
    Mempool::ScriptVerifyFn fn()
    {
        return [this](std::span<const uint8_t> b, const std::vector<core::coin::SpentOutput>& s, uint32_t f) {
            int me;
            {
                std::unique_lock<std::mutex> lock(mu);
                me = ++entered;
                cv.notify_all();
                if (!cv.wait_for(lock, GATE_DEADLINE, [&] { return opened >= me; })) {
                    timed_out = true;
                    opened = std::numeric_limits<int>::max();
                    cv.notify_all();
                }
            }
            return core::coin::verify_tx_scripts(b, s, f);
        };
    }
    void wait_entered(int n)
    {
        std::unique_lock<std::mutex> lock(mu);
        if (!cv.wait_for(lock, GATE_DEADLINE, [&] { return entered >= n; })) {
            ADD_FAILURE() << "check " << n << " did not reach the gate within " << GATE_DEADLINE.count()
                          << " s (" << entered << " did)";
            opened = std::numeric_limits<int>::max();
            cv.notify_all();
        }
    }
    void open(int n)
    {
        std::lock_guard<std::mutex> lock(mu);
        opened = std::max(opened, n);
        cv.notify_all();
    }
    void open_all() { open(std::numeric_limits<int>::max()); }
};

/// Declared after the pool, so it goes first: the gate opens for every check
/// before the pool's destructor joins its worker, also when an ASSERT returns
/// from the test early.
struct OpenGateAtExit {
    Gate& gate;
    ~OpenGateAtExit() { gate.open_all(); }
};

} // namespace

// A spend signed by another message, of a coin in the view: refused, never
// selected, its sender dropped; placed in the pool past admission it is
// never selected either. LTC and DOGE.
TEST(MempoolScriptVerify, ABadSignatureIsRefusedAndNeverSelected)
{
    for (const bool doge : {false, true}) {
        Rig r(doge);
        const auto bad = r.spend_of(Kind::p2pkh, 1, 0x10, 1, /*bad=*/true);
        EXPECT_FALSE(r.pool.admit(bad, &r.view, "peer-a")) << "admitted unchecked, checked on the worker";
        EXPECT_FALSE(selected(r.pool, bad)) << "not selected before its check";
        r.pool.wait_scripts_idle();
        EXPECT_FALSE(r.pool.contains(compute_txid(bad))) << "removed by its check";
        EXPECT_EQ(code_count(r.pool, Mempool::Reject::mandatory_script_verify_flag_failed), 1u);
        EXPECT_EQ(r.drops(), std::vector<std::string>{"peer-a"});
        EXPECT_TRUE(r.pool.recently_refused(compute_wtxid(bad)));
        EXPECT_EQ(code_of(r.pool.admit(bad, &r.view, "peer-b")), "recent_reject") << "not checked again";
        EXPECT_EQ(r.drops().size(), 1u);

        ASSERT_TRUE(r.pool.add_tx_unchecked(bad, &r.view));
        EXPECT_FALSE(selected(r.pool, bad)) << "past admission: never checked, never selected";
        EXPECT_GE(r.pool.reject_stats().template_unverified_left_out.load(), 1u);
    }
}

// Valid spends: admitted, checked on the worker (not the admitting thread),
// then selected. LTC P2PKH, P2WPKH and a P2TR key path with two inputs (its
// signature signs both coins); DOGE P2PKH.
TEST(MempoolScriptVerify, ValidSpendsAreCheckedThenSelected)
{
    {
        Rig r(false);
        const auto a = r.spend_of(Kind::p2pkh, 1, 0x20);
        const auto b = r.spend_of(Kind::p2wpkh, 2, 0x21);
        const auto c = r.spend_of(Kind::p2tr, 3, 0x22, /*n_inputs=*/2);
        for (const auto* t : {&a, &b, &c})
            EXPECT_FALSE(r.pool.admit(*t, &r.view, "peer-a"));
        r.pool.wait_scripts_idle();
        for (const auto* t : {&a, &b, &c}) {
            const auto e = r.pool.get_entry(compute_txid(*t));
            ASSERT_TRUE(e);
            EXPECT_TRUE(e->scripts_ok);
            EXPECT_EQ(e->verified_flags, ltc::coin::ltc_script_flags(LTC_TIP + 1));
            EXPECT_TRUE(selected(r.pool, *t));
        }
        EXPECT_EQ(r.pool.reject_stats().scripts_verified.load(), 3u);
        EXPECT_TRUE(r.drops().empty());
        EXPECT_NE(r.pool.script_worker_id(), std::thread::id());
        EXPECT_NE(r.pool.script_worker_id(), std::this_thread::get_id()) << "checked off the admitting thread";
    }
    {
        Rig r(true);
        const auto a = r.spend_of(Kind::p2pkh, 4, 0x23);
        EXPECT_FALSE(r.pool.admit(a, &r.view, "peer-a"));
        r.pool.wait_scripts_idle();
        EXPECT_TRUE(selected(r.pool, a));
    }
}

// A prevout missing from a partial view: the tx is admitted unpriced, never
// checked, never selected, and never remembered as refused.
TEST(MempoolScriptVerify, AMissingPrevoutIsNeverCheckedOrSelected)
{
    Rig r(false);
    sf::SpendSpec s;
    s.kind = Kind::p2pkh;
    s.seed = 1;
    s.amount = COIN;
    s.prevouts = {pv(coin_txid(0x30, 0), 0)};   // in neither the view nor the pool
    s.outputs = {{Kind::p2pkh, 0x70, COIN - 10'000}};
    const auto tx = tx_of(sf::signed_spend(s));
    EXPECT_FALSE(r.pool.admit(tx, &r.view, "peer-a"));
    r.pool.wait_scripts_idle();
    const auto e = r.pool.get_entry(compute_txid(tx));
    ASSERT_TRUE(e);
    EXPECT_FALSE(e->fee_known);
    EXPECT_FALSE(e->scripts_ok);
    EXPECT_FALSE(selected(r.pool, tx));
    EXPECT_EQ(r.pool.reject_stats().scripts_verified.load(), 0u);
    EXPECT_FALSE(r.pool.recently_refused(compute_wtxid(tx)));
}

// DOGE: witness data is refused at admission (unexpected_witness), and the
// script check refuses it under DOGE's flags as well.
TEST(MempoolScriptVerify, ADogeWitnessIsRefused)
{
    Rig r(true);
    auto tx = r.spend_of(Kind::p2pkh, 5, 0x31);
    tx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(33, 0x02));
    ASSERT_TRUE(tx.HasWitness());
    EXPECT_EQ(code_of(r.pool.admit(tx, &r.view, "peer-a")), "unexpected_witness");
    auto ps = pack(TX_WTXID(tx));
    const auto sp = ps.get_span();
    const auto v = core::coin::verify_tx_scripts(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(sp.data()), sp.size()),
        {core::coin::SpentOutput{sf::script_for(Kind::p2pkh, 5), COIN}}, doge::coin::doge_script_flags(DOGE_TIP + 1));
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.request, core::coin::RequestError::unexpected_witness);
    EXPECT_TRUE(r.drops().empty());
}

// A child of an in-pool parent is checked with the parent's output (script
// and amount; the parent's other output is another coin): signed for that
// amount it is selected after its parent; signed for another amount it is
// refused under the block's flags only (a witness spend: its sender kept).
TEST(MempoolScriptVerify, AChildIsCheckedWithItsParentsOutput)
{
    Rig r(false);
    sf::SpendSpec ps;
    ps.kind = Kind::p2pkh;
    ps.seed = 1;
    ps.amount = 2 * COIN;
    ps.prevouts = {pv(r.fund(Kind::p2pkh, 1, 2 * COIN, 0x40), 0)};
    ps.outputs = {{Kind::p2pkh, 0x71, COIN / 2}, {Kind::p2wpkh, 6, COIN}};
    const auto parent = tx_of(sf::signed_spend(ps));
    ASSERT_FALSE(r.pool.admit(parent, &r.view, "peer-a"));

    auto child_signed_for = [&](int64_t signed_amount) {
        sf::SpendSpec cs;
        cs.kind = Kind::p2wpkh;
        cs.seed = 6;
        cs.amount = COIN;
        cs.prevouts = {pv(compute_txid(parent), 1)};
        cs.outputs = {{Kind::p2pkh, 0x72, COIN - 10'000 - signed_amount % 7}};
        cs.signed_amount = signed_amount;
        return tx_of(sf::signed_spend(cs));
    };
    const auto good = child_signed_for(-1);
    const auto other = child_signed_for(COIN + 1);
    EXPECT_FALSE(r.pool.admit(good, &r.view, "peer-b"));
    EXPECT_FALSE(r.pool.admit(other, &r.view, "peer-c"));
    r.pool.wait_scripts_idle();
    EXPECT_TRUE(selected(r.pool, parent));
    EXPECT_TRUE(selected(r.pool, good));
    EXPECT_FALSE(r.pool.contains(compute_txid(other)));
    EXPECT_EQ(code_count(r.pool, Mempool::Reject::non_mandatory_script_verify_flag_failed), 1u);
    EXPECT_TRUE(r.drops().empty()) << "a failure under the witness flag alone keeps the sender";
}

// The flags are those of the block being built: the tip's height + 1, or
// the next block set_lock_time_cutoff names.
TEST(MempoolScriptVerify, TheFlagsAreTheNextBlocks)
{
    Rig r(false);
    std::mutex mu;
    std::vector<uint32_t> asked;
    r.pool.set_script_flags(
        [&](uint32_t h) {
            std::lock_guard<std::mutex> lock(mu);
            asked.push_back(h);
            return ltc::coin::ltc_script_flags(h);
        },
        core::coin::verify_tx_scripts);
    const auto a = r.spend_of(Kind::p2pkh, 1, 0x50);
    ASSERT_FALSE(r.pool.admit(a, &r.view));
    {
        std::lock_guard<std::mutex> lock(mu);
        ASSERT_FALSE(asked.empty());
        EXPECT_EQ(asked.front(), LTC_TIP + 1);
        asked.clear();
    }
    r.pool.set_lock_time_cutoff(LTC_TIP + 5, 1'700'000'000);
    const auto b = r.spend_of(Kind::p2pkh, 1, 0x51);
    ASSERT_FALSE(r.pool.admit(b, &r.view));
    std::lock_guard<std::mutex> lock(mu);
    ASSERT_FALSE(asked.empty());
    EXPECT_EQ(asked.front(), LTC_TIP + 5);
}

// The punish split (Core MaybePunishNodeForTx): a P2PKH spend that fails
// under P2SH alone drops its sender; a P2WPKH or P2TR spend with a bad
// signature passes under P2SH alone (the witness is not read) and keeps it.
// An orphan keeps its sender until its parent admits it.
TEST(MempoolScriptVerify, OnlyAMandatoryFailureDropsTheSender)
{
    Rig r(false);
    EXPECT_FALSE(r.pool.admit(r.spend_of(Kind::p2wpkh, 2, 0x60, 1, true), &r.view, "peer-w"));
    EXPECT_FALSE(r.pool.admit(r.spend_of(Kind::p2tr, 3, 0x61, 1, true), &r.view, "peer-t"));
    EXPECT_FALSE(r.pool.admit(r.spend_of(Kind::p2pkh, 1, 0x62, 1, true), &r.view, "peer-p"));
    r.pool.wait_scripts_idle();
    EXPECT_EQ(code_count(r.pool, Mempool::Reject::non_mandatory_script_verify_flag_failed), 2u);
    EXPECT_EQ(code_count(r.pool, Mempool::Reject::mandatory_script_verify_flag_failed), 1u);
    EXPECT_EQ(r.drops(), std::vector<std::string>{"peer-p"});

    // An orphan (a set built from genesis knows its parent is missing): its
    // sender is the one dropped when its parent admits it and it fails.
    TempDb t;
    core::coin::SyncState st;
    st.anchor_height = 0;
    st.strict = 1;
    st.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(st));
    Mempool pool(core::coin::LTC_LIMITS);
    std::vector<std::string> dropped;
    std::mutex mu;
    pool.set_utxo(t.cache.get());
    pool.set_tip_height(LTC_TIP);
    pool.set_script_flags([](uint32_t h) { return ltc::coin::ltc_script_flags(h); }, core::coin::verify_tx_scripts);
    pool.set_on_drop_peer([&](const std::string& p) {
        std::lock_guard<std::mutex> lock(mu);
        dropped.push_back(p);
    });
    const uint256 f = coin_txid(0x63, 0);
    t.cache->add_coin(Outpoint(f, 0), coin_at(Kind::p2pkh, 1, 2 * COIN, LTC_TIP - 200));
    sf::SpendSpec ps;
    ps.kind = Kind::p2pkh;
    ps.seed = 1;
    ps.amount = 2 * COIN;
    ps.prevouts = {pv(f, 0)};
    ps.outputs = {{Kind::p2pkh, 7, COIN}};
    const auto parent = tx_of(sf::signed_spend(ps));
    sf::SpendSpec cs;
    cs.kind = Kind::p2pkh;
    cs.seed = 7;
    cs.amount = COIN;
    cs.prevouts = {pv(compute_txid(parent), 0)};
    cs.outputs = {{Kind::p2pkh, 0x73, COIN - 10'000}};
    cs.bad_signature = true;
    const auto child = tx_of(sf::signed_spend(cs));
    EXPECT_EQ(code_of(pool.admit(child, t.cache.get(), "peer-o")), "missing_inputs");
    EXPECT_FALSE(pool.admit(parent, t.cache.get(), "peer-q"));
    pool.wait_scripts_idle();
    EXPECT_TRUE(pool.contains(compute_txid(parent)));
    EXPECT_FALSE(pool.contains(compute_txid(child)));
    std::lock_guard<std::mutex> lock(mu);
    EXPECT_EQ(dropped, std::vector<std::string>{"peer-o"});
}

// Refusals are remembered by wtxid until the tip changes: a copy with the
// same txid and another witness is judged on its own.
TEST(MempoolScriptVerify, RefusalsAreRememberedByWtxidUntilTheTipChanges)
{
    Rig r(false);
    const uint256 f = r.fund(Kind::p2wpkh, 2, COIN, 0x80);
    sf::SpendSpec s;
    s.kind = Kind::p2wpkh;
    s.seed = 2;
    s.amount = COIN;
    s.prevouts = {pv(f, 0)};
    s.outputs = {{Kind::p2pkh, 0x74, COIN - 10'000}};
    const auto good = tx_of(sf::signed_spend(s));
    s.bad_signature = true;
    const auto bad = tx_of(sf::signed_spend(s));
    ASSERT_EQ(compute_txid(good), compute_txid(bad));
    ASSERT_NE(compute_wtxid(good), compute_wtxid(bad));
    EXPECT_FALSE(r.pool.admit(bad, &r.view, "peer-a"));
    r.pool.wait_scripts_idle();
    EXPECT_TRUE(r.pool.recently_refused(compute_wtxid(bad)));
    EXPECT_FALSE(r.pool.recently_refused(compute_wtxid(good)));
    EXPECT_FALSE(r.pool.admit(good, &r.view, "peer-b")) << "the other copy is not the refused one";
    r.pool.wait_scripts_idle();
    EXPECT_TRUE(selected(r.pool, good));

    // The sigop bound, remembered, then forgotten at a new tip.
    Rig q(false);
    const uint256 g = q.fund(Kind::p2pkh, 1, COIN, 0x81);
    core::coin::Coin op_true;
    op_true.value = COIN;
    op_true.scriptPubKey.m_data = {0x51};
    op_true.height = LTC_TIP - 200;
    q.view.add_coin(Outpoint(g, 1), op_true);
    MutableTransaction heavy = spend(g, 1, COIN - 10'000, 0x75);
    heavy.vout[0].scriptPubKey.m_data.assign(4'001, 0xac);   // 4,001 OP_CHECKSIG: cost 16,004
    EXPECT_EQ(code_of(q.pool.admit(heavy, &q.view)), "too_many_sigops");
    EXPECT_EQ(code_of(q.pool.admit(heavy, &q.view)), "recent_reject");
    q.pool.set_tip_hash(coin_txid(0x82, 0));
    EXPECT_EQ(code_of(q.pool.admit(heavy, &q.view)), "too_many_sigops") << "a new tip forgets the refusals";
}

// A P2WPKH spend delivered without its witness data (its wtxid is its
// txid): its check fails under the witness flag only (non-mandatory: its
// sender kept), it leaves the pool and is remembered by that wtxid; the
// full copy, another wtxid, is then admitted, checked and selected.
TEST(MempoolScriptVerify, ACopyWithoutItsWitnessDoesNotHoldTheTxid)
{
    Rig r(false);
    const uint256 f = r.fund(Kind::p2wpkh, 2, COIN, 0x83);
    sf::SpendSpec s;
    s.kind = Kind::p2wpkh;
    s.seed = 2;
    s.amount = COIN;
    s.prevouts = {pv(f, 0)};
    s.outputs = {{Kind::p2pkh, 0x78, COIN - 10'000}};
    const auto full = tx_of(sf::signed_spend(s));
    auto bare = full;
    for (auto& in : bare.vin)
        in.scriptWitness.stack.clear();
    ASSERT_EQ(compute_wtxid(bare), compute_txid(full));
    EXPECT_FALSE(r.pool.admit(bare, &r.view, "peer-s"));
    r.pool.wait_scripts_idle();
    EXPECT_FALSE(r.pool.contains(compute_txid(full)));
    EXPECT_EQ(code_count(r.pool, Mempool::Reject::non_mandatory_script_verify_flag_failed), 1u);
    EXPECT_TRUE(r.drops().empty());
    EXPECT_TRUE(r.pool.recently_refused(compute_txid(full)));
    EXPECT_FALSE(r.pool.admit(full, &r.view, "peer-f"));
    r.pool.wait_scripts_idle();
    EXPECT_TRUE(selected(r.pool, full));
}

// Core's bounds. Weight: Litecoin refuses above 400,000, Dogecoin at it or
// above. Sigop cost under the standard flags (scale 4 on both chains):
// 16,000 passes, 16,004 is refused.
TEST(MempoolScriptVerify, CoreRelayBoundsPerChain)
{
    // A tx of weight `w`: an output script sized to it, and on LTC a witness
    // byte or two for a weight that is not a multiple of 4.
    auto weighted = [](uint32_t w, bool witness, uint8_t tag) {
        auto tx = spend(coin_txid(0x90, tag), 0, COIN, tag);
        tx.vout[0].scriptPubKey.m_data.assign(1000, 0x6a);
        if (witness)
            tx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(8, 0x01));
        for (int round = 0; round < 3; ++round) {
            uint32_t base = 0, wit = 0, weight = 0;
            compute_tx_weight(tx, base, wit, weight);
            const int64_t diff = static_cast<int64_t>(w) - weight;
            auto& spk = tx.vout[0].scriptPubKey.m_data;
            spk.resize(static_cast<size_t>(static_cast<int64_t>(spk.size()) + diff / 4), 0x6a);
            if (witness) {
                compute_tx_weight(tx, base, wit, weight);
                auto& item = tx.vin[0].scriptWitness.stack[0];
                item.resize(static_cast<size_t>(static_cast<int64_t>(item.size())
                                                + (static_cast<int64_t>(w) - weight)), 0x01);
            }
        }
        uint32_t base = 0, wit = 0, weight = 0;
        compute_tx_weight(tx, base, wit, weight);
        EXPECT_EQ(weight, w);
        return tx;
    };
    {
        Mempool ltc(core::coin::LTC_LIMITS);
        EXPECT_EQ(code_of(ltc.admit(weighted(400'000, false, 1), nullptr)), "admitted");
        EXPECT_EQ(code_of(ltc.admit(weighted(400'001, true, 2), nullptr)), "tx_size");
        Mempool doge(core::coin::DOGE_LIMITS);
        EXPECT_EQ(code_of(doge.admit(weighted(399'996, false, 3), nullptr)), "admitted");
        EXPECT_EQ(code_of(doge.admit(weighted(400'000, false, 4), nullptr)), "tx_size");
    }
    for (const bool doge : {false, true}) {
        Rig r(doge);
        auto checksigs = [&](size_t n, uint8_t tag) {
            const uint256 f = coin_txid(0x91, tag);
            core::coin::Coin op_true;
            op_true.value = COIN;
            op_true.scriptPubKey.m_data = {0x51};
            op_true.height = r.tip - 200;
            r.view.add_coin(Outpoint(f, 0), op_true);
            MutableTransaction tx = spend(f, 0, COIN - 10'000, tag);
            tx.vout[0].scriptPubKey.m_data.assign(n, 0xac);
            return tx;
        };
        EXPECT_EQ(code_of(r.pool.admit(checksigs(4'000, 5), &r.view)), "admitted") << "cost 16,000";
        EXPECT_EQ(code_of(r.pool.admit(checksigs(4'001, 6), &r.view)), "too_many_sigops") << "cost 16,004";
    }
}

// A result for a tx that left the pool, and for an entry that left and came
// back (another generation), is not applied to the entry there now.
TEST(MempoolScriptVerify, AResultForAnEntryNoLongerThereIsNotApplied)
{
    Gate gate;
    Rig r(false, gate.fn());
    OpenGateAtExit open_at_exit{gate};
    const auto a = r.spend_of(Kind::p2pkh, 1, 0xa0);
    ASSERT_FALSE(r.pool.admit(a, &r.view, "peer-a"));
    gate.wait_entered(1);                       // checking the first entry
    r.pool.remove_tx(compute_txid(a));          // it leaves (a block, a conflict)
    ASSERT_FALSE(r.pool.admit(a, &r.view, "peer-a"));   // and comes back: another generation
    gate.open(1);
    gate.wait_entered(2);                       // the first result was applied, if at all
    {
        const auto e = r.pool.get_entry(compute_txid(a));
        ASSERT_TRUE(e);
        EXPECT_FALSE(e->scripts_ok) << "the first entry's result is not the second's";
        EXPECT_EQ(r.pool.reject_stats().script_results_stale.load(), 1u);
    }
    gate.open(2);
    r.pool.wait_scripts_idle();
    EXPECT_TRUE(r.pool.get_entry(compute_txid(a))->scripts_ok);

    // Left for good: its result changes nothing.
    const auto b = r.spend_of(Kind::p2pkh, 1, 0xa1);
    ASSERT_FALSE(r.pool.admit(b, &r.view));
    gate.wait_entered(3);
    r.pool.remove_tx(compute_txid(b));
    gate.open(3);
    r.pool.wait_scripts_idle();
    EXPECT_FALSE(r.pool.contains(compute_txid(b)));
    EXPECT_EQ(r.pool.reject_stats().script_results_stale.load(), 2u);
}

// A pool destroyed with checks pending: the worker is joined first, the
// running check's result is not applied, no peer is dropped (ASan clean).
TEST(MempoolScriptVerify, APoolDestroyedWithChecksPendingAppliesNone)
{
    Gate gate;
    std::mutex mu;
    std::vector<std::string> dropped;
    core::coin::UTXOViewCache view(nullptr);
    auto pool = std::make_unique<Mempool>(core::coin::LTC_LIMITS);
    OpenGateAtExit open_at_exit{gate};
    pool->set_utxo(&view);
    pool->set_tip_height(LTC_TIP);
    pool->set_script_flags([](uint32_t h) { return ltc::coin::ltc_script_flags(h); }, gate.fn());
    pool->set_on_drop_peer([&](const std::string& p) {
        std::lock_guard<std::mutex> lock(mu);
        dropped.push_back(p);
    });
    std::vector<MutableTransaction> txs;
    for (uint8_t i = 0; i < 3; ++i) {
        const uint256 f = coin_txid(0xb0, i);
        view.add_coin(Outpoint(f, 0), coin_at(Kind::p2pkh, 1, COIN, LTC_TIP - 200));
        sf::SpendSpec s;
        s.kind = Kind::p2pkh;
        s.seed = 1;
        s.amount = COIN;
        s.prevouts = {pv(f, 0)};
        s.outputs = {{Kind::p2pkh, 0x76, COIN - 10'000}};
        s.bad_signature = true;
        txs.push_back(tx_of(sf::signed_spend(s)));
        ASSERT_FALSE(pool->admit(txs.back(), &view, "peer-x"));
    }
    gate.wait_entered(1);
    // The pool's storage stays until its destructor returns, which waits for
    // the worker, which waits for the gate: reading its stop flag meanwhile
    // reads live memory.
    Mempool* raw = pool.get();
    std::thread destroy([&] { pool.reset(); });
    while (!raw->script_worker_stopping())
        std::this_thread::yield();
    gate.open(3);
    destroy.join();
    std::lock_guard<std::mutex> lock(mu);
    EXPECT_TRUE(dropped.empty()) << "no result applied after the stop";
    EXPECT_EQ(gate.entered, 2) << "one job ran (its check and its mandatory re-check); those waiting were dropped";
}

// The shutdown's stop has a limit: a check still running at it is reported,
// one that ends in time is joined, and a pool that never checked has nothing
// to wait for.
TEST(MempoolScriptVerify, TheStopWithALimitReportsACheckStillRunning)
{
    using namespace std::chrono_literals;
    const auto in = [](std::chrono::milliseconds d) { return std::chrono::steady_clock::now() + d; };
    {
        Rig idle(false);
        EXPECT_TRUE(idle.pool.stop_script_worker_until(in(-1ms))) << "no check runs: joined, the limit spent or not";
    }
    Gate gate;
    Rig r(false, gate.fn());
    OpenGateAtExit open_at_exit{gate};
    ASSERT_FALSE(r.pool.admit(r.spend_of(Kind::p2pkh, 1, 0xa2), &r.view));
    ASSERT_FALSE(r.pool.admit(r.spend_of(Kind::p2pkh, 1, 0xa3), &r.view));
    gate.wait_entered(1);
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_FALSE(r.pool.stop_script_worker_until(in(200ms))) << "the check still runs";
    EXPECT_GE(std::chrono::steady_clock::now() - t0, 200ms);
    EXPECT_FALSE(r.pool.stop_script_worker_until(in(-1ms))) << "a limit already past";
    gate.open(1'000'000);
    EXPECT_TRUE(r.pool.stop_script_worker_until(in(10s))) << "ended in time: joined";
    EXPECT_EQ(gate.entered, 1) << "the check that waited was dropped";
    EXPECT_TRUE(r.pool.stop_script_worker_until(in(0ms))) << "a second call";
}

// MAX_SCRIPT_JOBS checks waiting: the next tx to check is refused
// (verify_backlog), not remembered as refused.
TEST(MempoolScriptVerify, TheCheckQueueIsBounded)
{
    Gate gate;
    Rig r(false, gate.fn());
    OpenGateAtExit open_at_exit{gate};
    auto op_true_spend = [&](uint16_t n) {
        const uint256 f = coin_txid(static_cast<uint8_t>(0xc0 + (n >> 8)), static_cast<uint8_t>(n & 0xff));
        core::coin::Coin c;
        c.value = COIN;
        c.scriptPubKey.m_data = {0x51};
        c.height = LTC_TIP - 200;
        r.view.add_coin(Outpoint(f, 0), c);
        return spend(f, 0, COIN - 10'000, static_cast<uint8_t>(n));
    };
    ASSERT_FALSE(r.pool.admit(op_true_spend(0), &r.view));
    gate.wait_entered(1);   // the worker holds one; MAX_SCRIPT_JOBS more wait
    for (uint16_t n = 1; n <= Mempool::MAX_SCRIPT_JOBS; ++n)
        ASSERT_FALSE(r.pool.admit(op_true_spend(n), &r.view)) << n;
    const auto over = op_true_spend(static_cast<uint16_t>(Mempool::MAX_SCRIPT_JOBS + 1));
    EXPECT_EQ(code_of(r.pool.admit(over, &r.view)), "verify_backlog");
    EXPECT_FALSE(r.pool.recently_refused(compute_wtxid(over)));
    gate.open(1'000'000);
    r.pool.wait_scripts_idle();
    EXPECT_EQ(r.pool.reject_stats().scripts_verified.load(), Mempool::MAX_SCRIPT_JOBS + 1);
}

// Required and not set: no tx joins a template (counted); set, they do.
TEST(MempoolScriptVerify, RequiredAndNotSetTakesNoTx)
{
    core::coin::UTXOViewCache view(nullptr);
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_utxo(&view);
    pool.set_tip_height(LTC_TIP);
    pool.require_script_flags();
    const uint256 f = coin_txid(0xd0, 0);
    view.add_coin(Outpoint(f, 0), coin_at(Kind::p2pkh, 1, COIN, LTC_TIP - 200));
    sf::SpendSpec s;
    s.kind = Kind::p2pkh;
    s.seed = 1;
    s.amount = COIN;
    s.prevouts = {pv(f, 0)};
    s.outputs = {{Kind::p2pkh, 0x77, COIN - 10'000}};
    const auto tx = tx_of(sf::signed_spend(s));
    ASSERT_FALSE(pool.admit(tx, &view));
    EXPECT_FALSE(selected(pool, tx));
    EXPECT_FALSE(selected(pool, tx));
    EXPECT_EQ(pool.reject_stats().template_scripts_unset.load(), 2u);

    Mempool open_pool(core::coin::LTC_LIMITS);   // not required: unchanged
    open_pool.set_utxo(&view);
    open_pool.set_tip_height(LTC_TIP);
    ASSERT_FALSE(open_pool.admit(tx, &view));
    EXPECT_TRUE(selected(open_pool, tx));
}

// main_ltc requires and sets script checks on both pools, passes each tx's
// sender, drops peers on the io_context, and stops both workers.
TEST(MempoolScriptVerify, MainLtcWiresBothPools)
{
    std::ifstream f(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    ASSERT_TRUE(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    auto count = [&](const std::string& needle) {
        size_t n = 0;
        for (size_t at = src.find(needle); at != std::string::npos; at = src.find(needle, at + 1))
            ++n;
        return n;
    };
    for (const std::string pool : {"embedded_pool", "doge_pool"}) {
        EXPECT_EQ(count(pool + "->require_script_flags();"), 1u) << pool;
        EXPECT_EQ(count(pool + "->set_script_flags("), 1u) << pool;
        EXPECT_EQ(count(pool + "->set_on_drop_peer("), 1u) << pool;
        EXPECT_EQ(count(pool + "->stop_script_worker_until(checks_until)"), 1u) << pool;
    }
    EXPECT_EQ(count("ltc::coin::ltc_script_flags(h, heights)"), 1u);
    EXPECT_EQ(count("doge::coin::doge_script_flags(h, heights)"), 1u);
    EXPECT_EQ(count("core::coin::verify_tx_scripts);"), 2u);
    EXPECT_EQ(count("admit(mtx, pool->utxo(), peer_key)"), 2u);
    EXPECT_EQ(count("bc->drop_peer(key);"), 2u);
}

// ── Checks queued after admission, bounds per sender, and the rest ──────────

namespace {

core::coin::Coin op_true_coin(int64_t value, uint32_t height)
{
    core::coin::Coin c;
    c.value = value;
    c.scriptPubKey.m_data = {0x51};
    c.height = height;
    return c;
}

/// A tx's vsize as the check queue counts it: its weight / 4, rounded up.
size_t vsize_of(const MutableTransaction& tx)
{
    uint32_t base = 0, witness = 0, weight = 0;
    ltc::coin::compute_tx_weight(tx, base, witness, weight);
    return (static_cast<size_t>(weight) + 3) / 4;
}

} // namespace

// Verified under the flags below an activation height, a tx is left out once
// the block being built is at that height, until a check under the new flags
// (queued at the next block) passes.
TEST(MempoolScriptVerify, ATxVerifiedBelowAnActivationIsCheckedAgainAtIt)
{
    namespace fl = core::coin::script_flags;
    Rig r(false);
    const uint32_t act = LTC_TIP + 2;
    r.pool.set_script_flags(
        [act](uint32_t h) {
            const uint32_t f = ltc::coin::ltc_script_flags(h);
            return h < act ? (f & ~fl::TAPROOT) : f;
        },
        core::coin::verify_tx_scripts);
    const auto tx = r.spend_of(Kind::p2wpkh, 2, 0xe0);
    ASSERT_FALSE(r.pool.admit(tx, &r.view, "peer-a"));
    r.pool.wait_scripts_idle();
    ASSERT_TRUE(selected(r.pool, tx)) << "next block below the activation";
    EXPECT_EQ(r.pool.get_entry(compute_txid(tx))->verified_flags & fl::TAPROOT, 0u);

    r.pool.set_tip_height(LTC_TIP + 1);   // the next block is at the activation height
    EXPECT_FALSE(selected(r.pool, tx)) << "verified under the flags below it";
    r.pool.recompute_unknown_fees(&r.view);   // the next block's pass queues the check
    r.pool.wait_scripts_idle();
    EXPECT_TRUE(selected(r.pool, tx));
    EXPECT_NE(r.pool.get_entry(compute_txid(tx))->verified_flags & fl::TAPROOT, 0u);
}

// A tx priced after admission is checked then: its coin appears in the view
// (the next block's pass), or its in-pool parent arrives (the parent's
// admission); one admitted while the next height was unknown is checked at
// the next block. A bad signature found that way leaves the pool.
TEST(MempoolScriptVerify, ATxPricedLaterIsCheckedThen)
{
    {
        Rig r(false);
        const uint256 f = coin_txid(0xe1, 0);
        sf::SpendSpec s;
        s.kind = Kind::p2pkh;
        s.seed = 1;
        s.amount = COIN;
        s.prevouts = {pv(f, 0)};
        s.outputs = {{Kind::p2pkh, 0x79, COIN - 10'000}};
        const auto good = tx_of(sf::signed_spend(s));
        ASSERT_FALSE(r.pool.admit(good, &r.view, "peer-a"));
        EXPECT_FALSE(r.pool.get_entry(compute_txid(good))->fee_known);
        r.view.add_coin(Outpoint(f, 0), coin_at(Kind::p2pkh, 1, COIN, LTC_TIP - 200));
        r.pool.recompute_unknown_fees(&r.view);
        r.pool.wait_scripts_idle();
        EXPECT_TRUE(selected(r.pool, good)) << "checked once its coin is known";

        const uint256 g = coin_txid(0xe2, 0);
        s.prevouts = {pv(g, 0)};
        s.bad_signature = true;
        const auto bad = tx_of(sf::signed_spend(s));
        ASSERT_FALSE(r.pool.admit(bad, &r.view, "peer-b"));
        r.view.add_coin(Outpoint(g, 0), coin_at(Kind::p2pkh, 1, COIN, LTC_TIP - 200));
        r.pool.recompute_unknown_fees(&r.view);
        r.pool.wait_scripts_idle();
        EXPECT_FALSE(r.pool.contains(compute_txid(bad))) << "its check removes it";
        EXPECT_EQ(r.drops(), std::vector<std::string>{"peer-b"}) << "the check names its sender";
    }
    {
        // The parent arrives after its child (a partial view admits the
        // child unpriced): the child is checked when the parent prices it.
        Rig r(false);
        sf::SpendSpec ps;
        ps.kind = Kind::p2pkh;
        ps.seed = 1;
        ps.amount = 2 * COIN;
        ps.prevouts = {pv(r.fund(Kind::p2pkh, 1, 2 * COIN, 0xe3), 0)};
        ps.outputs = {{Kind::p2wpkh, 6, COIN}};
        const auto parent = tx_of(sf::signed_spend(ps));
        sf::SpendSpec cs;
        cs.kind = Kind::p2wpkh;
        cs.seed = 6;
        cs.amount = COIN;
        cs.prevouts = {pv(compute_txid(parent), 0)};
        cs.outputs = {{Kind::p2pkh, 0x7a, COIN - 10'000}};
        const auto child = tx_of(sf::signed_spend(cs));
        ASSERT_FALSE(r.pool.admit(child, &r.view, "peer-c"));
        ASSERT_FALSE(r.pool.admit(parent, &r.view, "peer-p"));
        r.pool.wait_scripts_idle();
        EXPECT_TRUE(selected(r.pool, child)) << "checked when its parent priced it";
    }
    {
        // Admitted while the next height was unknown (no tip yet).
        core::coin::UTXOViewCache view(nullptr);
        Mempool pool(core::coin::LTC_LIMITS);
        pool.set_utxo(&view);
        pool.set_script_flags([](uint32_t h) { return ltc::coin::ltc_script_flags(h); },
                              core::coin::verify_tx_scripts);
        const uint256 f = coin_txid(0xe4, 0);
        view.add_coin(Outpoint(f, 0), coin_at(Kind::p2pkh, 1, COIN, LTC_TIP - 200));
        sf::SpendSpec s;
        s.kind = Kind::p2pkh;
        s.seed = 1;
        s.amount = COIN;
        s.prevouts = {pv(f, 0)};
        s.outputs = {{Kind::p2pkh, 0x7b, COIN - 10'000}};
        const auto tx = tx_of(sf::signed_spend(s));
        ASSERT_FALSE(pool.admit(tx, &view));
        pool.wait_scripts_idle();
        EXPECT_FALSE(pool.get_entry(compute_txid(tx))->scripts_ok);
        pool.set_tip_height(LTC_TIP);
        pool.recompute_unknown_fees(&view);
        pool.wait_scripts_idle();
        EXPECT_TRUE(selected(pool, tx));
    }
}

// At MAX_SCRIPT_JOBS_PER_PEER checks waiting from one sender, its next tx is
// refused (verify_backlog, not remembered) while another sender's still goes
// in; once its checks ran, its slots are free again. The bytes waiting are
// bounded in all (what waits counts) and per sender.
TEST(MempoolScriptVerify, TheCheckQueueIsBoundedPerSenderAndInBytes)
{
    Gate gate;
    Rig r(false, gate.fn());
    OpenGateAtExit open_at_exit{gate};
    uint8_t tag = 0;
    auto op_true_spend = [&]() {
        const uint256 f = coin_txid(0xe5, ++tag);
        r.view.add_coin(Outpoint(f, 0), op_true_coin(COIN, LTC_TIP - 200));
        return spend(f, 0, COIN - 10'000, tag);
    };
    r.pool.set_script_job_limits(100, 2, 1'000'000);
    ASSERT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-z"));
    gate.wait_entered(1);   // the worker holds that one; the queue is empty
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-a"));
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-a"));
    const auto third = op_true_spend();
    EXPECT_EQ(code_of(r.pool.admit(third, &r.view, "peer-a")), "verify_backlog") << "peer-a at its bound";
    EXPECT_FALSE(r.pool.recently_refused(compute_wtxid(third)));
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-b")) << "another sender still goes in";

    // Its checks ran: peer-a's slots are free again.
    gate.open(4);
    r.pool.wait_scripts_idle();
    ASSERT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-z"));
    gate.wait_entered(5);   // the worker holds that one; the queue is empty
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-a"));
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-a")) << "its slots were released";

    // Bytes in all: peer-a's two small txs wait. A bound one vbyte short of
    // them plus a ~460-vbyte tx refuses that tx, which alone fits.
    const size_t small = vsize_of(op_true_spend());
    const auto big = [&]() {
        auto tx = op_true_spend();
        tx.vout[0].scriptPubKey.m_data.assign(400, 0x6a);   // ~460 vbytes
        return tx;
    }();
    ASSERT_GT(vsize_of(big), 2 * small);
    r.pool.set_script_job_limits(100, 100, vsize_of(big) + 2 * small - 1);
    EXPECT_EQ(code_of(r.pool.admit(big, &r.view, "peer-c")), "verify_backlog") << "past the byte bound with what waits";
    // Bytes per sender: peer-a's two waiting take its whole share.
    r.pool.set_script_job_limits(100, 100, 1'000'000, 2 * small);
    EXPECT_EQ(code_of(r.pool.admit(op_true_spend(), &r.view, "peer-a")), "verify_backlog") << "peer-a's bytes";
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-d")) << "another sender's still go in";
    gate.open(1'000'000);
    r.pool.wait_scripts_idle();
    r.pool.set_script_job_limits(100, 100, vsize_of(big));
    EXPECT_FALSE(r.pool.admit(big, &r.view, "peer-c")) << "alone it fits";
    r.pool.wait_scripts_idle();
}

// The live local daemon (set_relay_protected) is bounded by the queue's
// totals only: past the per-sender bound its txs still go in, up to
// MAX_SCRIPT_JOBS. Not live, it is bounded like any sender.
TEST(MempoolScriptVerify, TheLiveLocalDaemonIsBoundedByTheTotalsOnly)
{
    Gate gate;
    Rig r(false, gate.fn());
    OpenGateAtExit open_at_exit{gate};
    uint8_t tag = 0;
    auto op_true_spend = [&]() {
        const uint256 f = coin_txid(0xe9, ++tag);
        r.view.add_coin(Outpoint(f, 0), op_true_coin(COIN, LTC_TIP - 200));
        return spend(f, 0, COIN - 10'000, tag);
    };
    const std::string daemon = "127.0.0.1:9333";
    r.pool.set_script_job_limits(5, 1, 1'000'000);
    ASSERT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-z"));
    gate.wait_entered(1);   // the worker holds that one; the queue is empty
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, daemon));
    EXPECT_EQ(code_of(r.pool.admit(op_true_spend(), &r.view, daemon)), "verify_backlog")
        << "not live: bounded per sender";
    r.pool.set_relay_protected(daemon);
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, daemon)) << "live: past the per-sender bound";
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, daemon));
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-a"));
    EXPECT_EQ(code_of(r.pool.admit(op_true_spend(), &r.view, "peer-a")), "verify_backlog")
        << "another sender is bounded";
    EXPECT_FALSE(r.pool.admit(op_true_spend(), &r.view, daemon));   // five wait
    EXPECT_EQ(code_of(r.pool.admit(op_true_spend(), &r.view, daemon)), "verify_backlog") << "the total bound";
    gate.open(1'000'000);
    r.pool.wait_scripts_idle();
}

// A check the pool queues itself (a tx priced after admission) names the
// tx's sender: the sender's bound applies, and a check that does not fit
// leaves the tx unchecked, taken again at the next block.
TEST(MempoolScriptVerify, ACheckQueuedLaterNamesItsSender)
{
    Gate gate;
    Rig r(false, gate.fn());
    OpenGateAtExit open_at_exit{gate};
    r.pool.set_script_job_limits(100, 1, 1'000'000);
    const uint256 f = coin_txid(0xeb, 0);
    sf::SpendSpec s;
    s.kind = Kind::p2pkh;
    s.seed = 1;
    s.amount = COIN;
    s.prevouts = {pv(f, 0)};
    s.outputs = {{Kind::p2pkh, 0x7c, COIN - 10'000}};
    const auto later = tx_of(sf::signed_spend(s));
    ASSERT_FALSE(r.pool.admit(later, &r.view, "peer-a"));   // its coin unknown: no check yet
    uint8_t tag = 0;
    auto op_true_spend = [&]() {
        const uint256 g = coin_txid(0xec, ++tag);
        r.view.add_coin(Outpoint(g, 0), op_true_coin(COIN, LTC_TIP - 200));
        return spend(g, 0, COIN - 10'000, tag);
    };
    ASSERT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-z"));
    gate.wait_entered(1);   // the worker holds that one; the queue is empty
    ASSERT_FALSE(r.pool.admit(op_true_spend(), &r.view, "peer-a"));   // peer-a at its bound
    r.view.add_coin(Outpoint(f, 0), coin_at(Kind::p2pkh, 1, COIN, LTC_TIP - 200));
    r.pool.recompute_unknown_fees(&r.view);   // its check is peer-a's: past the bound
    EXPECT_FALSE(r.pool.get_entry(compute_txid(later))->check_queued) << "not queued: taken at the next block";
    EXPECT_FALSE(selected(r.pool, later));
    gate.open(2);
    r.pool.wait_scripts_idle();
    r.pool.recompute_unknown_fees(&r.view);   // the next block's pass
    gate.wait_entered(3);
    gate.open(3);
    r.pool.wait_scripts_idle();
    EXPECT_TRUE(selected(r.pool, later));
}

// A tx priced after admission whose sigop cost is above the standard bound
// (16,000) leaves the pool when its check would be queued, remembered as
// refused.
TEST(MempoolScriptVerify, ATxPricedLaterAboveTheSigopBoundLeavesThePool)
{
    Rig r(false);
    const uint256 f = coin_txid(0xea, 0);
    auto tx = spend(f, 0, COIN - 10'000, 1);
    tx.vout[0].scriptPubKey.m_data.assign(4'100, 0xac);   // 4,100 OP_CHECKSIG: a legacy sigop cost of 16,400
    ASSERT_FALSE(r.pool.admit(tx, &r.view, "peer-a"));   // its coin unknown: not counted yet
    r.view.add_coin(Outpoint(f, 0), op_true_coin(COIN, LTC_TIP - 200));
    r.pool.recompute_unknown_fees(&r.view);
    r.pool.wait_scripts_idle();
    EXPECT_FALSE(r.pool.contains(compute_txid(tx)));
    EXPECT_EQ(code_count(r.pool, Mempool::Reject::too_many_sigops), 1u);
    EXPECT_TRUE(r.pool.recently_refused(compute_wtxid(tx)));
}

// An orphan whose promotion meets the queue bound goes back to the orphans;
// the next block's retry takes it.
TEST(MempoolScriptVerify, AnOrphanMeetingTheQueueBoundStaysAnOrphan)
{
    TempDb t;
    core::coin::SyncState st;
    st.anchor_height = 0;
    st.strict = 1;
    st.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(st));
    Gate gate;
    Mempool pool(core::coin::LTC_LIMITS);
    OpenGateAtExit open_at_exit{gate};
    pool.set_utxo(t.cache.get());
    pool.set_tip_height(LTC_TIP);
    pool.set_script_flags([](uint32_t h) { return ltc::coin::ltc_script_flags(h); }, gate.fn());
    pool.set_script_job_limits(100, 1, 1'000'000);
    uint8_t tag = 0;
    auto fund = [&]() {
        const uint256 f = coin_txid(0xe6, ++tag);
        t.cache->add_coin(Outpoint(f, 0), op_true_coin(2 * COIN, LTC_TIP - 200));
        return f;
    };
    ASSERT_FALSE(pool.admit(spend(fund(), 0, COIN, 1), t.cache.get(), "peer-z"));
    gate.wait_entered(1);
    ASSERT_FALSE(pool.admit(spend(fund(), 0, COIN, 2), t.cache.get(), "peer-o"));   // peer-o at its bound
    const auto parent = spend(fund(), 0, COIN, 3);
    // Its check never runs here (it would fail: an empty scriptSig for the
    // parent's P2PKH output); only where the promotion leaves it matters.
    const auto child = spend(compute_txid(parent), 0, COIN - 10'000, 4);
    EXPECT_EQ(code_of(pool.admit(child, t.cache.get(), "peer-o")), "missing_inputs");
    ASSERT_TRUE(pool.is_orphan(compute_txid(child)));
    ASSERT_FALSE(pool.admit(parent, t.cache.get(), "peer-p"));
    EXPECT_TRUE(pool.is_orphan(compute_txid(child))) << "promotion met peer-o's bound: back to the orphans";
    EXPECT_FALSE(pool.contains(compute_txid(child)));
    gate.open(1'000'000);
    pool.wait_scripts_idle();
}

// With the relay quorum on, an orphan whose promotion meets the queue bound
// keeps its relay record when it is parked again: the next block's retry
// admits it, it is eligible and, checked, selected.
TEST(MempoolScriptVerify, AReParkedOrphanKeepsItsRelayRecord)
{
    TempDb t;
    core::coin::SyncState st;
    st.anchor_height = 0;
    st.strict = 1;
    st.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(st));
    Gate gate;
    Mempool pool(core::coin::LTC_LIMITS);
    OpenGateAtExit open_at_exit{gate};
    pool.set_utxo(t.cache.get());
    pool.set_tip_height(LTC_TIP);
    pool.set_script_flags([](uint32_t h) { return ltc::coin::ltc_script_flags(h); }, gate.fn());
    pool.enable_relay_quorum(true);
    pool.set_script_job_limits(100, 1, 1'000'000);
    uint8_t tag = 0;
    auto fund = [&]() {
        const uint256 f = coin_txid(0xed, ++tag);
        t.cache->add_coin(Outpoint(f, 0), op_true_coin(2 * COIN, LTC_TIP - 200));
        return f;
    };
    const std::string sender = "10.1.0.1:9333";
    ASSERT_FALSE(pool.admit(spend(fund(), 0, COIN, 1), t.cache.get(), "peer-z"));
    gate.wait_entered(1);
    ASSERT_FALSE(pool.admit(spend(fund(), 0, COIN, 2), t.cache.get(), sender));   // the sender at its bound
    auto parent = spend(fund(), 0, COIN, 3);
    parent.vout[0].scriptPubKey.m_data = {0x51};   // its child's check passes
    const auto child = spend(compute_txid(parent), 0, COIN - 10'000, 4);
    auto noted = [&](const MutableTransaction& tx) {   // by two network groups: eligible
        pool.note_relay(compute_wtxid(tx), sender);
        pool.note_relay(compute_wtxid(tx), "10.2.0.1:9333");
    };
    noted(parent);
    noted(child);
    EXPECT_EQ(code_of(pool.admit(child, t.cache.get(), sender)), "missing_inputs");
    ASSERT_FALSE(pool.admit(parent, t.cache.get(), "peer-p"));
    ASSERT_TRUE(pool.is_orphan(compute_txid(child))) << "its promotion met the sender's bound";
    EXPECT_TRUE(pool.relay_quorum().eligible(compute_wtxid(child))) << "its relay record is kept";
    gate.open(1'000'000);
    pool.wait_scripts_idle();
    EXPECT_EQ(pool.retry_orphans(t.cache.get()), 1) << "the next block's retry admits it";
    pool.wait_scripts_idle();
    EXPECT_TRUE(pool.contains(compute_txid(child)));
    EXPECT_TRUE(pool.relay_quorum().eligible(compute_wtxid(child)));
    EXPECT_TRUE(selected(pool, child)) << "eligible and checked";
}

// get_sorted_txs (no production caller) keeps the script rules too.
TEST(MempoolScriptVerify, GetSortedTxsKeepsTheScriptRules)
{
    core::coin::UTXOViewCache view(nullptr);
    Mempool unset(core::coin::LTC_LIMITS);
    unset.set_utxo(&view);
    unset.set_tip_height(LTC_TIP);
    unset.require_script_flags();
    const uint256 f = coin_txid(0xe7, 0);
    view.add_coin(Outpoint(f, 0), op_true_coin(COIN, LTC_TIP - 200));
    ASSERT_FALSE(unset.admit(spend(f, 0, COIN - 10'000, 1), &view));
    EXPECT_TRUE(unset.get_sorted_txs(4'000'000).empty()) << "required and not set";

    namespace fl = core::coin::script_flags;
    Rig r(false);
    const uint32_t act = LTC_TIP + 2;
    r.pool.set_script_flags(
        [act](uint32_t h) {
            const uint32_t fv = ltc::coin::ltc_script_flags(h);
            return h < act ? (fv & ~fl::TAPROOT) : fv;
        },
        core::coin::verify_tx_scripts);
    const auto tx = r.spend_of(Kind::p2pkh, 1, 0xe8);
    ASSERT_FALSE(r.pool.admit(tx, &r.view));
    r.pool.wait_scripts_idle();
    EXPECT_EQ(r.pool.get_sorted_txs(4'000'000).size(), 1u);
    r.pool.set_tip_height(LTC_TIP + 1);
    EXPECT_TRUE(r.pool.get_sorted_txs(4'000'000).empty()) << "verified under the flags below the activation";
}

// main_dgb's aux DOGE pool requires script checks (it has no feed or view
// yet; whoever adds them sets the flags).
TEST(MempoolScriptVerify, MainDgbRequiresScriptChecksOnItsDogePool)
{
    std::ifstream f(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_dgb.cpp");
    ASSERT_TRUE(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    EXPECT_NE(src.find("doge_aux_pool->require_script_flags();"), std::string::npos);
}
