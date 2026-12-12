// Startup tip event (startup_tip_event.hpp).
//
// A node restarted at the tip it stopped on gets no header tip change until
// the next block, so without this event it has no serve tip until then even
// when every restored state names that tip. The rule: the header tip-changed
// callback runs once at startup, with the branch-switch flag false, only
// when the header tip, the UTXO best block, the SML current block, the
// credit pool's block and the payee cursor all name the same block, and only
// when no real tip change came first. Anything else leaves today's
// behaviour.
//
// Three groups:
//   * the decision as a pure function, one test per state (missing and
//     different), the once-only latch and the tip-change skip;
//   * the coin-state maintainer on a restored state: the startup new_tip
//     promotes the serve tip at once when the states match, and stays
//     tip-body-pending, naming the state, when one does not; a stale header
//     tip is refused as chain-not-synced by the serve gate;
//   * source pins over main_dash: each state is read from its holder, the
//     startup call passes the branch-switch flag false, the real callback
//     marks the tip change before it runs the body, and the check runs from
//     the 1 s tick.

#include <gtest/gtest.h>

#include <impl/dash/coin/startup_tip_event.hpp>
#include <impl/dash/coin/coin_state_maintainer.hpp>
#include <impl/dash/coin/node_coin_state.hpp>
#include <impl/dash/coin/mn_state_machine.hpp>

#include <core/uint256.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

using dash::coin::CoinStateMaintainer;
using dash::coin::MNState;
using dash::coin::NodeCoinState;
using dash::coin::StartupBlockRef;
using dash::coin::StartupTipDecision;
using dash::coin::StartupTipEvent;
using dash::coin::StartupTipLegs;
using dash::coin::decide_startup_tip_event;

namespace {

constexpr uint32_t kH            = 2'586'452;
constexpr uint8_t  kPubkeyVer    = 76;
constexpr uint8_t  kP2shVer      = 16;
constexpr uint32_t kBits         = 0x1b104be3u;
constexpr uint32_t kMtp          = 1'700'000'000u;
constexpr uint32_t kCurtime      = 1'700'000'123u;
constexpr uint32_t kVersion      = 0x20000000u;

uint256 hash_of(uint8_t base)
{
    uint256 h;
    std::array<uint8_t, 32> p{};
    for (size_t i = 0; i < 32; ++i) p[i] = static_cast<uint8_t>(base + i);
    std::memcpy(h.data(), p.data(), 32);
    return h;
}

const uint256 kTip   = hash_of(0x51);
const uint256 kOther = hash_of(0x77);

StartupTipLegs all_at_tip()
{
    StartupTipLegs l;
    l.header_tip   = StartupBlockRef{kTip, kH};
    l.utxo_best    = StartupBlockRef{kTip, kH};
    l.sml          = StartupBlockRef{kTip, kH};
    l.credit_pool  = StartupBlockRef{kTip, kH};
    l.payee_cursor = kH;
    l.peer_tip_height = kH;
    return l;
}

std::vector<std::pair<uint256, MNState>> one_mn()
{
    MNState s;
    s.isValid = true;
    s.nRegisteredHeight = 2'300'000;
    s.nLastPaidHeight = 0;
    std::vector<unsigned char> script{0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i) script.push_back(static_cast<unsigned char>(0x30 + i));
    script.push_back(0x88);
    script.push_back(0xac);
    s.scriptPayout.m_data = script;
    s.payoutSplitProvenance = MNState::SPLIT_KNOWN;
    return {{hash_of(0x01), s}};
}

std::string main_dash_code()
{
    std::ifstream in(DASH_MAIN_SRC);
    EXPECT_TRUE(in.good()) << "cannot open " << DASH_MAIN_SRC;
    std::stringstream buf;
    buf << in.rdbuf();
    std::string code;
    std::istringstream lines(buf.str());
    for (std::string line; std::getline(lines, line);) {
        const auto c = line.find("//");
        code += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    return code;
}

} // namespace

// ── The decision ─────────────────────────────────────────────────────────

TEST(DashStartupTipEvent, AllFiveStatesAtTheHeaderTipFire)
{
    const StartupTipDecision d = decide_startup_tip_event(all_at_tip(), false);
    EXPECT_TRUE(d.fire);
    EXPECT_STREQ(d.reason, "fire");
}

TEST(DashStartupTipEvent, NoHeaderTipDoesNotFire)
{
    StartupTipLegs l = all_at_tip();
    l.header_tip.reset();
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    l = all_at_tip();
    l.header_tip->hash = uint256::ZERO;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "no-header-tip");
}

TEST(DashStartupTipEvent, PeerTipUnknownOrAboveDoesNotFire)
{
    StartupTipLegs l = all_at_tip();
    l.peer_tip_height = 0;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "peer-tip-unknown");

    l.peer_tip_height = kH + 1;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "peer-tip-above");

    // A peer at the tip, or one still behind it, does not hold the event.
    l.peer_tip_height = kH;
    EXPECT_TRUE(decide_startup_tip_event(l, false).fire);
    l.peer_tip_height = kH - 5;
    EXPECT_TRUE(decide_startup_tip_event(l, false).fire);
}

TEST(DashStartupTipEvent, SyncedButStaleTipWithAPeerAboveDoesNotFire)
{
    // A node down for an hour: every restored state names its tip, and the
    // tip is young enough for the header-chain sync check (under 24 h), so
    // nothing else refuses it. The peers are 24 blocks ahead.
    StartupTipLegs l = all_at_tip();
    l.peer_tip_height = kH + 24;
    StartupTipEvent ev;
    const StartupTipDecision d = ev.take(l);
    EXPECT_FALSE(d.fire) << "a tip the network has moved past must not be promoted";
    EXPECT_STREQ(d.reason, "peer-tip-above");
}

TEST(DashStartupTipEvent, UtxoBestMissingOrElsewhereDoesNotFire)
{
    StartupTipLegs l = all_at_tip();
    l.utxo_best.reset();
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "no-utxo-best");
    l = all_at_tip();
    l.utxo_best->height = kH - 1;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "utxo-best-differs");
    l = all_at_tip();
    l.utxo_best->hash = kOther;   // same height, another block
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
}

TEST(DashStartupTipEvent, SmlMissingOrElsewhereDoesNotFire)
{
    StartupTipLegs l = all_at_tip();
    l.sml.reset();
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "no-sml");
    l = all_at_tip();
    l.sml->height = kH - 1;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "sml-differs");
    l = all_at_tip();
    l.sml->hash = kOther;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
}

TEST(DashStartupTipEvent, CreditPoolMissingOrElsewhereDoesNotFire)
{
    StartupTipLegs l = all_at_tip();
    l.credit_pool.reset();
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "no-credit-pool");
    l = all_at_tip();
    l.credit_pool->height = kH - 1;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "credit-pool-differs");
    l = all_at_tip();
    l.credit_pool->hash = kOther;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
}

TEST(DashStartupTipEvent, PayeeCursorMissingOrElsewhereDoesNotFire)
{
    StartupTipLegs l = all_at_tip();
    l.payee_cursor.reset();
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "no-payee-cursor");
    l = all_at_tip();
    l.payee_cursor = kH - 1;
    EXPECT_FALSE(decide_startup_tip_event(l, false).fire);
    EXPECT_STREQ(decide_startup_tip_event(l, false).reason, "payee-cursor-differs");
}

TEST(DashStartupTipEvent, ARealTipChangeFirstSkipsIt)
{
    const StartupTipDecision d = decide_startup_tip_event(all_at_tip(), true);
    EXPECT_FALSE(d.fire);
    EXPECT_STREQ(d.reason, "tip-changed-before-the-check");

    StartupTipEvent ev;
    ev.note_tip_change();
    EXPECT_FALSE(ev.take(all_at_tip()).fire);
}

TEST(DashStartupTipEvent, TheCheckRunsOnce)
{
    StartupTipEvent ev;
    EXPECT_FALSE(ev.checked());
    EXPECT_TRUE(ev.take(all_at_tip()).fire);
    EXPECT_TRUE(ev.checked());
    const StartupTipDecision again = ev.take(all_at_tip());
    EXPECT_FALSE(again.fire) << "a second check must not fire a second event";
    EXPECT_STREQ(again.reason, "already-checked");

    // A first check that does not fire is final too.
    StartupTipEvent ev2;
    StartupTipLegs l = all_at_tip();
    l.credit_pool->height = kH - 1;
    EXPECT_FALSE(ev2.take(l).fire);
    EXPECT_FALSE(ev2.take(all_at_tip()).fire);
}

TEST(DashStartupTipEvent, TheLogLineNamesEveryState)
{
    StartupTipLegs l = all_at_tip();
    l.sml->hash = kOther;
    l.payee_cursor.reset();
    EXPECT_EQ(dash::coin::describe_startup_legs(l),
              "header=" + std::to_string(kH) + " peer=" + std::to_string(kH)
                  + " utxo=" + std::to_string(kH)
                  + " sml=" + std::to_string(kH) + "! cp=" + std::to_string(kH)
                  + " payee=-");
}

// ── The coin-state maintainer on a restored state ───────────────────────
//
// What main_dash restores on a restart at the tip (SML hash and height,
// credit pool, a payee set as of the tip), then the new_tip the startup
// event fires through the tip-changed callback.

namespace {

struct Restored {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    int dirty{0};

    Restored(uint32_t sml_h, const uint256& sml_hash,
             uint32_t cp_h, const uint256& cp_hash,
             uint32_t payee_as_of)
    {
        m.set_body_first_serve_tip(true);
        st.set_require_fresh_credit_pool(true);
        m.set_on_state_dirty([this] { ++dirty; });
        st.set_sml_current_hash(sml_hash);
        m.restore_sml_height(sml_h);
        st.set_credit_pool(111'000'000LL, cp_hash, static_cast<int32_t>(cp_h));
        m.restore_credit_pool(111'000'000LL, cp_h);
        m.on_mn_list_update(one_mn(), payee_as_of, "mn-ckpt");
    }

    void startup_new_tip()
    {
        m.on_new_tip(kH, kTip, kBits, kMtp, kPubkeyVer, kP2shVer, kCurtime,
                     kVersion);
    }
};

} // namespace

TEST(DashStartupTipEvent, RestoredStatesAtTheTipPromoteTheServeTipAtOnce)
{
    Restored r(kH, kTip, kH, kTip, kH);
    ASSERT_EQ(r.m.serve_tip_height(), 0u) << "no serve tip before any new_tip";
    const int dirty_before = r.dirty;
    r.startup_new_tip();
    EXPECT_EQ(r.m.serve_tip_height(), kH)
        << "every derived state is at the tip: the startup new_tip promotes";
    EXPECT_FALSE(r.m.tip_body_pending());
    EXPECT_GT(r.dirty, dirty_before) << "the promotion re-issues work";
}

TEST(DashStartupTipEvent, CreditPoolOneBehindStaysPendingOnTheCreditPool)
{
    Restored r(kH, kTip, kH - 1, kOther, kH);
    r.startup_new_tip();
    EXPECT_EQ(r.m.serve_tip_height(), 0u);
    EXPECT_TRUE(r.m.tip_body_pending());
    EXPECT_STREQ(r.st.tip_body_pending_axis(), "credit-pool-seed");
}

TEST(DashStartupTipEvent, PayeeCursorOneBehindStaysPendingOnThePayeeCursor)
{
    Restored r(kH, kTip, kH, kTip, kH - 1);
    r.startup_new_tip();
    EXPECT_EQ(r.m.serve_tip_height(), 0u);
    EXPECT_TRUE(r.m.tip_body_pending());
    EXPECT_STREQ(r.st.tip_body_pending_axis(), "payee-cursor");
}

TEST(DashStartupTipEvent, SmlAtAnotherBlockStaysPendingOnTheSml)
{
    Restored r(kH, kOther, kH, kTip, kH);
    r.startup_new_tip();
    EXPECT_EQ(r.m.serve_tip_height(), 0u);
    EXPECT_TRUE(r.m.tip_body_pending());
    EXPECT_STREQ(r.st.tip_body_pending_axis(), "sml-currency");
}

TEST(DashStartupTipEvent, StaleHeaderTipIsRefusedAsChainNotSynced)
{
    Restored r(kH, kTip, kH, kTip, kH);
    r.st.set_chain_synced_fn([] { return false; });
    r.startup_new_tip();
    ASSERT_EQ(r.m.serve_tip_height(), kH);
    ASSERT_TRUE(r.st.populated());
    EXPECT_EQ(r.st.describe_decline().cause, "chain-not-synced")
        << "a node down for hours restores a stale tip: the serve gate refuses"
           " it until headers catch up";
}

// ── Source pins over main_dash ──────────────────────────────────────────

TEST(DashStartupTipEvent, MainDashFiresTheSameCallbackOnceWithoutABranchSwitch)
{
    const std::string code = main_dash_code();

    // The callback body is one named object, and HeaderChain gets a wrapper
    // that marks the real tip change before running it.
    const auto made = code.find("on_header_tip = std::make_shared<dash::coin::HeaderChain::TipChangedCallback>(");
    ASSERT_NE(made, std::string::npos);
    const auto wrap = code.find("header_chain->set_on_tip_changed(", made);
    ASSERT_NE(wrap, std::string::npos);
    const auto mark = code.find("st->note_tip_change();", wrap);
    const auto run  = code.find("(*cb)(old_tip, old_height, new_tip, new_height, branch_switch);", wrap);
    ASSERT_NE(mark, std::string::npos);
    ASSERT_NE(run, std::string::npos);
    EXPECT_LT(mark, run) << "the tip change is marked before the body runs";
    EXPECT_LT(run - wrap, 600u);
    EXPECT_EQ(code.find("header_chain->set_on_tip_changed(", wrap + 1), std::string::npos)
        << "one tip-changed callback";

    // The startup call: the same object, the header tip as both tips, no branch switch.
    const auto take = code.find("startup_tip.take(legs)");
    ASSERT_NE(take, std::string::npos);
    const auto fire = code.find("(*on_header_tip)(legs.header_tip->hash, legs.header_tip->height,", take);
    ASSERT_NE(fire, std::string::npos);
    const auto args_end = code.find(");", fire);
    ASSERT_NE(args_end, std::string::npos);
    const std::string call = code.substr(fire, args_end - fire);
    EXPECT_NE(call.find("legs.header_tip->hash, legs.header_tip->height,"), std::string::npos);
    EXPECT_NE(call.find("false"), std::string::npos) << "the branch-switch flag must be false";
    EXPECT_EQ(call.find("true"), std::string::npos) << "the branch-switch flag must be false";
    EXPECT_EQ(code.find("(*on_header_tip)(", fire + 1), std::string::npos)
        << "one startup call site";

    // Checked from the 1 s tick, only with a handshaked coin peer.
    const auto guard = code.rfind("coin_p2p->handshaked_peer_count() == 0", take);
    ASSERT_NE(guard, std::string::npos);
    EXPECT_LT(take - guard, 2500u);

    // Each state is read from its holder.
    const auto legs_begin = code.rfind("dash::coin::StartupTipLegs legs;", take);
    ASSERT_NE(legs_begin, std::string::npos);
    ASSERT_LT(guard, legs_begin);
    const std::string build = code.substr(legs_begin, take - legs_begin);
    for (const char* src : {
             "legs.header_tip = dash::coin::StartupBlockRef{t->hash, t->height};",
             "legs.peer_tip_height = header_chain->peer_tip_height();",
             "utxo_lane.cache()->get_best_block(),",
             "utxo_lane.cache()->get_best_height()};",
             "!cs.sml_current_hash().IsNull() && maintainer->sml_height_paired()",
             "cs.sml_current_hash(), maintainer->sml_current_height()};",
             "cs.credit_pool_current_hash(),",
             "static_cast<uint32_t>(cs.credit_pool_height())};",
             "if (!cs.mnstates().entries().empty())",
             "legs.payee_cursor = cs.mnstates().last_applied_height();",
             "mn_ckpt_lane->cursor_restored()",
             "legs.payee_cursor = mn_ckpt_lane->restored_at();"})
        EXPECT_NE(build.find(src), std::string::npos) << src;
    // The payee machine's height while it holds a set; the restored MN
    // checkpoint cursor only before that.
    EXPECT_LT(build.find("legs.payee_cursor = cs.mnstates().last_applied_height();"),
              build.find("legs.payee_cursor = mn_ckpt_lane->restored_at();"));
    const auto tick = code.find("maintainer->on_clock_tick();");
    ASSERT_NE(tick, std::string::npos);
    const auto call_site = code.find("startup_tip_check();", tick);
    ASSERT_NE(call_site, std::string::npos);
    EXPECT_LT(call_site - tick, 120u);
}
