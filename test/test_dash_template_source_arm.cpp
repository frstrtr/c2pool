// SPDX-License-Identifier: AGPL-3.0-or-later
//
// D-DASH.1 KATs: a c2pool-dash node reports the template arm that actually
// served its current template. The MiningInterface cases publish through the
// same dash::publish_served_arm main_dash.cpp binds and read the REAL
// /local_stats, /web/currency_info and /api/node_topology with NO coin node
// attached, as in production. The DASHWorkSource cases drive the REAL
// resource_template_now through that binding: the dashd arm, the embedded
// arm, the GBT-xcheck swap, an empty or zero-prev template, and a sourcing
// exception. The source guards pin what a test cannot drive: the single
// publication point (it also covers the resolve_threw exit), the main_dash
// wiring, the shutdown order and the dashboard note.

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <impl/dash/coin/embedded_gbt.hpp>          // encode_cbtx
#include <impl/dash/coin/node_coin_state.hpp>
#include <impl/dash/coin/vendor/cbtx.hpp>
#include <impl/dash/coin/vendor/simplifiedmns.hpp>
#include <impl/dash/stratum/work_source.hpp>
#include <impl/dash/template_source_arm.hpp>

namespace {

using Arm = core::MiningInterface::ServedArm;

std::unique_ptr<core::MiningInterface> make_mi(bool acceptor = true)
{
    auto mi = std::make_unique<core::MiningInterface>(/*testnet=*/false, /*node=*/nullptr,
                                                      c2pool::address::Blockchain::DASH);
    if (acceptor) mi->set_stratum_hashrate_fn([]() { return 0.0; });
    return mi;
}

// The primary coin row of the generic /api/node_topology (no hook wired).
nlohmann::json topology_primary(core::MiningInterface& mi)
{
    const auto t = mi.rest_node_topology();
    for (const auto& c : t["coins"])
        if (c.value("primary", false)) return c;
    return nlohmann::json::object();
}

bool currency_embedded(core::MiningInterface& mi)
{
    return mi.rest_web_currency_info().at("embedded").get<bool>();
}

// An attached coin node that reports an embedded template source.
struct EmbeddedCoinNode : public core::coin::ICoinNode {
    core::coin::WorkView get_work_view() override { core::coin::WorkView v; return v; }
    bool submit_block_hex(const std::string&, bool) override { return false; }
    bool is_embedded() const override { return true; }
    bool has_rpc() const override { return false; }
};

// The binding main_dash.cpp installs on the work source.
void bind_served_arm(dash::stratum::DASHWorkSource& ws, core::MiningInterface& mi)
{
    ws.set_on_served_arm_fn([&mi](bool embedded_arm_selected, bool no_work) {
        dash::publish_served_arm(mi, embedded_arm_selected, no_work);
    });
}

bool accept_block(const std::vector<unsigned char>&, uint32_t, bool) { return true; }

constexpr uint32_t kBits    = 0x1e0ffff0u;
constexpr uint32_t kCurtime = 1751000000u;
constexpr int32_t  kVersion = 0x20000000;

// A mineable dashd template (the rich_work fixture of
// test_dash_stratum_work_source.cpp): non-zero bits, a real prev-block, a
// masternode payment and a two-entry tx set.
dash::coin::DashWorkData dashd_work()
{
    dash::coin::DashWorkData w;
    w.m_version = kVersion;
    w.m_previous_block.SetHex(
        "000000000000001b2f8c9e5a1d4b3c6e7f8091a2b3c4d5e6f708192a3b4c5d6e");
    w.m_height         = 424242u;
    w.m_coinbase_value = 271570414ULL;
    w.m_bits           = kBits;
    w.m_curtime        = kCurtime;
    dash::coin::PackedPayment mn;
    mn.payee  = "!76a914" + std::string(40, '2') + "88ac";   // P2PKH, 0x22 pkh
    mn.amount = 100000000ULL;
    w.m_packed_payments.push_back(mn);
    w.m_payment_amount = mn.amount;
    uint256 t1, t2;
    t1.SetHex(std::string(64, '1'));
    t2.SetHex(std::string(64, '2'));
    w.m_tx_hashes   = {t1, t2};
    w.m_tx_data_hex = {"aa01", "bb02"};
    return w;
}

// The coin state of the GBT-xcheck KATs (test_dash_stratum_work_source.cpp,
// GbtXcheckServesDashdOnCreditPoolMismatch): on testnet its embedded arm
// serves a mineable template at kEmbeddedPrevHeight + 1.
const char* const kEmbeddedPrevHashHex =
    "0000000000000000abcdef0123456789abcdef0123456789abcdef0123456789";
constexpr uint32_t kEmbeddedPrevHeight = 500000u;
constexpr int64_t  kCreditSeed         = 500000000LL;

std::unique_ptr<dash::coin::NodeCoinState> make_embedded_cs()
{
    auto cs = std::make_unique<dash::coin::NodeCoinState>();
    uint256 emb_prev; emb_prev.SetHex(kEmbeddedPrevHashHex);
    dash::coin::vendor::CSimplifiedMNListEntry e1;
    e1.proRegTxHash.SetHex(std::string(64, '4'));
    e1.confirmedHash.SetHex(std::string(64, '5'));
    e1.isValid = true;
    cs->sml().mnList = {e1};
    cs->sml().sort();
    cs->set_have_sml(true);
    cs->set_sml_current_hash(emb_prev);
    cs->set_require_sml(true);
    cs->set_require_fresh_credit_pool(true);
    cs->set_credit_pool(kCreditSeed, emb_prev, static_cast<int32_t>(kEmbeddedPrevHeight));
    cs->set_tip(kEmbeddedPrevHeight, emb_prev, kBits, 1'700'000'000u,
                76, 16, kCurtime, static_cast<uint32_t>(kVersion));
    return cs;
}

std::string read_file(const char* path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream buf; buf << in.rdbuf();
    return buf.str();
}

std::string code_without_comments(const char* path)
{
    std::string src = read_file(path);
    for (auto b = src.find("/*"); b != std::string::npos; b = src.find("/*", b)) {
        const auto e = src.find("*/", b + 2);
        src.erase(b, e == std::string::npos ? std::string::npos : e + 2 - b);
    }
    std::string code;
    std::istringstream lines(src);
    for (std::string line; std::getline(lines, line);) {
        const auto c = line.find("//");
        code += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    return code;
}

std::string squeezed(const std::string& s)
{
    std::string out;
    bool space = false;
    for (char ch : s) {
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') { space = true; continue; }
        if (space && !out.empty()) out += ' ';
        space = false;
        out += ch;
    }
    return out;
}

size_t count_of(const std::string& hay, const std::string& needle)
{
    size_t n = 0;
    for (auto at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + 1)) ++n;
    return n;
}

} // namespace

// ── MiningInterface: the published arm decides every surface ──────────────

TEST(DashTemplateSource, A_EmbeddedServeReportsEmbedded)
{
    auto mi = make_mi();
    dash::publish_served_arm(*mi, /*embedded_arm_selected=*/true, /*no_work=*/false);
    EXPECT_EQ(mi->served_arm(), Arm::Embedded);
    auto r = mi->rest_local_stats();
    EXPECT_EQ(r["template_source"], "embedded");
    EXPECT_EQ(r["node_role"], "mining");
    EXPECT_EQ(r["node_role_basis"], "stratum");
    EXPECT_TRUE(currency_embedded(*mi));
    EXPECT_TRUE(topology_primary(*mi).value("embedded", false));

    mi->set_coin_rpc_available(true);  // dashd configured as the fallback arm
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "embedded+rpc");
}

TEST(DashTemplateSource, B_DashdArmIsRpcAndClearsEmbedded)
{
    EXPECT_EQ(dash::classify_served_arm(false, false), dash::ServedArm::DashdFallback);
    EXPECT_EQ(dash::classify_served_arm(true, false), dash::ServedArm::Embedded);

    // No RPC flag set: the served arm alone says the dashd arm served.
    auto bare = make_mi();
    dash::publish_served_arm(*bare, /*embedded_arm_selected=*/false, /*no_work=*/false);
    EXPECT_EQ(bare->served_arm(), Arm::DashdFallback);
    auto r = bare->rest_local_stats();
    EXPECT_EQ(r["template_source"], "rpc");
    EXPECT_EQ(r["node_role"], "mining");
    EXPECT_EQ(r["node_role_basis"], "stratum");
    EXPECT_FALSE(currency_embedded(*bare));

    auto mi = make_mi();
    mi->set_coin_rpc_available(true);
    dash::publish_served_arm(*mi, true, false);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "embedded+rpc");

    dash::publish_served_arm(*mi, false, false);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "rpc")
        << "a dashd-fallback serve is not an embedded serve";
    EXPECT_FALSE(currency_embedded(*mi));
    EXPECT_FALSE(topology_primary(*mi).value("embedded", true));

    dash::publish_served_arm(*mi, true, false);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "embedded+rpc")
        << "the arm follows every re-source";
}

TEST(DashTemplateSource, C_NoWorkIsAnIdleMiningNodeNotARelay)
{
    auto mi = make_mi();

    // Nothing sourced yet: unknown, and an unknown must not read as a relay.
    auto before = mi->rest_local_stats();
    EXPECT_EQ(mi->served_arm(), Arm::Unset);
    EXPECT_TRUE(before["template_source"].is_null());
    EXPECT_EQ(before["node_role"], "mining");
    EXPECT_EQ(before["node_role_basis"], "stratum");

    dash::publish_served_arm(*mi, true, false);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "embedded");

    // Set-gap: the embedded arm was selected but produced no mineable work.
    dash::publish_served_arm(*mi, /*embedded_arm_selected=*/true, /*no_work=*/true);
    EXPECT_EQ(mi->served_arm(), Arm::None);
    auto r = mi->rest_local_stats();
    EXPECT_EQ(r["template_source"], "none");
    EXPECT_EQ(r["node_role"], "mining")
        << "connected miners on a declining node are idle, not on a relay";
    EXPECT_EQ(r["node_role_basis"], "no_work");
    EXPECT_FALSE(currency_embedded(*mi));
    EXPECT_FALSE(topology_primary(*mi).value("embedded", true));
    EXPECT_EQ(dash::classify_served_arm(true, true), dash::ServedArm::None);
    EXPECT_EQ(dash::classify_served_arm(false, true), dash::ServedArm::None);

    // Without a Stratum acceptor the node is a relay whatever the arm.
    auto relay = make_mi(/*acceptor=*/false);
    dash::publish_served_arm(*relay, false, true);
    auto rr = relay->rest_local_stats();
    EXPECT_EQ(rr["node_role"], "relay");
    EXPECT_EQ(rr["node_role_basis"], "no_stratum");
}

TEST(DashTemplateSource, C2_RpcCredsNeverTurnNoWorkIntoRpc)
{
    auto mi = make_mi();
    mi->set_coin_rpc_available(true);   // --coin-rpc creds resolved at startup
    dash::publish_served_arm(*mi, false, false);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "rpc");

    // The dashd template came back empty (or self-validation zeroed its bits).
    dash::publish_served_arm(*mi, /*embedded_arm_selected=*/false, /*no_work=*/true);
    auto r = mi->rest_local_stats();
    EXPECT_EQ(r["template_source"], "none")
        << "a configured RPC is not a served template";
    EXPECT_EQ(r["node_role"], "mining");
    EXPECT_EQ(r["node_role_basis"], "no_work");
    const auto ci = mi->rest_web_currency_info();
    EXPECT_TRUE(ci.value("has_rpc", false)) << "has_rpc stays the configured RPC";
    EXPECT_FALSE(ci.value("embedded", true));

    dash::publish_served_arm(*mi, true, true);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "none");
}

// The unset tri-state is the old optional unset, and the one static caller
// (BIP-110, always true) is unchanged.
TEST(DashTemplateSource, D_UnsetAndStaticCallersKeepTheirOutput)
{
    auto unset = make_mi();
    EXPECT_EQ(unset->served_arm(), Arm::Unset);
    EXPECT_TRUE(unset->rest_local_stats()["template_source"].is_null());
    EXPECT_FALSE(currency_embedded(*unset));
    unset->set_coin_rpc_available(true);
    EXPECT_EQ(unset->rest_local_stats()["template_source"], "rpc");

    auto static_true = make_mi();
    static_true->set_embedded_display(true);
    auto r = static_true->rest_local_stats();
    EXPECT_EQ(r["template_source"], "embedded");
    EXPECT_EQ(r["node_role_basis"], "stratum");
    EXPECT_TRUE(currency_embedded(*static_true));
    EXPECT_TRUE(topology_primary(*static_true).value("embedded", false));
}

// A set false override is a value, not unset: it wins over an attached coin
// node. A published arm wins over both.
TEST(DashTemplateSource, D2_SetFalseOverrideWinsOverTheCoinNode)
{
    auto mi = make_mi();
    EmbeddedCoinNode coin;
    mi->set_coin_node(&coin);
    EXPECT_TRUE(currency_embedded(*mi)) << "no override: the coin node decides";
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "embedded");

    mi->set_embedded_display(false);
    EXPECT_FALSE(currency_embedded(*mi))
        << "a set false override must not fall back to the coin node";
    EXPECT_FALSE(topology_primary(*mi).value("embedded", true));
    auto r = mi->rest_local_stats();
    EXPECT_EQ(r["template_source"], "none");
    EXPECT_EQ(r["node_role"], "relay");
    EXPECT_EQ(r["node_role_basis"], "no_template_source")
        << "the coin-node verdict is unchanged";

    dash::publish_served_arm(*mi, true, false);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "embedded");
    EXPECT_TRUE(currency_embedded(*mi));
    mi->set_coin_node(nullptr);
}

// Meaningful under the data-race check (TSan): the stratum-thread writer and
// the HTTP-thread reader share only the atomic arm.
TEST(DashTemplateSource, E_StratumWriterAndHttpReaderConcurrentAccess)
{
    auto mi = make_mi();
    std::atomic<bool> stop{false};
    std::thread writer([&] {
        for (int i = 0; !stop.load(); ++i)
            dash::publish_served_arm(*mi, i % 2 == 0, i % 3 == 0);
    });
    bool all_known = true;
    for (int i = 0; i < 200; ++i) {
        const auto ts = mi->rest_local_stats()["template_source"];
        if (!(ts == "embedded" || ts == "rpc" || ts == "none" || ts.is_null()))
            all_known = false;
    }
    stop.store(true);
    writer.join();
    EXPECT_TRUE(all_known);
}

// ── DASHWorkSource: the REAL re-source publishes its final arm ─────────────

TEST(DashTemplateSource, F_WorkSourcePublishesTheDashdArm)
{
    auto mi = make_mi();
    dash::coin::NodeCoinState cs;   // unpopulated: the dashd arm serves
    dash::stratum::DASHWorkSource ws(cs, [] { return dashd_work(); });
    bind_served_arm(ws, *mi);
    EXPECT_EQ(mi->served_arm(), Arm::Unset) << "nothing sourced yet";

    ASSERT_FALSE(ws.get_current_work_template().empty());
    EXPECT_EQ(mi->served_arm(), Arm::DashdFallback);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "rpc");
}

TEST(DashTemplateSource, G_WorkSourcePublishesTheEmbeddedArm)
{
    auto mi = make_mi();
    auto cs = make_embedded_cs();
    dash::stratum::DASHWorkSource ws(*cs, [] { return dash::coin::DashWorkData{}; },
                                     accept_block, core::stratum::StratumConfig{},
                                     /*is_testnet=*/true);
    bind_served_arm(ws, *mi);

    ASSERT_FALSE(ws.get_current_work_template().empty());
    ASSERT_EQ(ws.embedded_arm_status_json().value("arm", std::string{}), "EMBEDDED");
    EXPECT_EQ(mi->served_arm(), Arm::Embedded);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "embedded");
    EXPECT_TRUE(currency_embedded(*mi));
}

// The embedded arm is SELECTED (arm.is_embedded) and the GBT-xcheck backstop
// then serves dashd's template: the published arm is the served one.
TEST(DashTemplateSource, H_XcheckSwapPublishesTheServedArmNotTheSelectedOne)
{
    auto mi = make_mi();
    auto cs = make_embedded_cs();
    uint256 emb_prev; emb_prev.SetHex(kEmbeddedPrevHashHex);
    const int64_t dashd_credit = kCreditSeed + 424242LL;
    auto fallback = [&]() -> dash::coin::DashWorkData {
        dash::coin::DashWorkData w;
        w.m_height         = kEmbeddedPrevHeight + 1;
        w.m_previous_block = emb_prev;
        w.m_bits           = kBits;
        w.m_version        = static_cast<uint32_t>(kVersion);
        w.m_curtime        = kCurtime;
        dash::coin::vendor::CCbTx cb;
        cb.nVersion          = dash::coin::vendor::CCbTx::VERSION_CLSIG_AND_BALANCE;
        cb.nHeight           = static_cast<int32_t>(kEmbeddedPrevHeight + 1);
        cb.creditPoolBalance = dashd_credit;
        w.m_coinbase_payload = dash::coin::encode_cbtx(cb);
        return w;
    };
    dash::stratum::DASHWorkSource ws(*cs, fallback, accept_block,
                                     core::stratum::StratumConfig{},
                                     /*is_testnet=*/true);
    ws.set_gbt_xcheck(true);
    bind_served_arm(ws, *mi);

    ASSERT_FALSE(ws.get_current_work_template().empty());
    const auto st = ws.embedded_arm_status_json();
    ASSERT_EQ(st.value("no_work_reason", std::string{}), "gbt-xcheck-creditpool-mismatch")
        << "fixture: the embedded arm was selected and the backstop swapped it";
    EXPECT_EQ(mi->served_arm(), Arm::DashdFallback);
    EXPECT_EQ(mi->rest_local_stats()["template_source"], "rpc");
    EXPECT_FALSE(currency_embedded(*mi));
}

TEST(DashTemplateSource, I_UnmineableTemplatePublishesNoWork)
{
    // Unarmed dashd arm: the empty set-gap template (zero bits).
    {
        auto mi = make_mi();
        dash::coin::NodeCoinState cs;
        dash::stratum::DASHWorkSource ws(cs, [] { return dash::coin::DashWorkData{}; });
        bind_served_arm(ws, *mi);
        EXPECT_TRUE(ws.get_current_work_template().empty());
        EXPECT_EQ(mi->served_arm(), Arm::None);
        auto r = mi->rest_local_stats();
        EXPECT_EQ(r["template_source"], "none");
        EXPECT_EQ(r["node_role"], "mining");
        EXPECT_EQ(r["node_role_basis"], "no_work");
        mi->set_coin_rpc_available(true);
        EXPECT_EQ(mi->rest_local_stats()["template_source"], "none");
    }
    // Non-zero bits on a null prev-block: not mineable either.
    {
        auto mi = make_mi();
        dash::coin::NodeCoinState cs;
        dash::stratum::DASHWorkSource ws(cs, [] {
            auto w = dashd_work();
            w.m_previous_block = uint256::ZERO;
            return w;
        });
        bind_served_arm(ws, *mi);
        EXPECT_TRUE(ws.get_current_work_template().empty());
        EXPECT_EQ(mi->served_arm(), Arm::None);
    }
}

// dashd down or in IBD: the dashd arm throws. The re-source serves nothing,
// so the arm of the previous template must not stay on display.
TEST(DashTemplateSource, J_ThrowingSourcePublishesNoWork)
{
    auto mi = make_mi();
    dash::coin::NodeCoinState cs;
    bool fail = false;
    dash::stratum::DASHWorkSource ws(cs, [&fail]() -> dash::coin::DashWorkData {
        if (fail) throw std::runtime_error("kat: getblocktemplate failed");
        return dashd_work();
    });
    bind_served_arm(ws, *mi);
    ASSERT_FALSE(ws.get_current_work_template().empty());
    ASSERT_EQ(mi->served_arm(), Arm::DashdFallback);

    fail = true;
    ws.invalidate_template_cache("kat: dashd down");
    EXPECT_TRUE(ws.get_current_work_template().empty());
    EXPECT_EQ(mi->served_arm(), Arm::None);
    auto r = mi->rest_local_stats();
    EXPECT_EQ(r["template_source"], "none");
    EXPECT_EQ(r["node_role_basis"], "no_work");
}

// ── Source guards ──────────────────────────────────────────────────────────

// One publication, from the final facts, reached by every exit of the
// sourcing block (resolve_threw included), outside template_mutex_ and
// before the safety brake and the store.
TEST(DashTemplateSource, K_WorkSourcePublishesOnceFromTheFinalFacts)
{
    const std::string code = code_without_comments(DASH_WORK_SOURCE_SRC);
    EXPECT_EQ(count_of(code, "on_served_arm_fn_("), 1u) << "exactly one publication";
    const std::string call = "on_served_arm_fn_(work_is_embedded, no_work_final)";
    const auto at = code.find(call);
    ASSERT_NE(at, std::string::npos)
        << "the publication passes the post-swap arm and the final no-work fact";

    const auto head = code.find("void DASHWorkSource::resource_template_now(CoinStateArm arm) const");
    ASSERT_NE(head, std::string::npos);
    ASSERT_LT(head, at);
    const std::string before = code.substr(head, at - head);
    EXPECT_EQ(before.find("return"), std::string::npos)
        << "no exit of the sourcing block may bypass the publication";
    EXPECT_EQ(before.find("template_mutex_"), std::string::npos)
        << "published outside template_mutex_";
    EXPECT_NE(before.find("if (arm.resolve_threw)"), std::string::npos);

    const auto pred = code.rfind("const bool no_work_final =", at);
    ASSERT_NE(pred, std::string::npos);
    ASSERT_GT(pred, head);
    EXPECT_EQ(squeezed(code.substr(pred, code.find(';', pred) - pred)),
              "const bool no_work_final = (work.m_bits == 0 || work.m_previous_block.IsNull())")
        << "the store's own not-mineable predicate";

    const auto brake = code.find("store_brake_may_skip(", head);
    const auto drop  = code.find("template_cache_.reset();", head);
    ASSERT_NE(brake, std::string::npos);
    ASSERT_NE(drop, std::string::npos);
    EXPECT_LT(at, brake) << "published before the safety brake";
    EXPECT_LT(at, drop) << "published before the no-work store exit";
}

TEST(DashTemplateSource, L_MainDashBindsTheArmAndTopologyReadsIt)
{
    const std::string code = code_without_comments(DASH_MAIN_SRC);
    const auto bind_at = code.find("work_source->set_on_served_arm_fn(");
    ASSERT_NE(bind_at, std::string::npos);
    const auto pub = code.find("dash::publish_served_arm(*ws->get_mining_interface(),", bind_at);
    ASSERT_NE(pub, std::string::npos);
    EXPECT_LT(pub - bind_at, 300u);
    EXPECT_NE(code.find("embedded_arm_selected, no_work);", pub), std::string::npos);

    EXPECT_NE(code.find("c[\"embedded\"] = mi->embedded_display();"), std::string::npos)
        << "the DASH topology hook reads the served-arm fact";
    EXPECT_EQ(code.find("c[\"embedded\"] = true;"), std::string::npos)
        << "the topology must not claim the embedded arm unconditionally";

    // The binding captures web_server: cleared before web_server.reset().
    const auto clr = code.find("work_source->set_on_served_arm_fn(nullptr);");
    const auto rst = code.find("web_server.reset();");
    ASSERT_NE(clr, std::string::npos);
    ASSERT_NE(rst, std::string::npos);
    EXPECT_LT(clr, rst);
}

TEST(DashTemplateSource, M_DashboardNamesTheNoWorkDecline)
{
    const std::string html = read_file(DASHBOARD_HTML_PATH);
    const auto ls = html.find("function renderLocalStats(local_stats, global_stats)");
    ASSERT_NE(ls, std::string::npos);
    const std::string local_fn = html.substr(ls, html.find("\n        function ", ls + 1) - ls);
    EXPECT_NE(local_fn.find("local_stats.node_role_basis === 'no_work'"), std::string::npos);
    EXPECT_NE(local_fn.find("window._c2poolNoWorkNote()"), std::string::npos);

    const auto h = html.find("window._c2poolNoWorkNote = function");
    ASSERT_NE(h, std::string::npos);
    const std::string helper = html.substr(h, html.find("};", h) - h);
    EXPECT_NE(helper.find("window._c2poolNoWorkReason"), std::string::npos)
        << "the note names the decline";
    EXPECT_NE(helper.find("'Decline: '"), std::string::npos);
    EXPECT_EQ(helper.find("elay"), std::string::npos) << "a no-work node is not a relay";
    EXPECT_EQ(helper.find("not a fault"), std::string::npos);
    EXPECT_EQ(helper.find(".html("), std::string::npos) << "the reason is set as text";

    const auto tp = html.find("function renderNodeTopology(t)");
    ASSERT_NE(tp, std::string::npos);
    const std::string topo_fn = html.substr(tp, html.find("\n        function ", tp + 1) - tp);
    EXPECT_NE(topo_fn.find("window._c2poolNoWorkReason ="), std::string::npos);
    EXPECT_NE(topo_fn.find("_primary.no_work_reason"), std::string::npos);
    EXPECT_NE(topo_fn.find("window._c2poolNoWorkNote()"), std::string::npos);
}
