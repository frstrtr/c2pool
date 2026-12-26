// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core::MiningInterface keeps a work hold (core/share_gate.hpp WorkHold): while
// a reason is set, a login is refused with it and there is no template, so the
// stratum server sends no job; the web port's getwork and getblocktemplate
// answer it as their error. Unset, all of them answer as without a hold.
// The record of a found block reads the template held or not.
// A block solved on a job from before the hold: web_server_mweb_hogex_test.cpp
// (FoundBlockSubmitScope.ABlockOnAHeldJobIsSubmittedWithoutAShare).
// The refusal through a real core::StratumServer: share_gate_test.cpp.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstddef>
#include <fstream>
#include <string>

#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/share_gate.hpp>
#include <core/stratum_work_source.hpp>
#include <core/web_server.hpp>

namespace {

struct TemplateNode : core::coin::ICoinNode {
    core::coin::WorkView get_work_view() override
    {
        core::coin::WorkView v;
        v.m_data = {{"previousblockhash", std::string(62, '0') + "ab"}, {"version", 0x20000000},
                    {"height", 100}, {"bits", "207fffff"}, {"curtime", 1600000000},
                    {"coinbasevalue", 5000000000LL}, {"transactions", nlohmann::json::array()},
                    {"rules", nlohmann::json::array({"csv", "!segwit", "taproot"})}};
        return v;
    }
    bool submit_block_hex(const std::string&, bool) override { return true; }
    bool is_embedded() const override { return false; }
    bool has_rpc() const override { return true; }
};

struct CountingServer {
    std::size_t dropped = 0;
    std::size_t get_session_count() const { return 2; }
    std::size_t drop_sessions(std::size_t n) { dropped += n; return n; }
};

// The JSON-RPC error `call` ends with; empty when it answers.
template <typename Call>
std::string error_of(Call call)
{
    try {
        call();
    } catch (const jsonrpccxx::JsonRpcException& e) {
        return e.what();
    }
    return {};
}

} // namespace

TEST(MiningInterfaceWorkHold, WhileHeldThereIsNoTemplateAndALoginIsRefused)
{
    TemplateNode coin;
    core::MiningInterface mi(/*testnet=*/true);
    mi.set_coin_node(&coin);
    mi.refresh_work();
    const core::stratum::IWorkSource& ws = mi;
    const nlohmann::json served = ws.get_current_work_template();
    ASSERT_FALSE(served.empty());
    ASSERT_EQ(ws.authorize_refusal("x"), "");
    ASSERT_EQ(ws.authorize_refusal(""), "");
    ASSERT_EQ(error_of([&] { mi.getwork(); }), "");
    ASSERT_EQ(error_of([&] { mi.getblocktemplate(); }), "");

    CountingServer server;
    core::share_gate::HoldWatch watch;
    core::share_gate::gate_tick(watch, {core::share_gate::kDownloadingReason}, 10, mi, server);
    EXPECT_TRUE(ws.get_current_work_template().empty());
    EXPECT_EQ(mi.cached_work_template()["previousblockhash"], served["previousblockhash"]);
    EXPECT_EQ(ws.authorize_refusal("x"), core::share_gate::kDownloadingReason);
    EXPECT_EQ(ws.authorize_refusal(""), core::share_gate::kDownloadingReason);
    EXPECT_NE(error_of([&] { mi.getwork(); }).find(core::share_gate::kDownloadingReason), std::string::npos);
    EXPECT_NE(error_of([&] { mi.getblocktemplate(); }).find(core::share_gate::kDownloadingReason),
              std::string::npos);
    mi.refresh_work();
    EXPECT_TRUE(ws.get_current_work_template().empty()) << "a new template does not end the hold";

    core::share_gate::gate_tick(watch, {}, 11, mi, server);
    EXPECT_EQ(ws.get_current_work_template()["previousblockhash"], served["previousblockhash"]);
    EXPECT_EQ(ws.authorize_refusal("x"), "");
    EXPECT_EQ(error_of([&] { mi.getwork(); }), "");
    EXPECT_EQ(mi.getblocktemplate()["previousblockhash"], served["previousblockhash"]);
    EXPECT_EQ(server.dropped, 0u) << "a hold of one second closes no session";
}

// MiningInterface's own code never reads the template that a hold empties: its
// readers record found blocks (a merged block's parent height).
TEST(MiningInterfaceWorkHold, TheFoundBlockRecordReadsTheTemplateHeldOrNot)
{
    std::ifstream in(std::string(C2POOL_SRC_ROOT) + "/core/web_server.cpp");
    std::string line;
    int defined = 0, read = 0, cached = 0;
    while (std::getline(in, line)) {
        if (const auto c = line.find("//"); c != std::string::npos)
            line.resize(c);
        if (line.find("MiningInterface::get_current_work_template()") != std::string::npos)
            ++defined;
        else if (line.find("get_current_work_template()") != std::string::npos)
            ++read;
        if (line.find("auto tmpl = cached_work_template();") != std::string::npos)
            ++cached;
    }
    EXPECT_EQ(defined, 1);
    EXPECT_EQ(read, 0);
    EXPECT_EQ(cached, 1);
}
