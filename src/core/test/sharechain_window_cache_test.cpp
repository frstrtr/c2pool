// SPDX-License-Identifier: AGPL-3.0-or-later
//
// MiningInterface::get_cached_window_response — the /sharechain/window body.
// A window hook answers {} when it cannot read the tracker at that moment
// (the LTC hook's read guard is a try-lock). After a tip move such a stub is
// not a window: the last good body is served instead, one tip behind. A stub
// is served as is only while no body was ever cached (startup).

#include <gtest/gtest.h>

#include <core/uint256.hpp>
#include <core/web_server.hpp>

#include <nlohmann/json.hpp>

#include <string>

namespace
{

const std::string kTipA = "aaaa000000000000000000000000000000000000000000000000000000000001";
const std::string kTipB = "bbbb000000000000000000000000000000000000000000000000000000000002";

uint256 tip(const std::string& hex)
{
    uint256 t;
    t.SetHex(hex);
    return t;
}

nlohmann::json body_for(const std::string& best_hash, int marker)
{
    nlohmann::json j;
    j["best_hash"] = best_hash;
    j["chain_length"] = marker;
    j["shares"] = nlohmann::json::array({marker});
    return j;
}

// A MiningInterface with a live tip and a window hook the test steers.
struct Window
{
    core::MiningInterface mi{/*testnet=*/false, /*node=*/nullptr,
                             c2pool::address::Blockchain::LITECOIN};
    std::string live_tip = kTipA;
    nlohmann::json answer = nlohmann::json::object();

    Window()
    {
        mi.set_best_share_hash_fn([this] { return tip(live_tip); });
        mi.set_sharechain_window_fn([this] { return answer; });
    }
};

} // namespace

TEST(SharechainWindowCache, AStubAfterATipMoveServesTheLastGoodBody)
{
    Window w;
    w.answer = body_for(kTipA, 1);
    const auto [first, first_etag] = w.mi.get_cached_window_response();
    ASSERT_EQ(first, body_for(kTipA, 1).dump());
    ASSERT_EQ(first_etag, kTipA.substr(0, 16));

    w.live_tip = kTipB;
    w.answer = nlohmann::json::object();   // the tracker is busy
    const auto [body, etag] = w.mi.get_cached_window_response();
    EXPECT_EQ(body, first);
    EXPECT_EQ(etag, first_etag);
}

TEST(SharechainWindowCache, AStubAfterAnInvalidateServesTheLastGoodBody)
{
    Window w;
    w.answer = body_for(kTipA, 1);
    const auto [first, first_etag] = w.mi.get_cached_window_response();
    ASSERT_EQ(first, body_for(kTipA, 1).dump());

    w.mi.invalidate_window_cache();
    w.answer = nlohmann::json::object();
    const auto [body, etag] = w.mi.get_cached_window_response();
    EXPECT_EQ(body, first);
}

TEST(SharechainWindowCache, TheNewTipsBodyIsServedOnceTheHookGivesIt)
{
    Window w;
    w.answer = body_for(kTipA, 1);
    (void)w.mi.get_cached_window_response();

    w.live_tip = kTipB;
    w.answer = nlohmann::json::object();
    (void)w.mi.get_cached_window_response();   // served the tip-A body

    w.answer = body_for(kTipB, 2);
    const auto [body, etag] = w.mi.get_cached_window_response();
    EXPECT_EQ(body, body_for(kTipB, 2).dump());
    EXPECT_EQ(etag, kTipB.substr(0, 16));
}

TEST(SharechainWindowCache, AStubBeforeAnyBodyIsServedAsIs)
{
    Window w;
    const auto [body, etag] = w.mi.get_cached_window_response();
    EXPECT_EQ(body, "{}");
    EXPECT_EQ(etag, "");
}
