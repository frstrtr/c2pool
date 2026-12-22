// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// test_dash_dashboard_self_addresses — the sharechain window's `my_addresses`
// on the DASH lane (dashboard_views.hpp self_addresses / window_address /
// WorkerLoginSource).
//
// The window lists the node's own addresses: the node-owner address, then the
// login of every local stratum worker, each written as the window writes a
// share's "m", with no empty entry and no address twice. The dashboard marks a
// share as this node's when its "m" is in that list.
//
// Every address below was computed outside c2pool (Base58Check of the version
// byte and a 20-byte hash160 of one repeated byte, with Python's hashlib):
//   version 76 (mainnet P2PKH, 'X'), 140 (testnet P2PKH, 'y'),
//   16 (mainnet P2SH, '7'), 19 (testnet P2SH, '8').
// The bech32 address is the BIP173 P2WPKH test vector.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dash/dashboard_views.hpp>
#include <impl/dash/node.hpp>
#include <impl/dash/share.hpp>

#include <core/uint256.hpp>

#include <nlohmann/json.hpp>

#include <set>
#include <string>
#include <vector>

namespace {

// hash160 = 0x11 * 20
const std::string X_11 = "XcF5mKwWsiv3k394GBQNpYAuk3CVJ48Xnp";
const std::string Y_11 = "yMsgnH1xKGa85n4bq2imrZbG2KgrmGttAV";
// hash160 = 0x22 * 20
const std::string X_22 = "XdoKhQE8njcWL8gXfUVXnYf2ejpHSdUeQa";
const std::string Y_22 = "yPRviMJaEHGafsc5EKovpa5Nw2Jewo9mdj";
// hash160 = 0x33 * 20
const std::string X_33 = "XfMZdUWkhkJxvEE14magkZ99ZSS5cSvPs7";
const std::string Y_33 = "yQzAeRbC9Hy3Fy9Ydcu5naZVqivT95Ka2R";
// hash160 = 0x44 * 20, P2SH
const std::string P2SH_MAIN_44 = "7YdcV2v61wCrSKQGztgid3J4hsbH8fFFtg";
const std::string P2SH_TEST_44 = "8keRSMox9UbUtcpY59gg5R7RbPN7EDQhcF";
// BIP173 P2WPKH test vector (a script the DASH window never writes)
const std::string BECH32_P2WPKH = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";

using Addrs = std::vector<std::string>;

uint160 repeated_pkh(unsigned char b)
{
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 20; ++i) { s += digits[b >> 4]; s += digits[b & 0x0f]; }
    uint160 h;
    h.SetHex(s);
    return h;
}

uint256 chain_hash(unsigned int n)
{
    uint256 h;
    h.SetHex("5e1f" + std::string(56, '0') + std::to_string(1000 + n));
    return h;
}

// A linear chain of shares paying the given hash160 bytes, in order.
struct PayoutChain
{
    dash::NodeImpl node;

    explicit PayoutChain(const std::vector<unsigned char>& payees)
    {
        uint256 prev = uint256::ZERO;
        for (unsigned int i = 0; i < payees.size(); ++i) {
            auto* s = new dash::DashShare();
            s->m_hash      = chain_hash(i);
            s->m_prev_hash = prev;
            s->m_min_header.m_bits      = 0x1d00ffff;
            s->m_min_header.m_timestamp = 1753000000 + i;
            s->m_bits            = 0x1e0ffff0;
            s->m_max_bits        = 0x1e0ffff0;
            s->m_timestamp       = 1753000000 + i;
            s->m_absheight       = 2500000 + i;
            s->m_desired_version = 36;
            s->m_pubkey_hash     = repeated_pkh(payees[i]);
            s->m_subsidy         = 155000000;
            node.tracker().chain.add(s);
            prev = s->m_hash;
        }
    }

    static dash::dashboard::ViewContext ctx()
    {
        dash::dashboard::ViewContext c;
        c.testnet     = false;
        c.window_size = 4320;
        return c;
    }
};

} // namespace

TEST(DashDashboardSelfAddresses, WorkerLoginsAreListedWithoutAnOwnerAddress)
{
    EXPECT_EQ(dash::dashboard::self_addresses("", {X_11, X_22}, false),
              (Addrs{X_11, X_22}));
}

TEST(DashDashboardSelfAddresses, TheOwnerAddressComesFirstThenTheWorkers)
{
    EXPECT_EQ(dash::dashboard::self_addresses(X_33, {X_11, X_22}, false),
              (Addrs{X_33, X_11, X_22}));
}

TEST(DashDashboardSelfAddresses, EachLoginIsWrittenAsTheWindowWritesItsShares)
{
    // Mainnet window: both spellings of one hash160 give the 'X' form.
    EXPECT_EQ(dash::dashboard::self_addresses("", {Y_11, X_22}, false),
              (Addrs{X_11, X_22}));
    // Testnet window: the 'y' form.
    EXPECT_EQ(dash::dashboard::self_addresses(X_33, {X_11}, true),
              (Addrs{Y_33, Y_11}));
    // P2SH keeps its kind and takes the window's network byte.
    EXPECT_EQ(dash::dashboard::window_address(P2SH_TEST_44, false), P2SH_MAIN_44);
    EXPECT_EQ(dash::dashboard::window_address(P2SH_MAIN_44, true),  P2SH_TEST_44);
}

TEST(DashDashboardSelfAddresses, NoAddressTwiceAndNoneEmpty)
{
    EXPECT_EQ(dash::dashboard::self_addresses(
                  X_11, {"", X_11, Y_11, "not-an-address", X_22, Y_22, X_22}, false),
              (Addrs{X_11, X_22}));
}

TEST(DashDashboardSelfAddresses, NoOwnerAndNoWorkersGivesAnEmptyList)
{
    EXPECT_TRUE(dash::dashboard::self_addresses("", {}, false).empty());

    PayoutChain c({0x11});
    const auto w = dash::dashboard::build_window(c.node.tracker(), PayoutChain::ctx());
    ASSERT_TRUE(w.contains("my_addresses"));
    ASSERT_TRUE(w["my_addresses"].is_array());
    EXPECT_TRUE(w["my_addresses"].empty());
}

TEST(DashDashboardSelfAddresses, ALoginTheWindowCannotWriteIsLeftOut)
{
    EXPECT_EQ(dash::dashboard::window_address(BECH32_P2WPKH, false), "");
    EXPECT_EQ(dash::dashboard::self_addresses("", {BECH32_P2WPKH, X_22}, false),
              (Addrs{X_22}));
}

TEST(DashDashboardSelfAddresses, TheWindowMarksEveryShareOfALocalWorker)
{
    // Shares paying 0x11, 0x22, 0x11, 0x22, 0x33. One local worker logged in
    // with the testnet spelling of 0x11; the node has no owner address.
    PayoutChain c({0x11, 0x22, 0x11, 0x22, 0x33});
    auto ctx = PayoutChain::ctx();
    ctx.my_addresses = dash::dashboard::self_addresses(ctx.my_address, {Y_11}, ctx.testnet);
    const auto w = dash::dashboard::build_window(c.node.tracker(), ctx);

    ASSERT_EQ(w["shares"].size(), 5u);
    ASSERT_EQ(w["my_addresses"], nlohmann::json::array({X_11}));
    std::set<std::string> mine;
    for (const auto& a : w["my_addresses"]) mine.insert(a.get<std::string>());
    int marked = 0;
    for (const auto& s : w["shares"]) {
        if (mine.count(s["m"].get<std::string>())) {
            EXPECT_EQ(s["m"], X_11);
            ++marked;
        }
    }
    EXPECT_EQ(marked, 2);
}

TEST(DashDashboardSelfAddresses, TheOwnerAddressIsWrittenAsGiven)
{
    PayoutChain c({0x33});
    auto ctx = PayoutChain::ctx();
    ctx.my_address   = Y_33;
    ctx.my_addresses = dash::dashboard::self_addresses(ctx.my_address, {X_11}, ctx.testnet);
    const auto w = dash::dashboard::build_window(c.node.tracker(), ctx);

    EXPECT_EQ(w["my_address"], Y_33);
    EXPECT_EQ(w["my_addresses"], nlohmann::json::array({X_33, X_11}));
    EXPECT_EQ(w["shares"][0]["m"], X_33);
}

TEST(DashDashboardSelfAddresses, AnUnboundWorkerSourceGivesNoLogins)
{
    dash::dashboard::WorkerLoginSource src;
    EXPECT_TRUE(src.read().empty());
}

TEST(DashDashboardSelfAddresses, ABoundWorkerSourceIsReadEachTime)
{
    dash::dashboard::WorkerLoginSource src;
    Addrs registry{X_11};
    src.bind([&registry]() { return registry; });
    EXPECT_EQ(src.read(), (Addrs{X_11}));
    registry.push_back(X_22);
    EXPECT_EQ(src.read(), (Addrs{X_11, X_22}));
}
