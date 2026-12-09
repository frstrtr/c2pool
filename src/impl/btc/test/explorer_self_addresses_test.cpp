// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The sharechain window's "this node" addresses (impl/btc/explorer_self_addresses.hpp).
// Address strings were computed apart from c2pool (Base58Check, bech32 and
// bech32m of the hashes 0x11.., 0x22.., 0x33.., 0x44.., 0x55.. x32, 0x66.. x32),
// so a wrong normalization cannot agree with them by construction.

#include <impl/btc/explorer_self_addresses.hpp>

#include <core/sharechain_dashboard_views.hpp>

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace
{

// Mainnet.
const std::string kP2pkh1     = "12ZEw5Hcv1hTb6YUQJ69y1V7uhcoDz92PH";        // hash160 0x11 x20
const std::string kP2sh2      = "34oVnh4gNviJGMnNvgquMeLAxvXJuaRVMZ";        // hash160 0x22 x20
const std::string kBech3      = "bc1qxvenxvenxvenxvenxvenxvenxvenxven2ymjt8";  // P2WPKH 0x33 x20
const std::string kBech3Up    = "BC1QXVENXVENXVENXVENXVENXVENXVENXVEN2YMJT8";
const std::string kP2pkh4     = "17DxjJ9Uf3nqMPAtcBMcs2wUdoUBnJit1V";        // hash160 0x44 x20
const std::string kTaproot5   = "bc1p242424242424242424242424242424242424242424242424242su9uzu8";  // P2TR 0x55 x32
const std::string kTaproot5Up = "BC1P242424242424242424242424242424242424242424242424242SU9UZU8";
const std::string kP2wsh6     = "bc1qvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenq9xz7ah";  // P2WSH 0x66 x32

// Testnet, the same hashes.
const std::string kTnP2pkh1   = "mh5CE8Nbj38iND267s4XnvhSmhDW7yWc6Q";
const std::string kTnP2sh2    = "2MvMhrRzhzPDeU9QvbpTmybKSBGjUmC6TTu";
const std::string kTnBech3    = "tb1qxvenxvenxvenxvenxvenxvenxvenxvenqzqps5";
const std::string kTnBech3Up  = "TB1QXVENXVENXVENXVENXVENXVENXVENXVENQZQPS5";

std::vector<std::string> list(const nlohmann::json& window)
{
    std::vector<std::string> out;
    for (const auto& a : window.at("my_addresses"))
        out.push_back(a.get<std::string>());
    return out;
}

} // namespace

// No payout address, rigs mining to their own addresses.
TEST(BtcExplorerSelfAddresses, WorkerAddressesAreMarkedWithoutAPayoutAddress)
{
    nlohmann::json w;
    btc::explorer::write_self_addresses(w, "", {kP2pkh1}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), "");
    EXPECT_EQ(list(w), std::vector<std::string>({kP2pkh1}));
}

TEST(BtcExplorerSelfAddresses, ThePayoutAddressComesFirstThenTheWorkers)
{
    nlohmann::json w;
    btc::explorer::write_self_addresses(w, kP2pkh4,
        {kP2pkh1, kBech3, kTaproot5, kP2wsh6, kP2sh2}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kP2pkh4);
    EXPECT_EQ(list(w), std::vector<std::string>({kP2pkh4, kP2pkh1, kBech3, kTaproot5, kP2wsh6, kP2sh2}));
}

// A share's miner is written from its script; a login spelled another way for
// the same script must come out as that same string.
TEST(BtcExplorerSelfAddresses, EachLoginIsWrittenAsTheWindowWritesItsShares)
{
    nlohmann::json w;
    btc::explorer::write_self_addresses(w, kBech3Up, {kTaproot5Up}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kBech3);
    EXPECT_EQ(list(w), std::vector<std::string>({kBech3, kTaproot5}));

    // The row of a share paying OP_0 <0x33 x20> shows the same miner string.
    std::vector<unsigned char> script{0x00, 0x14};
    script.insert(script.end(), 20, 0x33);
    EXPECT_EQ(core::sharechain_views::script_address(script, false), list(w).front());
}

// Two rigs on one address, the same address in another spelling, the payout
// address again, an unreadable login, an empty one.
TEST(BtcExplorerSelfAddresses, NoAddressTwiceAndNoneEmpty)
{
    nlohmann::json w;
    btc::explorer::write_self_addresses(w, kP2pkh1,
        {kP2pkh1, kBech3, kBech3Up, kBech3, "not-an-address", ""}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kP2pkh1);
    EXPECT_EQ(list(w), std::vector<std::string>({kP2pkh1, kBech3}));
}

TEST(BtcExplorerSelfAddresses, TestnetLoginsAreWrittenForTestnet)
{
    nlohmann::json w;
    btc::explorer::write_self_addresses(w, kTnP2pkh1, {kTnBech3Up, kTnP2sh2}, true);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kTnP2pkh1);
    EXPECT_EQ(list(w), std::vector<std::string>({kTnP2pkh1, kTnBech3, kTnP2sh2}));
}

TEST(BtcExplorerSelfAddresses, NoPayoutAndNoWorkersGivesAnEmptyList)
{
    nlohmann::json w;
    btc::explorer::write_self_addresses(w, "", {}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), "");
    ASSERT_TRUE(w.at("my_addresses").is_array());
    EXPECT_TRUE(w.at("my_addresses").empty());
}
