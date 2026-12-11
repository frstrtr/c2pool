// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The sharechain window's "this node" addresses (impl/ltc/explorer_self_addresses.hpp).
// Address strings were computed apart from c2pool (Base58Check / bech32 of the
// hash160s 0x11.., 0x22.., 0x33.., 0x44..), so a wrong normalization cannot
// agree with them by construction.

#include <impl/ltc/explorer_self_addresses.hpp>

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace
{

// hash160 0x11 x20
const std::string kLtcP2pkh1   = "LLnCCHbSzfwWquEdaS5TF2Yt7uz5Qb1SZ1";
const std::string kDogeP2pkh1  = "D6hLULEGDRbk86j58t5iWmeinqM6acA16V";
// hash160 0x22 x20
const std::string kBtcP2sh2    = "34oVnh4gNviJGMnNvgquMeLAxvXJuaRVMZ";
const std::string kLtcP2sh2    = "MB1e6aUeL3Zj4s4H2ZqFBHaaHd7kvvzTco";
// hash160 0x33 x20, P2WPKH
const std::string kLtcBech3    = "ltc1qxvenxvenxvenxvenxvenxvenxvenxvenwcpknh";
const std::string kLtcBech3Up  = "LTC1QXVENXVENXVENXVENXVENXVENXVENXVENWCPKNH";
// hash160 0x44 x20
const std::string kLtcP2pkh4   = "LRSuzWTJji2tcBs3nKLv941Er1qTq9jMnW";

std::vector<std::string> list(const nlohmann::json& window)
{
    std::vector<std::string> out;
    for (const auto& a : window.at("my_addresses"))
        out.push_back(a.get<std::string>());
    return out;
}

} // namespace

// Voidbind's case: no payout address, rigs mining to their own address.
TEST(ExplorerSelfAddresses, WorkerAddressesAreMarkedWithoutAPayoutAddress)
{
    nlohmann::json w;
    ltc::explorer::write_self_addresses(w, "", {kLtcP2pkh1}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), "");
    EXPECT_EQ(list(w), std::vector<std::string>({kLtcP2pkh1}));
}

TEST(ExplorerSelfAddresses, ThePayoutAddressComesFirstThenTheWorkers)
{
    nlohmann::json w;
    ltc::explorer::write_self_addresses(w, kLtcP2pkh4, {kLtcP2pkh1, kLtcBech3}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kLtcP2pkh4);
    EXPECT_EQ(list(w), std::vector<std::string>({kLtcP2pkh4, kLtcP2pkh1, kLtcBech3}));
}

// A share's miner is written from its script; a login spelled another way for
// the same script must come out as that same string.
TEST(ExplorerSelfAddresses, EachLoginIsWrittenAsTheWindowWritesItsShares)
{
    nlohmann::json w;
    ltc::explorer::write_self_addresses(w, "", {kBtcP2sh2, kLtcBech3Up, kDogeP2pkh1}, false);
    EXPECT_EQ(list(w), std::vector<std::string>({kLtcP2sh2, kLtcBech3, kLtcP2pkh1}));
}

// Two rigs on one address (alpha, bravo), the same address in another
// spelling, the payout address again, an unreadable login, an empty one.
TEST(ExplorerSelfAddresses, NoAddressTwiceAndNoneEmpty)
{
    nlohmann::json w;
    ltc::explorer::write_self_addresses(w, kLtcP2pkh1,
        {kLtcP2pkh1, kDogeP2pkh1, kLtcBech3, kLtcBech3Up, "not-an-address", ""}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kLtcP2pkh1);
    EXPECT_EQ(list(w), std::vector<std::string>({kLtcP2pkh1, kLtcBech3}));
}

TEST(ExplorerSelfAddresses, NoPayoutAndNoWorkersGivesAnEmptyList)
{
    nlohmann::json w;
    ltc::explorer::write_self_addresses(w, "", {}, false);
    EXPECT_EQ(w.at("my_address").get<std::string>(), "");
    ASSERT_TRUE(w.at("my_addresses").is_array());
    EXPECT_TRUE(w.at("my_addresses").empty());
}
