// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The sharechain window's "this node" addresses (impl/dgb/explorer_self_addresses.hpp).
// Address strings were computed apart from c2pool (Base58Check / BIP173 bech32
// of the hash160s 0x11.., 0x22.., 0x33.., 0x44..), so a wrong reading or
// writing cannot agree with them by construction.

#include <impl/dgb/explorer_self_addresses.hpp>

#include <impl/dgb/address_encoding.hpp>
#include <impl/dgb/config_pool.hpp>

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace
{

// hash160 0x11 x20: P2PKH, mainnet (30) and testnet/regtest (126)
const std::string kDgbP2pkh1   = "D6hLULEGDRbk86j58t5iWmeinqM6acA16V";
const std::string kDgbtP2pkh1  = "sj9EzkqvNk5rdi7PVA4K4onFDG5enNCCUx";
// hash160 0x22 x20: P2SH, DGB (63) and BTC (5)
const std::string kDgbP2sh2    = "SQQUtzMPZPb7hVsQM2APUv7oUBU2CbEFWu";
const std::string kBtcP2sh2    = "34oVnh4gNviJGMnNvgquMeLAxvXJuaRVMZ";
// hash160 0x33 x20: P2WPKH, "dgb" and regtest "dgbrt"
const std::string kDgbBech3    = "dgb1qxvenxvenxvenxvenxvenxvenxvenxvenall2nf";
const std::string kDgbBech3Up  = "DGB1QXVENXVENXVENXVENXVENXVENXVENXVENALL2NF";
const std::string kDgbrtBech3  = "dgbrt1qxvenxvenxvenxvenxvenxvenxvenxvenvyvhsx";
// hash160 0x44 x20: P2PKH
const std::string kDgbP2pkh4   = "DBN4GZ67xTh7tPMVLmMBQo75WwCV7ppTgD";

// The window writes every share with the mainnet encoder (c2pool-dgb never
// sets PoolConfig::is_testnet; a regtest node's shares are written so too).
class ExplorerSelfAddresses : public ::testing::Test
{
protected:
    void SetUp() override { was_ = dgb::PoolConfig::is_testnet; dgb::PoolConfig::is_testnet = false; }
    void TearDown() override { dgb::PoolConfig::is_testnet = was_; }

    const core::CoinAddressAcceptance mainnet_ = dgb::address_acceptance(false, false);
    const core::CoinAddressAcceptance regtest_ = dgb::address_acceptance(false, true);

private:
    bool was_ = false;
};

std::vector<std::string> list(const nlohmann::json& window)
{
    std::vector<std::string> out;
    for (const auto& a : window.at("my_addresses"))
        out.push_back(a.get<std::string>());
    return out;
}

} // namespace

// A node with no payout address whose rigs mine to their own addresses.
TEST_F(ExplorerSelfAddresses, WorkerAddressesAreMarkedWithoutAPayoutAddress)
{
    nlohmann::json w;
    dgb::explorer::write_self_addresses(w, "", {kDgbP2pkh1}, mainnet_);
    EXPECT_EQ(w.at("my_address").get<std::string>(), "");
    EXPECT_EQ(list(w), std::vector<std::string>({kDgbP2pkh1}));
}

TEST_F(ExplorerSelfAddresses, ThePayoutAddressComesFirstThenTheWorkers)
{
    nlohmann::json w;
    dgb::explorer::write_self_addresses(w, kDgbP2pkh4, {kDgbP2pkh1, kDgbBech3, kDgbP2sh2}, mainnet_);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kDgbP2pkh4);
    EXPECT_EQ(list(w), std::vector<std::string>({kDgbP2pkh4, kDgbP2pkh1, kDgbBech3, kDgbP2sh2}));
}

// A share's miner is written from its script; a login spelled another way for
// the same script comes out as that same string. (The DGB stratum refuses both
// of these logins at authorize; the reading is the stratum's all the same.)
TEST_F(ExplorerSelfAddresses, EachLoginIsWrittenAsTheWindowWritesItsShares)
{
    nlohmann::json w;
    dgb::explorer::write_self_addresses(w, "", {kDgbBech3Up, kBtcP2sh2}, mainnet_);
    EXPECT_EQ(list(w), std::vector<std::string>({kDgbBech3, kDgbP2sh2}));
}

// On regtest the stratum reads "dgbrt1" and testnet-version logins; their
// shares are written with the mainnet encoder.
TEST_F(ExplorerSelfAddresses, ARegtestNodesLoginsAreWrittenAsItsShares)
{
    nlohmann::json w;
    dgb::explorer::write_self_addresses(w, kDgbtP2pkh1, {kDgbrtBech3}, regtest_);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kDgbP2pkh1);
    EXPECT_EQ(list(w), std::vector<std::string>({kDgbP2pkh1, kDgbBech3}));
}

// The payout address is read as the stratum reads a login: an "S..." address
// as the P2SH it pays (not a P2PKH of its hash), a "dgb1" one as its P2WPKH
// (not as nothing).
TEST_F(ExplorerSelfAddresses, APayoutAddressIsReadAsTheScriptItPays)
{
    nlohmann::json p2sh;
    dgb::explorer::write_self_addresses(p2sh, kDgbP2sh2, {}, mainnet_);
    EXPECT_EQ(p2sh.at("my_address").get<std::string>(), kDgbP2sh2);
    EXPECT_EQ(list(p2sh), std::vector<std::string>({kDgbP2sh2}));

    nlohmann::json bech;
    dgb::explorer::write_self_addresses(bech, kDgbBech3, {}, mainnet_);
    EXPECT_EQ(bech.at("my_address").get<std::string>(), kDgbBech3);
    EXPECT_EQ(list(bech), std::vector<std::string>({kDgbBech3}));
}

// Two rigs on one address, the same scripts in other spellings, the payout
// address again, an unreadable login, an empty one.
TEST_F(ExplorerSelfAddresses, NoAddressTwiceAndNoneEmpty)
{
    nlohmann::json w;
    dgb::explorer::write_self_addresses(w, kDgbP2pkh1,
        {kDgbP2pkh1, kDgbP2pkh1, kDgbBech3, kDgbBech3Up, kDgbP2sh2, kBtcP2sh2, "not-an-address", ""}, mainnet_);
    EXPECT_EQ(w.at("my_address").get<std::string>(), kDgbP2pkh1);
    EXPECT_EQ(list(w), std::vector<std::string>({kDgbP2pkh1, kDgbBech3, kDgbP2sh2}));
}

TEST_F(ExplorerSelfAddresses, NoPayoutAndNoWorkersGivesAnEmptyList)
{
    nlohmann::json w;
    dgb::explorer::write_self_addresses(w, "", {}, mainnet_);
    EXPECT_EQ(w.at("my_address").get<std::string>(), "");
    ASSERT_TRUE(w.at("my_addresses").is_array());
    EXPECT_TRUE(w.at("my_addresses").empty());
}

// A script with no address is written as its hex, as the window writes such a
// share's miner.
TEST_F(ExplorerSelfAddresses, AScriptWithNoAddressIsWrittenAsHex)
{
    EXPECT_EQ(dgb::explorer::miner_label({0x6a, 0x01, 0xab}), "6a01ab");
}
