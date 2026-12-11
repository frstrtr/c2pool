// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A share whose segwit_data is the reference's none-value is refused
// (share_check.hpp share_init_verify, is_segwit_none_value).
//
// The reference (p2pool-merged-v36 data.py:831 and :2364-2365) declares
// segwit_data as PossiblyNoneType with the none-value
// {txid_merkle_link: {branch: [], index: 0}, wtxid_merkle_root: 2**256-1}.
// A share carrying exactly that reads as None there, and a share of a
// segwit-activated version (>= 17) without segwit_data does not load
// (data.py:1495).
//
// Fixture: the real v35 LTC testnet share (type 35) of share_test.cpp. It
// passes share_init_verify, PoW included, under the testnet params.
//
// Cases:
//   [1] the fixture share as published is accepted (PoW checked)
//   [2] the fixture share carrying the none-value is refused, with and
//       without the PoW check, and the refusal names it
//   [3] the coinbase-only form {[], root 0} is accepted (the PoW check is
//       off: changing segwit_data changes the hash the PoW covers)
//   [4] a root of 2**256-1 with a non-empty branch is not the none-value
//   [5] V36 and 3601 shares carrying the none-value are refused

#include <gtest/gtest.h>

#include <impl/ltc/params.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>

#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace {

// share_test.cpp LTC_share_test.Init: VarInt(type 35) || VarStr(contents).
const char* kType35Share =
    "23fd9601fe00000020654f11363698fc9a54e43f126f294bd1a33b650148e8b6bb532fc08500cb6966e8103066140b041db0022a77e3af9c1de80a16583bed2a6179b63ed410b890b113cfd0fcd68bafa4096779b90503fd823100731a92d3226d6839617a4b44785235374766374a575a756e6e43324a7a37325351747746544b68dec14025000000000000fe2302a41fb37f52f6747afbbeae61462feaa40b8b3655f8fb7af60843111101ec5f958e93b9a76bb46536bf807b1caef9635f432d982bd907eb5050130b6ec00aeabc2bb9ca34c5f1ba0bd332fc3d217d9853754fe42797e32cf9ddddcab6f66ab8056f1b64efa2157281c406fc6a5d9de6db5e2adf63c86646a4edc91c51f86d74c707c0221e8828011ef310306675b3210073990593df0d00000000000000000000000100000000000000c357550d5a390b342f665a3d853c039a626b803bb37976c20ba0b5ee5a56fceedc0220e67c088987582af73218c99820276bbf0004c5c18f7dd691f9c4326bfd9930d5567a6d109fec00f4eca887c42e80ddaa57df9bda8db8b277110a50a9a268b6";

uint256 all_ones()
{
    uint256 v;
    v.SetHex(std::string(64, 'f'));
    return v;
}

ltc::SegwitData none_value() { return ltc::SegwitData{{}, all_ones()}; }

// The fixture share, loaded from its wire bytes (caller destroys).
ltc::ShareType load_fixture()
{
    PackStream ps;
    ps.from_hex(kType35Share);
    chain::RawShare raw;
    ps >> raw;
    return ltc::load_share(raw, NetService{"kat", 0});
}

// share_init_verify on the fixture after `change`; "" when it returned a
// hash, else the refusal.
template <typename Change>
std::string verify_fixture(Change change, bool check_pow, uint256* hash_out = nullptr)
{
    const auto params = ltc::make_coin_params(/*testnet=*/true);
    auto share = load_fixture();
    std::string why;
    share.ACTION({
        if constexpr (std::is_same_v<share_t, ltc::PaddingBugfixShare>)
        {
            change(*obj);
            try
            {
                const uint256 h = ltc::share_init_verify(*obj, params, check_pow);
                if (hash_out) *hash_out = h;
            }
            catch (const std::exception& e) { why = e.what(); }
        }
        else
            why = "fixture is not a type-35 share";
    });
    share.destroy();
    return why;
}

const char* kRefusal = "segwit_data is the none-value";

// [1]
TEST(LtcSegwitNoneValue, TheFixtureShareAsPublishedIsAccepted)
{
    bool had_segwit = false;
    uint256 hash;
    const auto why = verify_fixture([&](ltc::PaddingBugfixShare& s) { had_segwit = s.m_segwit_data.has_value(); },
                                    /*check_pow=*/true, &hash);
    EXPECT_TRUE(had_segwit) << "a type-35 share carries segwit_data";
    EXPECT_EQ(why, "") << "the fixture passes share_init_verify with its PoW";
    EXPECT_FALSE(hash.IsNull());
}

// [2]
TEST(LtcSegwitNoneValue, TheNoneValueIsRefused)
{
    for (const bool check_pow : {true, false})
    {
        const auto why = verify_fixture([](ltc::PaddingBugfixShare& s) { s.m_segwit_data = none_value(); }, check_pow);
        EXPECT_EQ(why, kRefusal) << "check_pow=" << check_pow;
    }
}

// [3]
TEST(LtcSegwitNoneValue, CoinbaseOnlyRootZeroIsAccepted)
{
    uint256 hash;
    const auto why = verify_fixture(
        [](ltc::PaddingBugfixShare& s) { s.m_segwit_data = ltc::SegwitData{{}, uint256()}; },
        /*check_pow=*/false, &hash);
    EXPECT_EQ(why, "") << "{[], root 0} is the coinbase-only form, not the none-value";
    EXPECT_FALSE(hash.IsNull());
}

// [4]
TEST(LtcSegwitNoneValue, AllOnesRootWithABranchIsNotTheNoneValue)
{
    const auto why = verify_fixture(
        [](ltc::PaddingBugfixShare& s) {
            ltc::SegwitData sd{{}, all_ones()};
            sd.m_txid_merkle_link.m_branch.push_back(uint256(1));
            s.m_segwit_data = sd;
        },
        /*check_pow=*/false);
    EXPECT_EQ(why, "");
    EXPECT_FALSE(ltc::is_segwit_none_value(ltc::SegwitData{{}, uint256()}));
    EXPECT_TRUE(ltc::is_segwit_none_value(none_value()));
}

// [5]
template <typename ShareT>
class LtcSegwitNoneValueVersions : public ::testing::Test {};

using V36Versions = ::testing::Types<ltc::MergedMiningShare, ltc::MergedMiningShareV3601>;
TYPED_TEST_SUITE(LtcSegwitNoneValueVersions, V36Versions);

TYPED_TEST(LtcSegwitNoneValueVersions, TheNoneValueIsRefused)
{
    static_assert(TypeParam::version >= ltc::SEGWIT_ACTIVATION_VERSION);
    const auto params = ltc::make_coin_params(/*testnet=*/false);
    TypeParam share;
    share.m_coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
    // The wire form of the hash link state is always 32 bytes; without the
    // refusal the share then runs on through share_init_verify and the
    // expectation below fails rather than the run.
    share.m_hash_link.m_state.m_data.assign(32, 0);
    share.m_segwit_data = none_value();
    std::string why;
    try { ltc::share_init_verify(share, params, /*check_pow=*/false); }
    catch (const std::exception& e) { why = e.what(); }
    EXPECT_EQ(why, kRefusal) << "version " << TypeParam::version;
}

} // namespace
