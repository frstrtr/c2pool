// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A V34/V35 share whose address is an all-upper-case bech32 string is keyed by
// the script of its lower-case form (rides share_test).
//
// get_share_script (share_check.hpp) reads a V34/V35 share's m_address with
// core::address_to_script, which reads an all-upper-case bech32 address as its
// lower-case form (BIP173). Matches the reference implementation, which reads
// a one-case bech32 string, upper or lower
// (jtoomim/p2pool@ece15b03f p2pool/util/segwit_addr.py:63-68).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <btclibs/bech32.h>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>

#include <cctype>
#include <cstdint>
#include <string>
#include <vector>

namespace {

const std::vector<uint8_t> kProg20 = {0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94,
                                      0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6};

std::string to_upper(std::string s)
{
    for (auto& c : s)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

// The PPLNS key of a share of type ShareT whose m_address is `address`.
template <typename ShareT>
std::vector<unsigned char> share_script(const std::string& address)
{
    ShareT share;
    share.m_address.m_data.assign(address.begin(), address.end());
    return ltc::get_share_script(&share);
}

std::vector<unsigned char> wpkh_script()
{
    std::vector<unsigned char> s{0x00, 0x14};
    s.insert(s.end(), kProg20.begin(), kProg20.end());
    return s;
}

} // namespace

TEST(LtcShareAddressAllUpper, V35AddressAllUpperIsKeyedByItsLowerCaseScript)
{
    const std::string lower = bech32::encode_segwit("ltc", 0, kProg20);
    ASSERT_FALSE(lower.empty());
    EXPECT_EQ(share_script<ltc::PaddingBugfixShare>(lower), wpkh_script()) << lower;
    EXPECT_EQ(share_script<ltc::PaddingBugfixShare>(to_upper(lower)), wpkh_script()) << to_upper(lower);
}

TEST(LtcShareAddressAllUpper, V34AddressAllUpperIsKeyedByItsLowerCaseScript)
{
    const std::string lower = bech32::encode_segwit("ltc", 0, kProg20);
    ASSERT_FALSE(lower.empty());
    EXPECT_EQ(share_script<ltc::SegwitMiningShare>(lower), wpkh_script()) << lower;
    EXPECT_EQ(share_script<ltc::SegwitMiningShare>(to_upper(lower)), wpkh_script()) << to_upper(lower);
}
