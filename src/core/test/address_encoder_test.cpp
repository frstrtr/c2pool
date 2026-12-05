// SPDX-License-Identifier: AGPL-3.0-or-later
// core::register_address_encoder: a registered encoder that returns "" for a
// script leaves script_to_address / classify_script exactly as before (BTC and
// LTC base58 / bech32 forms byte-identical). Only a coin binary registers a
// real encoder (c2pool-bch: CashAddr display, pinned by bch_cashaddr_kat_test).

#include <gtest/gtest.h>

#include <core/address_utils.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> hash_script(std::vector<unsigned char> head, unsigned char fill,
                                       size_t n, std::vector<unsigned char> tail) {
    std::vector<unsigned char> s = std::move(head);
    s.insert(s.end(), n, fill);
    s.insert(s.end(), tail.begin(), tail.end());
    return s;
}

} // namespace

TEST(AddressEncoder, PassThroughEncoderLeavesEveryFormByteIdentical)
{
    const std::vector<std::vector<unsigned char>> scripts = {
        hash_script({0x76, 0xa9, 0x14}, 0x11, 20, {0x88, 0xac}),   // P2PKH
        hash_script({0xa9, 0x14}, 0x22, 20, {0x87}),               // P2SH
        hash_script({0x00, 0x14}, 0x33, 20, {}),                   // P2WPKH
        hash_script({0x00, 0x20}, 0x44, 32, {}),                   // P2WSH
        hash_script({0x51, 0x20}, 0x55, 32, {}),                   // P2TR
        {0x6a, 0x01, 0x07},                                        // OP_RETURN
    };
    struct Form { bool ltc; bool testnet; };
    const std::vector<Form> forms = {{false, false}, {false, true}, {true, false}, {true, true}};

    std::vector<std::string> before;
    std::vector<std::string> before_cls;
    for (const auto& f : forms)
        for (const auto& s : scripts) {
            before.push_back(core::script_to_address(s, f.ltc, f.testnet));
            const auto c = core::classify_script(s, f.ltc, f.testnet);
            before_cls.push_back(c.type + "|" + (c.addresses.empty() ? "" : c.addresses[0]));
        }

    core::register_address_encoder([](const std::vector<unsigned char>&) { return std::string(); });

    size_t i = 0;
    for (const auto& f : forms)
        for (const auto& s : scripts) {
            EXPECT_EQ(core::script_to_address(s, f.ltc, f.testnet), before[i]);
            const auto c = core::classify_script(s, f.ltc, f.testnet);
            EXPECT_EQ(c.type + "|" + (c.addresses.empty() ? "" : c.addresses[0]), before_cls[i]);
            ++i;
        }
    // The built-in forms themselves.
    EXPECT_EQ(core::script_to_address(scripts[0], false, false).front(), '1');
    EXPECT_EQ(core::script_to_address(scripts[1], false, false).front(), '3');
    EXPECT_EQ(core::script_to_address(scripts[2], false, false).rfind("bc1", 0), 0u);
    EXPECT_EQ(core::script_to_address(scripts[0], true, false).front(), 'L');
    EXPECT_EQ(core::script_to_address(scripts[2], true, false).rfind("ltc1", 0), 0u);
    EXPECT_TRUE(core::script_to_address(scripts[5], false, false).empty());
}
