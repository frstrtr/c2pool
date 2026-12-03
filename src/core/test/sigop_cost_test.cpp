// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core::coin::sigops (core/coin/sigop_cost.hpp) on the scriptSig shapes that
// Bitcoin Core's CScript::GetSigOpCount(scriptSig) and CountWitnessSigOps
// read: only a push-only scriptSig names a P2SH redeem script (or a P2SH
// witness program), and it is the data of its LAST op. An op that pushes no
// data (OP_1..OP_16, OP_1NEGATE, OP_RESERVED) leaves that empty: 0. A
// scriptSig that does not parse, or has a non-push op, counts 0.
// Rides core_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/coin/sigop_cost.hpp>

#include <initializer_list>
#include <vector>

namespace {

namespace sg = core::coin::sigops;
using Script  = std::vector<unsigned char>;
using Witness = std::vector<std::vector<unsigned char>>;

// A minimal push: the size itself below 0x4c, OP_PUSHDATA1 up to 255.
Script push(const Script& d)
{
    Script s;
    if (d.size() < sg::OP_PUSHDATA1) {
        s.push_back(static_cast<unsigned char>(d.size()));
    } else {
        s.push_back(sg::OP_PUSHDATA1);
        s.push_back(static_cast<unsigned char>(d.size()));
    }
    s.insert(s.end(), d.begin(), d.end());
    return s;
}

Script cat(std::initializer_list<Script> parts)
{
    Script s;
    for (const auto& p : parts)
        s.insert(s.end(), p.begin(), p.end());
    return s;
}

// 2-of-3 multisig: accurate count 3 (105 bytes: an OP_PUSHDATA1 push).
Script redeem()
{
    Script r{0x52};
    for (int i = 0; i < 3; ++i)
        r = cat({r, push(Script(33, 0x02))});
    return cat({r, {0x53, sg::OP_CHECKMULTISIG}});
}

Script p2sh()
{
    return cat({{sg::OP_HASH160, 0x14}, Script(20, 0x33), {sg::OP_EQUAL}});
}

Script p2wpkh_program()
{
    return cat({{sg::OP_0, 0x14}, Script(20, 0x44)});
}

sg::Bytes b(const Script& s)
{
    return sg::Bytes(s.data(), s.size());
}

}  // namespace

TEST(CoreSigopCost, P2shRedeemIsTheLastPushOfAPushOnlyScriptSig)
{
    // After a small-number op (OP_1, OP_1NEGATE) the redeem script is still
    // pushed last: counted.
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(cat({{0x51}, push(redeem())}))), 3u);
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(cat({{0x4f}, push(redeem())}))), 3u);
    // A small-number op after it (OP_1, OP_RESERVED): the last op pushes no
    // data, 0.
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(cat({push(redeem()), {0x51}}))), 0u);
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(cat({push(redeem()), {0x50}}))), 0u);
    // A non-push op after it: 0.
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(cat({push(redeem()), {sg::OP_CHECKSIG}}))), 0u);
    // A scriptSig that does not parse: OP_PUSHDATA1 with no length, a push
    // shorter than it says; alone or after the redeem script: 0.
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(Script{sg::OP_PUSHDATA1})), 0u);
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(Script{0x05, 0xac, 0xac})), 0u);
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(cat({push(redeem()), {sg::OP_PUSHDATA1}}))), 0u);
    EXPECT_EQ(sg::p2sh_sigops(b(p2sh()), b(cat({push(redeem()), {0x05, 0xac}}))), 0u);
}

TEST(CoreSigopCost, P2shWitnessProgramIsTheLastPush)
{
    const Witness wit{Script(71, 0x30), Script(33, 0x02)};
    // P2SH-P2WPKH, the program pushed last (after OP_1): 1.
    EXPECT_EQ(sg::witness_sigops(b(cat({{0x51}, push(p2wpkh_program())})), b(p2sh()), wit), 1u);
    // The program pushed before OP_1: the last op pushes no data, 0.
    EXPECT_EQ(sg::witness_sigops(b(cat({push(p2wpkh_program()), {0x51}})), b(p2sh()), wit), 0u);
}
