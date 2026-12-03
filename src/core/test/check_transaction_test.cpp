// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core::coin::check_transaction (core/coin/check_transaction.hpp): Core's
// CheckTransaction rules in Core's order and with Core's names, plus the
// mempool coinbase rule, on a minimal tx shape; each chain's MAX_MONEY
// (Litecoin 84,000,000 COIN, Dogecoin 10,000,000,000 COIN) at its boundary.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/coin/check_transaction.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace {

struct Prevout { uint256 hash; uint32_t index{0}; };
struct Script { std::vector<unsigned char> m_data; };
struct In { Prevout prevout; Script scriptSig; };
struct Out { int64_t value{0}; };
struct Tx {
    std::vector<In> vin;
    std::vector<Out> vout;
    uint64_t size{100};   // its no-witness size
};

uint256 h(uint32_t n)
{
    uint256 x;
    x.data()[0] = static_cast<uint8_t>(n);
    x.data()[1] = static_cast<uint8_t>(n >> 8);
    x.data()[31] = 0x5a;
    return x;
}

Tx spend(std::vector<std::pair<uint32_t, uint32_t>> ins, std::vector<int64_t> outs)
{
    Tx t;
    for (auto [n, i] : ins)
        t.vin.push_back(In{Prevout{h(n), i}, Script{{0x51}}});
    for (auto v : outs)
        t.vout.push_back(Out{v});
    return t;
}

Tx coinbase_tx(size_t script_len)
{
    Tx t;
    t.vin.push_back(In{Prevout{uint256(), 0xffffffffu}, Script{std::vector<unsigned char>(script_len, 0x01)}});
    t.vout.push_back(Out{50});
    return t;
}

constexpr uint64_t MAX_BASE = 1'000'000;
const core::coin::ChainLimits LTC = core::coin::LTC_LIMITS;
const core::coin::ChainLimits DOGE = core::coin::DOGE_LIMITS;

std::string why(const Tx& t, const core::coin::ChainLimits& lim = LTC, bool mweb_only = false, bool mempool = true)
{
    std::string reason;
    const bool ok = core::coin::check_transaction(t, lim, MAX_BASE, [](const Tx& x) { return x.size; }, reason,
                                                  mweb_only, mempool);
    return ok ? "ok" : reason;
}

} // namespace

TEST(CoreCheckTransaction, EachRuleByItsCoreName)
{
    EXPECT_EQ(why(spend({{1, 0}}, {1000})), "ok");
    EXPECT_EQ(why(spend({}, {1000})), "bad-txns-vin-empty");
    EXPECT_EQ(why(spend({{1, 0}}, {})), "bad-txns-vout-empty");
    EXPECT_EQ(why(spend({}, {}), LTC, /*mweb_only=*/true), "ok") << "an MWEB-only tx has no canonical part";

    Tx big = spend({{1, 0}}, {1000});
    big.size = MAX_BASE;
    EXPECT_EQ(why(big), "ok");
    big.size = MAX_BASE + 1;
    EXPECT_EQ(why(big), "bad-txns-oversize");

    EXPECT_EQ(why(spend({{1, 0}}, {-1})), "bad-txns-vout-negative");
    EXPECT_EQ(why(spend({{1, 0}}, {0})), "ok") << "a zero-value output";
    EXPECT_EQ(why(spend({{1, 0}}, {1000, 0})), "ok") << "a zero-value output beside another";
    EXPECT_EQ(why(spend({{1, 0}, {1, 1}, {2, 0}}, {1000})), "ok");
    EXPECT_EQ(why(spend({{1, 0}, {2, 0}, {1, 0}}, {1000})), "bad-txns-inputs-duplicate");
    EXPECT_EQ(why(spend({{1, 0}, {0, 0xffffffffu}}, {1000})), "ok") << "hash 1 index max is not null";
    Tx nullin = spend({{1, 0}}, {1000});
    nullin.vin.push_back(In{Prevout{uint256(), 0xffffffffu}, Script{{0x51}}});
    EXPECT_EQ(why(nullin), "bad-txns-prevout-null");

    EXPECT_EQ(why(coinbase_tx(1), LTC, false, false), "bad-cb-length");
    EXPECT_EQ(why(coinbase_tx(2), LTC, false, false), "ok");
    EXPECT_EQ(why(coinbase_tx(100), LTC, false, false), "ok");
    EXPECT_EQ(why(coinbase_tx(101), LTC, false, false), "bad-cb-length");
    EXPECT_EQ(why(coinbase_tx(2)), "coinbase") << "never a mempool tx";
}

// Core's order: the first fault is the one named.
TEST(CoreCheckTransaction, TheFirstFaultIsNamed)
{
    Tx t = spend({{1, 0}, {1, 0}}, {-1});
    t.size = MAX_BASE + 1;
    EXPECT_EQ(why(t), "bad-txns-oversize");
    t.size = 100;
    EXPECT_EQ(why(t), "bad-txns-vout-negative");
    t.vout[0].value = 1;
    EXPECT_EQ(why(t), "bad-txns-inputs-duplicate");
    EXPECT_EQ(why(coinbase_tx(101)), "bad-cb-length") << "the structural fault before the mempool rule";
}

// Each chain's MAX_MONEY: an output at it passes, one above does not; a sum
// above it does not.
TEST(CoreCheckTransaction, EachChainsMaxMoneyBoundary)
{
    const int64_t ltc_max = 84'000'000LL * 100'000'000LL;
    const int64_t doge_max = 10'000'000'000LL * 100'000'000LL;
    ASSERT_EQ(LTC.max_money, ltc_max);
    ASSERT_EQ(DOGE.max_money, doge_max);

    EXPECT_EQ(why(spend({{1, 0}}, {ltc_max}), LTC), "ok");
    EXPECT_EQ(why(spend({{1, 0}}, {ltc_max + 1}), LTC), "bad-txns-vout-toolarge");
    EXPECT_EQ(why(spend({{1, 0}}, {ltc_max, 1}), LTC), "bad-txns-txouttotal-toolarge");
    EXPECT_EQ(why(spend({{1, 0}}, {ltc_max + 1}), DOGE), "ok") << "within Dogecoin's";

    EXPECT_EQ(why(spend({{1, 0}}, {doge_max}), DOGE), "ok");
    EXPECT_EQ(why(spend({{1, 0}}, {doge_max + 1}), DOGE), "bad-txns-vout-toolarge");
    EXPECT_EQ(why(spend({{1, 0}}, {doge_max, 1}), DOGE), "bad-txns-txouttotal-toolarge");
}

TEST(CoreCheckTransaction, DuplicateInputsHelper)
{
    EXPECT_FALSE(core::coin::has_duplicate_inputs(spend({{1, 0}, {1, 1}}, {1})));
    EXPECT_TRUE(core::coin::has_duplicate_inputs(spend({{1, 1}, {2, 0}, {1, 1}}, {1})));
}
