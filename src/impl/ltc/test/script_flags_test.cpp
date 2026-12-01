// Per-coin consensus script-flag tables (impl/ltc/coin/script_flags.hpp,
// impl/doge/coin/script_flags.hpp) against the daemons' own rules:
// litecoind GetBlockScriptFlags + chainparams (Litecoin Core master) and the
// flag block of dogecoind ConnectBlock + chainparams (Dogecoin Core v1.14.9).
// Each activation height is pinned on both sides of its boundary.
//
// Not yet pinned (IMPL-NOTES-S1): a getblockchaininfo fixture from a mainnet
// litecoind (taproot "active" height). DOGE CSV needs none: dogecoind's code
// rules out its activation on mainnet and regtest (impl/doge/coin/
// script_flags.hpp), and the table sets the flag anyway.

#include <core/coin/script_verify.hpp>
#include <impl/doge/coin/script_flags.hpp>
#include <impl/ltc/coin/header_chain.hpp>
#include <impl/ltc/coin/script_flags.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

namespace {

namespace f = core::coin::script_flags;
using doge::coin::doge_script_flags;
using ltc::coin::ltc_script_flags;

constexpr uint32_t kLtcAll = f::P2SH | f::DERSIG | f::CLTV | f::CSV | f::WITNESS | f::NULLDUMMY | f::TAPROOT;

static_assert(ltc_script_flags(3'000'000) == kLtcAll);
static_assert(doge_script_flags(5'900'000) == (f::P2SH | f::DERSIG | f::CLTV | f::CSV));

struct Step {
    uint32_t height;
    uint32_t flags;
};

template <typename Fn>
void expect_steps(const char* table, Fn flags_at, const std::vector<Step>& steps)
{
    for (const Step& s : steps) {
        EXPECT_EQ(flags_at(s.height), s.flags) << table << " at height " << s.height;
    }
}

/// A soft fork only ever adds a flag: flags(h) is a subset of flags(h+1).
template <typename Fn>
void expect_monotone(const char* table, Fn flags_at, const std::vector<uint32_t>& boundaries)
{
    for (uint32_t b : boundaries) {
        for (uint32_t h = (b > 2 ? b - 2 : 0); h <= b + 1; ++h) {
            const uint32_t a = flags_at(h), n = flags_at(h + 1);
            EXPECT_EQ(a & ~n, 0u) << table << ": flag dropped between " << h << " and " << h + 1;
        }
    }
}

/// Every flag set a table produces is one the wrapper accepts (VerifyScript
/// would assert on WITNESS without P2SH). The flag check runs before the tx
/// is parsed, so an empty tx is refused for its bytes, not its flags.
void expect_acceptable(const char* table, uint32_t flags)
{
    const auto v = core::coin::verify_tx_scripts({}, {}, flags);
    EXPECT_EQ(v.request, core::coin::RequestError::tx_deserialize) << table << " flags " << flags;
}

} // namespace

TEST(ScriptFlags, LtcMainnetMatchesLitecoindGetBlockScriptFlags)
{
    const uint32_t p2sh = f::P2SH, dersig = p2sh | f::DERSIG, cltv = dersig | f::CLTV,
                   segwit = cltv | f::CSV | f::WITNESS | f::NULLDUMMY;
    auto at = [](uint32_t h) { return ltc_script_flags(h); };
    expect_steps("ltc mainnet", at, {
        {0, f::NONE},           {218578, f::NONE},
        {218579, p2sh},         {811878, p2sh},
        {811879, dersig},       {918683, dersig},
        {918684, cltv},         {1201535, cltv},
        {1201536, segwit},      {2265983, segwit},
        {2265984, kLtcAll},     {3'000'000, kLtcAll},
    });
    expect_monotone("ltc mainnet", at, {218579, 811879, 918684, 1201536, 2265984});
    for (uint32_t h : {218579u, 811879u, 918684u, 1201536u, 2265984u, 3'000'000u}) expect_acceptable("ltc mainnet", at(h));
}

// Taproot is a versionbits deployment, so its height is derived, not a
// chainparams constant: it must sit on a window boundary after its start and
// coincide with MWEB, whose activation c2pool already pins (first HogEx block).
TEST(ScriptFlags, LtcMainnetTaprootActivatedWithMweb)
{
    const auto& h = ltc::coin::kLtcMainnetScriptFlagHeights;
    constexpr uint32_t kStart = 2161152, kTimeout = 2370816, kWindow = 8064;
    EXPECT_EQ((h.taproot - kStart) % kWindow, 0u);
    EXPECT_GE(h.taproot, kStart + 2 * kWindow);  // STARTED, LOCKED_IN, then ACTIVE
    EXPECT_LE(h.taproot, kTimeout + kWindow);
    EXPECT_EQ(h.taproot, ltc::coin::make_ltc_chain_params_mainnet().mweb_activation_height);
}

TEST(ScriptFlags, LtcTestnetAndRegtestTables)
{
    const auto& tn = ltc::coin::kLtcTestnetScriptFlagHeights;
    auto testnet = [&](uint32_t h) { return ltc_script_flags(h, tn); };
    expect_steps("ltc testnet", testnet, {
        {0, f::P2SH},
        {75, f::P2SH},
        {76, f::P2SH | f::DERSIG | f::CLTV},
        {6047, f::P2SH | f::DERSIG | f::CLTV},
        {6048, f::P2SH | f::DERSIG | f::CLTV | f::CSV | f::WITNESS | f::NULLDUMMY},
        {2229695, f::P2SH | f::DERSIG | f::CLTV | f::CSV | f::WITNESS | f::NULLDUMMY},
        {2229696, kLtcAll},
    });
    // Earliest possible ACTIVE height of the testnet deployment (start + 2 windows).
    EXPECT_EQ(tn.taproot, 2225664u + 2 * 2016u);
    expect_monotone("ltc testnet", testnet, {76, 6048, tn.taproot});

    auto regtest = [](uint32_t h) { return ltc_script_flags(h, ltc::coin::kLtcRegtestScriptFlagHeights); };
    expect_steps("ltc regtest", regtest, {
        {0, f::P2SH | f::WITNESS | f::NULLDUMMY | f::TAPROOT},
        {431, f::P2SH | f::WITNESS | f::NULLDUMMY | f::TAPROOT},
        {432, f::P2SH | f::WITNESS | f::NULLDUMMY | f::TAPROOT | f::CSV},
        {1250, f::P2SH | f::WITNESS | f::NULLDUMMY | f::TAPROOT | f::CSV},
        {1251, f::P2SH | f::WITNESS | f::NULLDUMMY | f::TAPROOT | f::CSV | f::DERSIG},
        {1351, kLtcAll},
    });
    expect_monotone("ltc regtest", regtest, {432, 1251, 1351});
    for (uint32_t h : {0u, 76u, 6048u, tn.taproot}) expect_acceptable("ltc testnet", testnet(h));
    for (uint32_t h : {0u, 432u, 1251u, 1351u}) expect_acceptable("ltc regtest", regtest(h));
}

TEST(ScriptFlags, DogeMainnetMatchesDogecoindConnectBlock)
{
    const uint32_t base = f::P2SH | f::CSV;  // CSV: strict until pinned
    auto at = [](uint32_t h) { return doge_script_flags(h); };
    expect_steps("doge mainnet", at, {
        {0, base},                     {1034382, base},
        {1034383, base | f::DERSIG},   {3464750, base | f::DERSIG},
        {3464751, base | f::DERSIG | f::CLTV},
        {5'900'000, base | f::DERSIG | f::CLTV},
    });
    expect_monotone("doge mainnet", at, {1034383, 3464751});
    // Dogecoin disabled segwit (IsWitnessEnabled returns false); Taproot does not exist.
    for (uint32_t h : {0u, 1034383u, 3464751u, 5'900'000u, 0xffffffffu}) {
        EXPECT_EQ(at(h) & (f::WITNESS | f::NULLDUMMY | f::TAPROOT), 0u) << h;
        expect_acceptable("doge mainnet", at(h));
    }
}

// DOGE CSV never activates, and the table sets it at every height anyway.
TEST(ScriptFlags, DogeCsvIsSetThoughItNeverActivates)
{
    EXPECT_TRUE(doge::coin::kDogeMainnetScriptFlagHeights.csv_assumed_active);
    EXPECT_NE(doge_script_flags(5'900'000) & f::CSV, 0u);
    // Without the flag the table drops CSV and nothing else.
    doge::coin::DogeScriptFlagHeights failed = doge::coin::kDogeMainnetScriptFlagHeights;
    failed.csv_assumed_active = false;
    EXPECT_EQ(doge_script_flags(5'900'000, failed), f::P2SH | f::DERSIG | f::CLTV);
}

TEST(ScriptFlags, DogeTestnetAndRegtestTables)
{
    auto testnet = [](uint32_t h) { return doge_script_flags(h, doge::coin::kDogeTestnetScriptFlagHeights); };
    expect_steps("doge testnet", testnet, {
        {708657, f::P2SH | f::CSV},
        {708658, f::P2SH | f::CSV | f::DERSIG},
        {1854704, f::P2SH | f::CSV | f::DERSIG},
        {1854705, f::P2SH | f::CSV | f::DERSIG | f::CLTV},
    });
    auto regtest = [](uint32_t h) { return doge_script_flags(h, doge::coin::kDogeRegtestScriptFlagHeights); };
    expect_steps("doge regtest", regtest, {
        {1250, f::P2SH | f::CSV},
        {1251, f::P2SH | f::CSV | f::DERSIG},
        {1351, f::P2SH | f::CSV | f::DERSIG | f::CLTV},
    });
    expect_monotone("doge testnet", testnet, {708658, 1854705});
    expect_monotone("doge regtest", regtest, {1251, 1351});
}
