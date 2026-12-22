// SPDX-License-Identifier: AGPL-3.0-or-later
// author_fee_test.cpp — SSOT KAT for the built-in author/dev donation policy
// (core/author_fee.hpp), the single source of truth every coin lane
// (DASH/LTC/BTC/DGB/BCH/BIP110) shares for the committed p2pool donation
// field.
//
// The built-in donation is 0.5% (u16 328). DASH, LTC (and the DOGE merged on
// it) and BIP110 mint every share with it. BTC, BCH and DGB mint V35 shares
// too, which pay the donation to the upstream author's own key: with no
// --give-author such a share carries 0.1% (u16 66), and every share of
// version 36 and up 0.5% (u16 328). An explicit --give-author (or
// money.give_author_pct) is used for every version. The settings catalog
// registers 0.5 for DASH/LTC/BIP110 and no compiled value for BTC/BCH/DGB
// (one number would be wrong for one of the two versions).
//
// Folded into the EXISTING allowlisted core_test target (never a new
// add_executable — the #769 "Not Run" trap). Header-only over core, one KAT
// covers every coin lane because all six consume this one policy.

#include <gtest/gtest.h>

#include <core/author_fee.hpp>
#include <core/settings_file.hpp>
#include <impl/bch/catalog_defaults.hpp>
#include <impl/bip110/catalog_defaults.hpp>
#include <impl/btc/catalog_defaults.hpp>
#include <impl/dash/catalog_defaults.hpp>
#include <impl/dgb/catalog_defaults.hpp>
#include <impl/ltc/catalog_defaults.hpp>

#include <cstdint>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>

#ifndef C2POOL_SRC_ROOT
#error "C2POOL_SRC_ROOT must be defined (path of src/)"
#endif

namespace {

// The built-in default is EXACTLY 0.5%, and 0.1% below V36.
TEST(AuthorFee, DefaultIsPointFivePercent)
{
    EXPECT_DOUBLE_EQ(core::kAuthorFeeDefaultPct, 0.5);
    EXPECT_DOUBLE_EQ(core::kAuthorFeePreV36DefaultPct, 0.1);
    EXPECT_EQ(core::kAuthorFeeDefaultFromVersion, 36);
}

// The defaults convert to the committed u16 donation field as 328 and 66 —
// the values the ref preimage and the created share BOTH stamp.
TEST(AuthorFee, DefaultsConvertToU16)
{
    EXPECT_EQ(core::donation_percent_to_u16(core::kAuthorFeeDefaultPct), 328);
    EXPECT_EQ(core::donation_percent_to_u16(core::kAuthorFeePreV36DefaultPct), 66);
}

// The perfect_round conversion (p2pool work.py math) across the reference points
// the DASH KAT (test_dash_mint_runloop.cpp) already pins — now the shared SSOT.
TEST(AuthorFee, ConversionReferencePoints)
{
    EXPECT_EQ(core::donation_percent_to_u16(0.0), 0);
    EXPECT_EQ(core::donation_percent_to_u16(0.1), 66);      // below V36 (BTC/BCH/DGB)
    EXPECT_EQ(core::donation_percent_to_u16(0.3), 197);
    EXPECT_EQ(core::donation_percent_to_u16(0.5), 328);     // the default
    EXPECT_EQ(core::donation_percent_to_u16(2.5), 1638);
    EXPECT_EQ(core::donation_percent_to_u16(100.0), 65535);
}

// Clamps: out-of-range percentages saturate rather than wrap the u16 field.
TEST(AuthorFee, ConversionClamps)
{
    EXPECT_EQ(core::donation_percent_to_u16(250.0), 65535);  // over 100% clamps high
    EXPECT_EQ(core::donation_percent_to_u16(-3.0), 0);       // negative clamps low
}

// BTC/BCH/DGB with no --give-author: the donation follows the share version,
// 66 for a V35 share (and below), 328 from the first V36 share on.
TEST(AuthorFee, UnsetDonationFollowsTheShareVersion)
{
    const std::optional<double> unset;
    for (int64_t v : {int64_t(17), int64_t(33), int64_t(34), int64_t(35)}) {
        SCOPED_TRACE(v);
        EXPECT_DOUBLE_EQ(core::default_author_fee_pct(v), 0.1);
        EXPECT_DOUBLE_EQ(core::author_fee_pct(unset, v), 0.1);
        EXPECT_EQ(core::author_fee_u16(unset, v), 66);
        EXPECT_EQ(core::job_share_donation(std::nullopt, unset, v), 66);
    }
    for (int64_t v : {int64_t(36), int64_t(37)}) {
        SCOPED_TRACE(v);
        EXPECT_DOUBLE_EQ(core::default_author_fee_pct(v), 0.5);
        EXPECT_DOUBLE_EQ(core::author_fee_pct(unset, v), 0.5);
        EXPECT_EQ(core::author_fee_u16(unset, v), 328);
        EXPECT_EQ(core::job_share_donation(std::nullopt, unset, v), 328);
    }
}

// An explicit --give-author is used for every version: V35 and V36 carry the
// same value (0.3% -> 197; 0 -> 0; 0.1 -> 66 on V36 too; 0.5 -> 328 on V35 too).
TEST(AuthorFee, ExplicitDonationIsUsedForEveryVersion)
{
    for (int64_t v : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(v);
        EXPECT_DOUBLE_EQ(core::author_fee_pct(0.3, v), 0.3);
        EXPECT_EQ(core::author_fee_u16(0.3, v), 197);
        EXPECT_EQ(core::author_fee_u16(0.0, v), 0);
        EXPECT_EQ(core::author_fee_u16(0.1, v), 66);
        EXPECT_EQ(core::author_fee_u16(0.5, v), 328);
        EXPECT_EQ(core::job_share_donation(std::nullopt, std::optional<double>(0.3), v), 197);
    }
}

// A split job's own donation wins over both the explicit and the built-in one,
// at every version; the two-argument form (LTC) is unchanged.
TEST(AuthorFee, SplitJobDonationWinsAtEveryVersion)
{
    for (int64_t v : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(v);
        EXPECT_EQ(core::job_share_donation(core::kSplitShareDonation, std::nullopt, v), 32768);
        EXPECT_EQ(core::job_share_donation(core::kSplitShareDonation, std::optional<double>(0.3), v), 32768);
    }
    EXPECT_EQ(core::job_share_donation(std::nullopt, core::kAuthorFeeDefaultPct), 328);
    EXPECT_EQ(core::job_share_donation(std::nullopt, 0.1), 66);
}

// The three-argument form (DGB) converts with donation_percent_to_u16, which
// clamps. On 0..100, in steps of 0.001, it gives the two-argument form's
// round(65535 * pct / 100).
TEST(AuthorFee, ThreeArgumentFormMatchesTheRoundedPercent)
{
    for (int k = 0; k <= 100000; ++k) {
        const double pct = k / 1000.0;
        ASSERT_EQ(core::job_share_donation(std::nullopt, std::optional<double>(pct), 35),
                  core::job_share_donation(std::nullopt, pct)) << pct;
    }
    EXPECT_EQ(core::job_share_donation(std::nullopt, std::optional<double>(250.0), 36), 65535);
    EXPECT_EQ(core::job_share_donation(std::nullopt, std::optional<double>(-3.0), 36), 0);
}

double catalog_give_author(void (*reg)(c2pool::settings::ResolvedConfig&), bool& present)
{
    c2pool::settings::ResolvedConfig rc;
    reg(rc);
    const auto v = rc.get_double("money.give_author_pct");
    present = v.has_value();
    return v.value_or(-1.0);
}

// The settings catalog's compiled money.give_author_pct: 0.5 (the default
// every share carries) on DASH, LTC and BIP110 (main_bip110 reads its
// default from it); none on BTC, BCH and DGB, whose default follows the
// share version.
TEST(AuthorFee, CatalogDefaults)
{
    bool present = false;
    EXPECT_DOUBLE_EQ(catalog_give_author(&c2pool::impl::dash::register_catalog_defaults, present),
                     core::kAuthorFeeDefaultPct);
    EXPECT_TRUE(present) << "dash";
    EXPECT_DOUBLE_EQ(catalog_give_author(&c2pool::impl::ltc::register_catalog_defaults, present),
                     core::kAuthorFeeDefaultPct);
    EXPECT_TRUE(present) << "ltc";
    EXPECT_DOUBLE_EQ(catalog_give_author(&c2pool::impl::bip110::register_catalog_defaults, present),
                     core::kAuthorFeeDefaultPct);
    EXPECT_TRUE(present) << "bip110";
    for (auto reg : {&c2pool::impl::btc::register_catalog_defaults,
                     &c2pool::impl::bch::register_catalog_defaults,
                     &c2pool::impl::dgb::register_catalog_defaults}) {
        catalog_give_author(reg, present);
        EXPECT_FALSE(present) << "a compiled give_author_pct on a coin whose default follows the share version";
    }
}

std::string squashed_src(const std::string& rel)
{
    std::ifstream f(std::string(C2POOL_SRC_ROOT) + "/" + rel, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    std::string out;
    bool ws = false;
    for (char c : text) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
            ws = true;
            continue;
        }
        if (ws && !out.empty())
            out += ' ';
        ws = false;
        out += c;
    }
    return out;
}

// DASH, LTC (DOGE merged rides it) and BIP110 start --give-author at the
// built-in default (0.5% -> 328) for every share. BTC, BCH and DGB leave it
// unset (by share version) until a file or CLI value sets it.
TEST(AuthorFee, CoinMainsStartFromTheDefault)
{
    struct Main {
        const char* file;
        const char* decl;
    };
    const Main fixed[] = {
        {"c2pool/main_dash.cpp", "double dev_donation = core::kAuthorFeeDefaultPct;"},
        {"c2pool/main_ltc.cpp", "double dev_donation = core::kAuthorFeeDefaultPct;"},
        {"c2pool/main_bip110.cpp", "double give_author_pct = core::kAuthorFeeDefaultPct;"},
    };
    for (const auto& m : fixed) {
        const std::string src = squashed_src(m.file);
        ASSERT_FALSE(src.empty()) << m.file;
        EXPECT_NE(src.find(m.decl), std::string::npos) << m.file << ": " << m.decl;
    }
    const Main by_version[] = {
        {"c2pool/main_btc.cpp", "std::optional<double> dev_donation;"},
        {"c2pool/main_bch.cpp", "std::optional<double> dev_donation;"},
        {"c2pool/main_dgb.cpp", "std::optional<double> dev_donation;"},
    };
    for (const auto& m : by_version) {
        const std::string src = squashed_src(m.file);
        ASSERT_FALSE(src.empty()) << m.file;
        EXPECT_NE(src.find(m.decl), std::string::npos) << m.file << ": " << m.decl;
        EXPECT_EQ(src.find("dev_donation = core::kAuthorFeeDefaultPct"), std::string::npos) << m.file;
    }
}

} // namespace
