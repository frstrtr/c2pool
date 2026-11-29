// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// BTC: ShareTracker::compute_merged_payout_hash is memoized by (prev share
// hash, chain_len, network flag); the memo returns the value the direct
// computation returns (rides btc_share_test). Same scenarios as the LTC KAT
// (src/impl/ltc/test/merged_payout_hash_memo_test.cpp), on BTC shares (V36,
// V35 with a P2PKH address string, V35 with an address that does not decode):
//   - randomised forests (shares entering and leaving the verified set, V36
//     shares with merged_addresses), after every add, remove and
//     verified-set change: 4 heads (all when fewer), their parents, 8 random
//     hashes and null, memo == compute_merged_payout_hash_uncached bitwise
//     (a memo that keeps every entry, and the production size);
//   - chain_len through REAL_CHAIN_LENGTH (8640) and back;
//   - reader threads under the shared lock with a writer under the exclusive
//     lock (ThreadSanitizer on the build host);
//   - DISABLED_ speed: S = 8 sessions on a 24k-share forest.
// main_btc's ref_hash_fn has no seam outside the lambda; its call is the
// tracker method compared here.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <boost/log/core.hpp>

#include <core/address_utils.hpp>
#include <core/uint256.hpp>
#include <impl/btc/config_pool.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_check.hpp>
#include <impl/btc/share_tracker.hpp>
#include <sharechain/test/merged_payout_hash_memo_harness.hpp>

namespace {

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint160 payee_hash(uint32_t payee)
{
    const uint256 h = mph_test::make_hash(0xb7c, payee);
    std::vector<unsigned char> b(h.data(), h.data() + 20);
    return uint160(b);
}

struct BtcLane {
    using Tracker = btc::ShareTracker;
    using ShareType = btc::ShareType;
    static constexpr int kKinds = 3;

    static ShareType make_share(const mph_test::Spec& s)
    {
        auto fill = [&](auto* sh) {
            sh->m_hash = s.hash;
            sh->m_prev_hash = s.prev;
            sh->m_bits = s.bits;
            sh->m_max_bits = s.bits;
            sh->m_donation = s.donation;
            sh->m_timestamp = s.timestamp;
            sh->m_absheight = s.absheight;
            sh->m_abswork = uint128(static_cast<uint64_t>(s.absheight) * 1000u);
            sh->m_desired_version = s.desired_version;
            sh->m_min_header.m_timestamp = s.timestamp;
            sh->m_min_header.m_bits = 0x1a0fffff;
        };
        ShareType st;
        if (s.kind == 0) {
            auto* sh = new btc::MergedMiningShare();
            fill(sh);
            sh->m_pubkey_hash = payee_hash(s.payee);
            sh->m_pubkey_type = s.pubkey_type;
            mph_test::set_merged_addresses(sh, s);
            st = sh;
        } else {
            auto* sh = new btc::PaddingBugfixShare();
            fill(sh);
            const std::string addr =
                s.kind == 1 ? core::script_to_address(btc::pubkey_hash_to_script(payee_hash(s.payee), 0), "bc", 0x00, 0x05)
                            : "not-an-address-" + std::to_string(s.payee);
            sh->m_address.m_data.assign(addr.begin(), addr.end());
            st = sh;
        }
        return st;
    }
};

void expect_clean(const mph_test::Compare& c, const char* what)
{
    EXPECT_EQ(c.mismatches, 0u) << what << ": " << c.first_mismatch;
    EXPECT_GT(c.nonzero, 0u) << what << ": no query had a non-zero merged payout hash";
}

}  // namespace

TEST(BtcMergedPayoutHashMemo, RandomForestsMemoEqualsDirectAfterEveryAddAndRemove)
{
    QuietLog quiet;
    for (size_t capacity : {size_t{4096}, chain::MergedPayoutHashMemo::kCapacity}) {
        const auto r = mph_test::run_forests<BtcLane>(capacity == 4096 ? 3 : 1, 300, capacity, 0xb1000);
        expect_clean(r.c, "forest");
        EXPECT_GT(r.hits, r.c.calls / 3) << "capacity " << capacity;
        std::printf("[BtcMergedPayoutHashMemo forests capacity=%zu] calls=%zu nonzero=%zu hits=%llu misses=%llu\n",
                    capacity, r.c.calls, r.c.nonzero, static_cast<unsigned long long>(r.hits),
                    static_cast<unsigned long long>(r.misses));
    }
}

TEST(BtcMergedPayoutHashMemo, ChainLenGrowsAndShrinksThroughTheCap)
{
    QuietLog quiet;
    const auto r = mph_test::run_cap_crossing<BtcLane>(btc::PoolConfig::real_chain_length(), 0xbcafe, 12);
    expect_clean(r.c, "cap");
    EXPECT_GT(r.below_cap, 10u);
    EXPECT_GT(r.at_cap, 10u);
    EXPECT_GT(r.hits, 0u);
}

TEST(BtcMergedPayoutHashMemo, ConcurrentReadersEqualDirectWhileAWriterChangesTheChain)
{
    QuietLog quiet;
    const auto r = mph_test::run_threads<BtcLane>(4, 60, 40, 0xb7ead);
    EXPECT_EQ(r.c.mismatches, 0u);
    EXPECT_GT(r.c.calls, 0u);
    EXPECT_GT(r.c.nonzero, 0u);
    EXPECT_GT(r.hits, 0u);
}

TEST(BtcMergedPayoutHashMemo, DISABLED_SpeedEightSessionsOn24kForest)
{
    QuietLog quiet;
    const auto [off, on] = mph_test::run_speed<BtcLane>(24000, 8, 6, 0xb24000, "Btc");
    std::printf("[Btc merged payout hash speed] x%.1f\n", on / off);
    EXPECT_GT(on, off);
}
