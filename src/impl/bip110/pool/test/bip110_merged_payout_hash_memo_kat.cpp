// SPDX-License-Identifier: AGPL-3.0-or-later
// bip110_merged_payout_hash_memo_kat: ShareTracker::compute_merged_payout_hash
// is memoized by (prev share hash, chain_len, network flag); the memo returns
// the value the direct computation returns. Same scenarios as the LTC KAT
// (src/impl/ltc/test/merged_payout_hash_memo_test.cpp), on BIP110 V36 shares:
//   - randomised forests (shares entering and leaving the verified set, V36
//     shares with merged_addresses), after every add, remove and
//     verified-set change: 4 heads (all when fewer), their parents, 8 random
//     hashes and null, memo == compute_merged_payout_hash_uncached bitwise
//     (a memo that keeps every entry, and the production size);
//   - chain_len through REAL_CHAIN_LENGTH (8640) and back;
//   - reader threads under the shared lock with a writer under the exclusive
//     lock (ThreadSanitizer on the build host);
//   - with --speed: S = 8 sessions on a 24k-share forest, calls/s with and
//     without the memo; with --threads-only: the thread scenario alone (the
//     ThreadSanitizer run).
// main_bip110's ref_hash_fn has no seam outside the lambda; its call is the
// tracker method compared here.

#include "../share_tracker.hpp"
#include "../config_pool.hpp"

#include <sharechain/test/merged_payout_hash_memo_harness.hpp>

#include <boost/log/core.hpp>

#include <core/uint256.hpp>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_fail = 0;

void expect_true(const std::string& name, bool cond)
{
    if (cond) std::printf("  [ok]   %s\n", name.c_str());
    else { std::printf("  [FAIL] %s\n", name.c_str()); ++g_fail; }
}

uint160 payee_hash(uint32_t payee)
{
    const uint256 h = mph_test::make_hash(0xb110, payee);
    std::vector<unsigned char> b(h.data(), h.data() + 20);
    return uint160(b);
}

struct Bip110Lane {
    using Tracker = bip110::pool::ShareTracker;
    using ShareType = bip110::pool::ShareType;
    static constexpr int kKinds = 1;

    static ShareType make_share(const mph_test::Spec& s)
    {
        auto* sh = new bip110::pool::MergedMiningShare();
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
        sh->m_pubkey_hash = payee_hash(s.payee);
        sh->m_pubkey_type = s.pubkey_type;
        mph_test::set_merged_addresses(sh, s);
        ShareType st;
        st = sh;
        return st;
    }
};

void check(const char* what, const mph_test::Result& r)
{
    std::printf("  %s: calls=%zu nonzero=%zu hits=%llu misses=%llu below_cap=%zu at_cap=%zu\n", what, r.c.calls,
                r.c.nonzero, static_cast<unsigned long long>(r.hits), static_cast<unsigned long long>(r.misses),
                r.below_cap, r.at_cap);
    if (r.c.mismatches)
        std::printf("  first mismatch: %s\n", r.c.first_mismatch.c_str());
    expect_true(std::string(what) + ": memo == direct for every query", r.c.mismatches == 0);
    expect_true(std::string(what) + ": some merged payout hash is non-zero", r.c.nonzero > 0);
    expect_true(std::string(what) + ": the memo was hit", r.hits > 0);
}

}  // namespace

int main(int argc, char** argv)
{
    boost::log::core::get()->set_logging_enabled(false);
    bool speed = false, threads_only = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--speed") == 0)
            speed = true;
        if (std::strcmp(argv[i], "--threads-only") == 0)
            threads_only = true;
    }

    std::printf("bip110_merged_payout_hash_memo_kat\n");
    for (size_t capacity : {size_t{4096}, chain::MergedPayoutHashMemo::kCapacity}) {
        if (threads_only)
            break;
        const auto r = mph_test::run_forests<Bip110Lane>(capacity == 4096 ? 3 : 1, 300, capacity, 0xb1101000);
        check(capacity == 4096 ? "forests (memo keeps every entry)" : "forests (production memo size)", r);
        expect_true("forests: hits > calls/3", r.hits > r.c.calls / 3);
    }
    if (!threads_only) {
        const auto r = mph_test::run_cap_crossing<Bip110Lane>(bip110::pool::PoolConfig::real_chain_length(), 0xb110cafe, 12);
        check("chain_len through the cap", r);
        expect_true("cap: steps below the cap", r.below_cap > 10);
        expect_true("cap: steps at the cap", r.at_cap > 10);
    }
    {
        const auto r = mph_test::run_threads<Bip110Lane>(4, 60, 40, 0xb1107ead);
        check("reader threads + writer", r);
    }
    if (speed) {
        const auto [off, on] = mph_test::run_speed<Bip110Lane>(24000, 8, 6, 0xb11024000, "Bip110");
        std::printf("  speed: x%.1f\n", on / off);
        expect_true("speed: memo faster", on > off);
    }

    if (g_fail) {
        std::printf("bip110_merged_payout_hash_memo_kat: %d FAILED\n", g_fail);
        return 1;
    }
    std::printf("bip110_merged_payout_hash_memo_kat: all passed\n");
    return 0;
}
