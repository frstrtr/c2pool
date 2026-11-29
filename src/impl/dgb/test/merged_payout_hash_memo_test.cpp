// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// DGB: ShareTracker::compute_merged_payout_hash is memoized by (prev share
// hash, chain_len, network flag); the memo returns the value the direct
// computation returns (rides dgb_share_test). Same scenarios as the LTC KAT
// (src/impl/ltc/test/merged_payout_hash_memo_test.cpp), on DGB shares (V36,
// V35 with a DGB "D..." address, V35 with an address that does not decode),
// plus the stratum job producer:
//   - randomised forests (shares entering and leaving the verified set, V36
//     shares with merged_addresses), after every add, remove and
//     verified-set change: 4 heads (all when fewer), their parents, 8 random
//     hashes and null, memo == compute_merged_payout_hash_uncached bitwise
//     (a memo that keeps every entry, and the production size), on testnet
//     (REAL_CHAIN_LENGTH 400, the cap is reached) and mainnet;
//   - chain_len through REAL_CHAIN_LENGTH and back;
//   - sessions: build_conn_job_inputs (the per-connection job producer
//     lifted from main_dgb) for S = 1..8 sessions of a notify cycle with
//     different payout scripts, local rates and merged addresses, over
//     several cycles: every output field but the random last_txout_nonce
//     equal with the memo on and off;
//   - reader threads under the shared lock with a writer under the exclusive
//     lock (ThreadSanitizer on the build host);
//   - DISABLED_ speed: S = 8 sessions on a 24k-share forest.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include <boost/log/core.hpp>

#include <core/address_utils.hpp>
#include <core/uint256.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/conn_job_producer.hpp>
#include <impl/dgb/params.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_check.hpp>
#include <impl/dgb/share_tracker.hpp>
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

struct TestnetScope {
    bool was = dgb::PoolConfig::is_testnet;
    explicit TestnetScope(bool on) { dgb::PoolConfig::is_testnet = on; }
    ~TestnetScope() { dgb::PoolConfig::is_testnet = was; }
};

uint160 payee_hash(uint32_t payee)
{
    const uint256 h = mph_test::make_hash(0xd6b, payee);
    std::vector<unsigned char> b(h.data(), h.data() + 20);
    return uint160(b);
}

struct DgbLane {
    using Tracker = dgb::ShareTracker;
    using ShareType = dgb::ShareType;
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
            sh->m_min_header.m_bits = 0x1b0404cb;
            sh->m_subsidy = 27700000000ull;
        };
        ShareType st;
        if (s.kind == 0) {
            auto* sh = new dgb::MergedMiningShare();
            fill(sh);
            sh->m_pubkey_hash = payee_hash(s.payee);
            sh->m_pubkey_type = s.pubkey_type;
            mph_test::set_merged_addresses(sh, s);
            st = sh;
        } else {
            auto* sh = new dgb::PaddingBugfixShare();
            fill(sh);
            const std::string addr =
                s.kind == 1 ? core::script_to_address(dgb::pubkey_hash_to_script(payee_hash(s.payee), 0), "dgb", 30, 63)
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

TEST(DgbMergedPayoutHashMemo, RandomForestsMemoEqualsDirectAfterEveryAddAndRemove)
{
    QuietLog quiet;
    for (bool testnet : {true, false}) {
        TestnetScope net(testnet);
        for (size_t capacity : {size_t{4096}, chain::MergedPayoutHashMemo::kCapacity}) {
            const auto r = mph_test::run_forests<DgbLane>(testnet && capacity == 4096 ? 3 : 1, 300, capacity, 0xd1000 + testnet);
            expect_clean(r.c, "forest");
            EXPECT_GT(r.hits, r.c.calls / 3) << "capacity " << capacity;
            std::printf("[DgbMergedPayoutHashMemo forests testnet=%d capacity=%zu] calls=%zu nonzero=%zu "
                        "hits=%llu misses=%llu\n",
                        testnet, capacity, r.c.calls, r.c.nonzero, static_cast<unsigned long long>(r.hits),
                        static_cast<unsigned long long>(r.misses));
        }
    }
}

TEST(DgbMergedPayoutHashMemo, ChainLenGrowsAndShrinksThroughTheCap)
{
    QuietLog quiet;
    for (bool testnet : {true, false}) {
        TestnetScope net(testnet);
        const auto r = mph_test::run_cap_crossing<DgbLane>(dgb::PoolConfig::real_chain_length(), 0xdcafe, testnet ? 30 : 12);
        expect_clean(r.c, "cap");
        EXPECT_GT(r.below_cap, 10u);
        EXPECT_GT(r.at_cap, 10u);
        EXPECT_GT(r.hits, 0u);
    }
}

namespace {

// Every ConnCoinbasePplnsInputs field but last_txout_nonce (a random draw per
// call, make_last_txout_nonce).
std::string inputs_fingerprint(const std::optional<dgb::coin::ConnCoinbasePplnsInputs>& o)
{
    if (!o)
        return "none";
    auto hex = [](const std::vector<unsigned char>& v) {
        static const char* H = "0123456789abcdef";
        std::string r;
        for (auto b : v) {
            r += H[b >> 4];
            r += H[b & 15];
        }
        return r;
    };
    std::string s = hex(o->coinbase_script) + "|" + (o->segwit_commitment_script ? hex(*o->segwit_commitment_script) : "-") + "|";
    for (const auto& [k, w] : o->weights)
        s += hex(k) + "=" + w.GetHex() + ",";
    s += "|" + o->total_weight.GetHex() + "|" + std::to_string(o->subsidy) + "|" + std::to_string(o->use_v36_pplns) +
         "|" + hex(o->finder_script) + "|" + hex(o->donation_script) + "|" + o->ref_hash.GetHex() + "|" +
         std::to_string(o->share_version) + "|" +
         std::to_string(o->desired_version) + "|" + std::to_string(o->frozen_absheight) + "|" +
         o->frozen_abswork.GetHex() + "|" + o->frozen_far_share_hash.GetHex() + "|" +
         std::to_string(o->frozen_max_bits) + "|" + std::to_string(o->frozen_bits) + "|" +
         std::to_string(o->frozen_timestamp) + "|" + o->frozen_merged_payout_hash.GetHex();
    return s;
}

dgb::ConnJobRequest session_request(const uint256& prev, uint32_t i, uint32_t now)
{
    dgb::ConnJobRequest req;
    req.prev_share_hash = prev;
    req.payout_script = dgb::pubkey_hash_to_script(payee_hash(5000 + i), static_cast<uint8_t>(i % 3));
    req.merged_addrs = {{0x62u, dgb::pubkey_hash_to_script(payee_hash(6000 + i), 0)}};
    req.next_block_height = 20000000;
    req.block_bits = 0x1b0404cb;
    req.block_value = 27700000000ull;
    req.local_hash_rate = 1.0e6 * (i + 1);   // a different desired target per session
    req.now = now;
    req.donation = static_cast<uint16_t>(66 + i);
    return req;
}

}  // namespace

TEST(DgbMergedPayoutHashMemo, SessionsConnJobInputsEqualWithMemoOnAndOff)
{
    QuietLog quiet;
    TestnetScope testnet(true);
    const auto params = dgb::make_coin_params(true);
    dgb::ShareTracker t;
    mph_test::Forest<DgbLane> f(t, 0xd5e55);
    uint256 best = f.extend(uint256(), 430);
    const uint256 fork = f.extend(f.spec_of.at(best).prev, 3);
    const auto versions = [] { return std::pair<int64_t, uint64_t>{36, 36}; };
    size_t compared = 0, nonzero = 0;
    for (int cycle = 0; cycle < 6; ++cycle) {
        if (cycle % 3 == 2)
            best = f.extend(best, 1);
        const uint32_t now = 1700000000u + 9000u + static_cast<uint32_t>(cycle);
        for (const uint256& prev : {best, fork}) {
            for (uint32_t S = 1; S <= 8; ++S) {
                std::vector<std::string> on, off;
                t.set_merged_payout_hash_memo_for_test(false);
                for (uint32_t i = 0; i < S; ++i)
                    off.push_back(inputs_fingerprint(dgb::build_conn_job_inputs(t, params, session_request(prev, i, now), versions)));
                t.set_merged_payout_hash_memo_for_test(true);
                const auto st0 = t.merged_payout_hash_memo_for_test().stats();
                std::optional<dgb::coin::ConnCoinbasePplnsInputs> last;
                for (uint32_t i = 0; i < S; ++i) {
                    last = dgb::build_conn_job_inputs(t, params, session_request(prev, i, now), versions);
                    on.push_back(inputs_fingerprint(last));
                }
                const auto st = t.merged_payout_hash_memo_for_test().stats();
                ASSERT_EQ(on, off) << "cycle " << cycle << " S=" << S;
                ASSERT_TRUE(last.has_value());
                EXPECT_EQ(st.hits - st0.hits, S - 1u);
                EXPECT_EQ(st.misses - st0.misses, 1u);
                if (!last->frozen_merged_payout_hash.IsNull())
                    ++nonzero;
                compared += S;
            }
        }
    }
    EXPECT_GT(nonzero, 0u);
    std::printf("[DgbMergedPayoutHashMemo sessions] %zu job inputs compared\n", compared);
}

TEST(DgbMergedPayoutHashMemo, ConcurrentReadersEqualDirectWhileAWriterChangesTheChain)
{
    QuietLog quiet;
    TestnetScope testnet(true);
    const auto r = mph_test::run_threads<DgbLane>(4, 60, 40, 0xd7ead);
    EXPECT_EQ(r.c.mismatches, 0u);
    EXPECT_GT(r.c.calls, 0u);
    EXPECT_GT(r.c.nonzero, 0u);
    EXPECT_GT(r.hits, 0u);
}

TEST(DgbMergedPayoutHashMemo, DISABLED_SpeedEightSessionsOn24kForest)
{
    QuietLog quiet;
    TestnetScope mainnet(false);   // REAL_CHAIN_LENGTH 2880
    const auto [off, on] = mph_test::run_speed<DgbLane>(24000, 8, 6, 0xd24000, "Dgb");
    std::printf("[Dgb merged payout hash speed] x%.1f\n", on / off);
    EXPECT_GT(on, off);
}
