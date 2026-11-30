// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// ShareTracker::compute_merged_payout_hash is memoized by (prev share hash,
// chain_len, network flag); the memo returns the value the direct
// computation returns (rides share_test).
//
//   - randomised forests (V36, 3601 and V35-address shares, missing parents,
//     forks, head / tail-child removals, re-adds, hashes that share their low
//     64 bits, shares entering and leaving the verified set, merged_addresses
//     on V36 and 3601 shares): after every add, remove and verified-set
//     change, for 4 heads (all when fewer), their parents, 8 random hashes
//     and the null hash, the memo result equals
//     compute_merged_payout_hash_uncached bitwise, with a memo large enough
//     to keep every entry (a stale entry would be served) and with the
//     production size;
//   - chain_len across the cap: a chain whose height grows through
//     REAL_CHAIN_LENGTH (missing parents arriving) and shrinks back through it
//     (tail children removed), every step compared;
//   - sessions: the ref_hash_fn chain-position fields (ref_hash_chain_position,
//     lifted from main_ltc) and the ref hash, for S = 1..8 sessions of a notify
//     cycle, over several cycles with the chain changing between them: every
//     RefHashResult field it sets but the clock-mixed last_txout_nonce equal
//     with the memo on and off, and the memo hit for every session after the
//     first;
//   - threads: reader threads under the shared lock and a writer adding and
//     removing shares under the exclusive lock; every reader result equals the
//     direct computation (run under ThreadSanitizer on the build host);
//   - DISABLED_ speed: calls/s with and without the memo for S = 8 sessions on
//     a 24k-share forest (mainnet REAL_CHAIN_LENGTH).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <random>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/log/core.hpp>

#include <core/address_utils.hpp>
#include <core/pack.hpp>
#include <core/stratum_types.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/params.hpp>
#include <impl/ltc/ref_hash_chain_position.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>
#include <impl/ltc/share_tracker.hpp>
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
    bool was = ltc::PoolConfig::is_testnet;
    explicit TestnetScope(bool on) { ltc::PoolConfig::is_testnet = on; }
    ~TestnetScope() { ltc::PoolConfig::is_testnet = was; }
};

uint160 payee_hash(uint32_t payee)
{
    const uint256 h = mph_test::make_hash(0xba1ee, payee);
    std::vector<unsigned char> b(h.data(), h.data() + 20);
    return uint160(b);
}

// kind 0: V36 share; 1: 3601 share; 2: V35 share with a P2PKH address string;
// 3: V35 share with an address that does not decode (raw-bytes fallback).
struct LtcLane {
    using Tracker = ltc::ShareTracker;
    using ShareType = ltc::ShareType;
    static constexpr int kKinds = 4;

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
        if (s.kind == 0 || s.kind == 1) {
            auto set_pubkey = [&](auto* sh) {
                fill(sh);
                sh->m_pubkey_hash = payee_hash(s.payee);
                sh->m_pubkey_type = s.pubkey_type;
                mph_test::set_merged_addresses(sh, s);
            };
            if (s.kind == 1) {
                auto* sh = new ltc::MergedMiningShareV3601();
                set_pubkey(sh);
                st = sh;
            } else {
                auto* sh = new ltc::MergedMiningShare();
                set_pubkey(sh);
                st = sh;
            }
        } else {
            auto* sh = new ltc::PaddingBugfixShare();
            fill(sh);
            std::string addr;
            if (s.kind == 2)
                addr = core::script_to_address(ltc::pubkey_hash_to_script(payee_hash(s.payee), 0), "ltc", 0x30, 0x32);
            else
                addr = "not-an-address-" + std::to_string(s.payee);
            sh->m_address.m_data.assign(addr.begin(), addr.end());
            st = sh;
        }
        return st;
    }
};

using Forest = mph_test::Forest<LtcLane>;

void expect_clean(const mph_test::Compare& c, const char* what)
{
    EXPECT_EQ(c.mismatches, 0u) << what << ": " << c.first_mismatch;
    EXPECT_GT(c.nonzero, 0u) << what << ": no query had a non-zero merged payout hash";
}

}  // namespace

// ── Randomised forests, chain_len through the cap ───────────────────────────

TEST(LtcMergedPayoutHashMemo, RandomForestsMemoEqualsDirectAfterEveryAddAndRemove)
{
    QuietLog quiet;
    TestnetScope testnet(true);   // REAL_CHAIN_LENGTH 400: the forests reach the cap
    for (size_t capacity : {size_t{4096}, chain::MergedPayoutHashMemo::kCapacity}) {
        const auto r = mph_test::run_forests<LtcLane>(capacity == 4096 ? 3 : 1, 300, capacity, 0x1000);
        expect_clean(r.c, "forest");
        EXPECT_GT(r.hits, r.c.calls / 3) << "capacity " << capacity;
        std::printf("[LtcMergedPayoutHashMemo forests capacity=%zu] calls=%zu nonzero=%zu hits=%llu misses=%llu\n",
                    capacity, r.c.calls, r.c.nonzero, static_cast<unsigned long long>(r.hits),
                    static_cast<unsigned long long>(r.misses));
    }
}

TEST(LtcMergedPayoutHashMemo, ChainLenGrowsAndShrinksThroughTheCap)
{
    QuietLog quiet;
    TestnetScope testnet(true);
    const auto r = mph_test::run_cap_crossing<LtcLane>(ltc::PoolConfig::real_chain_length(), 0xcafe);
    expect_clean(r.c, "cap");
    EXPECT_GT(r.below_cap, 10u);
    EXPECT_GT(r.at_cap, 10u);
    EXPECT_GT(r.hits, 0u);
}

// ── Sessions: the ref_hash_fn chain position and ref hash ───────────────────

namespace {

struct Session {
    std::vector<unsigned char> coinbase;
    uint160 pubkey_hash;
    uint8_t pubkey_type{0};
    uint16_t donation{50};
    uint256 desired_target;
};

Session make_session(uint32_t i)
{
    Session s;
    s.coinbase = {0x03, static_cast<unsigned char>(i), 0x42, 0x00, static_cast<unsigned char>(0x10 + i)};
    s.pubkey_hash = payee_hash(1000 + i);
    s.pubkey_type = static_cast<uint8_t>(i % 3);
    s.donation = static_cast<uint16_t>(50 + 7 * i);
    s.desired_target.SetHex("000000ffff000000000000000000000000000000000000000000000000000000");
    s.desired_target = s.desired_target >> i;
    return s;
}

// main_ltc's ref_hash_fn for one session, from the RefHashParams fields to the
// RefHashResult (the parts that do not read the tracker are set from the
// session as the lambda sets them).
core::stratum::RefHashResult session_ref(ltc::ShareTracker& t, const core::CoinParams& params,
                                         const Session& s, const uint256& prev, uint32_t block_bits,
                                         uint32_t ntime, const std::vector<ltc::MergedCoinbaseEntry>& mci)
{
    const int64_t share_version = 36;
    ltc::RefHashParams p;
    p.share_version = share_version;
    p.prev_share = prev;
    p.coinbase_scriptSig = s.coinbase;
    p.share_nonce = 0;
    p.subsidy = 625000000;
    p.donation = s.donation;
    p.desired_version = 36;
    auto [sm, sb] = t.compute_share_target(prev, ntime, s.desired_target);
    p.max_bits = sm;
    p.bits = sb;
    p.timestamp = ntime;
    p.pubkey_hash = s.pubkey_hash;
    p.pubkey_type = s.pubkey_type;
    ltc::MergedAddressEntry e;
    e.m_chain_id = 0x62;
    e.m_script.m_data = ltc::pubkey_hash_to_script(s.pubkey_hash, 0);
    p.merged_addresses.push_back(e);

    ltc::ref_hash_chain_position(t, p, s.desired_target, block_bits, share_version);

    p.merged_coinbase_info = mci;
    auto [rh, nonce] = ltc::compute_ref_hash_for_work(p, params);
    core::stratum::RefHashResult r;
    r.ref_hash = rh;
    r.last_txout_nonce = nonce;
    r.absheight = p.absheight;
    r.abswork = p.abswork;
    r.far_share_hash = p.far_share_hash;
    r.max_bits = p.max_bits;
    r.bits = p.bits;
    r.timestamp = p.timestamp;
    r.merged_payout_hash = p.merged_payout_hash;
    r.share_version = share_version;
    r.desired_version = p.desired_version;
    if (!p.merged_coinbase_info.empty()) {
        PackStream mci_stream;
        mci_stream << p.merged_coinbase_info;
        auto span = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(mci_stream.data()),
                                                   mci_stream.size());
        r.frozen_merged_coinbase_info.assign(span.begin(), span.end());
    }
    return r;
}

// The RefHashResult fields session_ref sets, but last_txout_nonce
// (compute_ref_hash_for_work mixes the wall clock into it).
std::string ref_fingerprint(const core::stratum::RefHashResult& r)
{
    std::string out = r.ref_hash.GetHex() + "|" + std::to_string(r.absheight) + "|" + r.abswork.GetHex() + "|" + r.far_share_hash.GetHex() +
                      "|" + std::to_string(r.max_bits) + "|" + std::to_string(r.bits) + "|" +
                      std::to_string(r.timestamp) + "|" + r.merged_payout_hash.GetHex() + "|" +
                      std::to_string(r.share_version) + "|" + std::to_string(r.desired_version) + "|";
    for (auto b : r.frozen_merged_coinbase_info)
        out += std::to_string(b) + ",";
    return out;
}

}  // namespace

TEST(LtcMergedPayoutHashMemo, SessionsRefHashResultEqualWithMemoOnAndOff)
{
    QuietLog quiet;
    TestnetScope testnet(true);
    const auto params = ltc::make_coin_params(true);
    std::vector<ltc::MergedCoinbaseEntry> mci(1);
    mci[0].m_chain_id = 0x62;
    mci[0].m_coinbase_value = 1000000000000ull;
    mci[0].m_block_height = 5000000;
    mci[0].m_block_header.m_data.assign(80, 0x5a);
    mci[0].m_coinbase_script.m_data = {0x03, 0x01, 0x02, 0x03};

    ltc::ShareTracker t;
    Forest f(t, 0x5e55);
    uint256 best = f.extend(uint256(), 420);   // past REAL_CHAIN_LENGTH
    const uint256 fork = f.extend(t.chain.get_index(best)->tail, 3);
    size_t compared = 0;
    for (int cycle = 0; cycle < 6; ++cycle) {
        if (cycle % 3 == 2)
            best = f.extend(best, 1);   // a new best share; the other cycles are tx-only refreshes
        const uint32_t ntime = 1700000000u + 5000u + static_cast<uint32_t>(cycle);
        for (const uint256& prev : {best, fork, t.chain.get_index(best)->tail}) {
            for (uint32_t S = 1; S <= 8; ++S) {
                std::vector<std::string> on, off;
                t.set_merged_payout_hash_memo_for_test(false);
                for (uint32_t i = 0; i < S; ++i)
                    off.push_back(ref_fingerprint(session_ref(t, params, make_session(i), prev, 0x1a0fffff, ntime, mci)));
                t.set_merged_payout_hash_memo_for_test(true);
                const auto st0 = t.merged_payout_hash_memo_for_test().stats();
                for (uint32_t i = 0; i < S; ++i)
                    on.push_back(ref_fingerprint(session_ref(t, params, make_session(i), prev, 0x1a0fffff, ntime, mci)));
                const auto st = t.merged_payout_hash_memo_for_test().stats();
                ASSERT_EQ(on, off) << "cycle " << cycle << " S=" << S;
                EXPECT_EQ(st.hits - st0.hits, S - 1u) << "every session after the first is a hit";
                EXPECT_EQ(st.misses - st0.misses, 1u);
                compared += S;
            }
        }
    }
    const auto r = session_ref(t, params, make_session(0), best, 0x1a0fffff, 1700009000u, mci);
    EXPECT_FALSE(r.merged_payout_hash.IsNull());
    std::printf("[LtcMergedPayoutHashMemo sessions] %zu RefHashResults compared\n", compared);
}

// ── Threads ─────────────────────────────────────────────────────────────────

TEST(LtcMergedPayoutHashMemo, ConcurrentReadersEqualDirectWhileAWriterChangesTheChain)
{
    QuietLog quiet;
    TestnetScope testnet(true);
    const auto r = mph_test::run_threads<LtcLane>(4, 60, 40, 0x7ead);
    EXPECT_EQ(r.c.mismatches, 0u);
    EXPECT_GT(r.c.calls, 0u);
    EXPECT_GT(r.c.nonzero, 0u);
    EXPECT_GT(r.hits, 0u);
}

// ── Speed (build host; run with --gtest_also_run_disabled_tests) ────────────

TEST(LtcMergedPayoutHashMemo, DISABLED_SpeedEightSessionsOn24kForest)
{
    QuietLog quiet;
    TestnetScope mainnet(false);   // REAL_CHAIN_LENGTH 8640
    const auto params = ltc::make_coin_params(false);
    ltc::ShareTracker t;
    Forest f(t, 0x24000);
    f.payees = 60;
    uint256 best = f.extend(uint256(), 24000);
    for (int k = 0; k < 6; ++k)
        f.extend(f.spec_of.at(best).prev, 2);   // fork heads near the tip
    std::vector<ltc::MergedCoinbaseEntry> mci;
    const int S = 8, kCycles = 6;

    auto bench = [&](bool memo, bool full_ref) {
        t.set_merged_payout_hash_memo_for_test(memo);
        uint256 last;
        size_t calls = 0;
        const auto t0 = std::chrono::steady_clock::now();
        for (int cycle = 0; cycle < kCycles; ++cycle) {
            for (int i = 0; i < S; ++i) {
                if (full_ref)
                    last = session_ref(t, params, make_session(i), best, 0x1a0fffff, 1800000000u, mci).merged_payout_hash;
                else
                    last = t.compute_merged_payout_hash(best, uint256());
                ++calls;
            }
        }
        const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        std::printf("[LtcMergedPayoutHashMemo speed] %-26s memo=%-3s %zu calls in %.3f s: %.1f calls/s "
                    "(%.3f ms/call) [%s]\n",
                    full_ref ? "ref_hash_chain_position" : "compute_merged_payout_hash", memo ? "on" : "off", calls,
                    s, calls / s, 1000.0 * s / calls, last.GetHex().substr(0, 8).c_str());
        return calls / s;
    };
    const double off = bench(false, false), on = bench(true, false);
    const double roff = bench(false, true), ron = bench(true, true);
    std::printf("[LtcMergedPayoutHashMemo speed] chain=%zu S=%d: merged hash x%.1f, ref chain position x%.1f\n",
                t.chain.size(), S, on / off, ron / roff);
    EXPECT_GT(on, off);
}
