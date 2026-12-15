// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A share whose coinbase does not match the PPLNS payouts (share_check step
// 3, GenerateShareTransaction mismatch) is refused. The refusal logs a few
// GENTX-MISMATCH lines; nothing it logs by default grows with the PPLNS
// window. The full dump (the coinbase built again with every diagnostic
// line, then one [PPLNS-WALK] line per window share) is off unless
// C2POOL_LTC_GENTX_DUMP is exactly "1", and then runs at most 5 times a
// process (share_check.hpp gentx_full_dump_ref, take_gentx_full_dump).
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>

#include <gtest/gtest.h>

#include <boost/log/core.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/params.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>
#include <impl/ltc/share_tracker.hpp>

namespace {

constexpr uint32_t kT = 1700000000;   // the 3601 flag day the tests use; V36 shares are before it
constexpr uint32_t kBits = 0x1e0fffff;
constexpr int kChain = 410;           // deeper than the testnet PPLNS window (400)

uint256 hx(uint64_t n)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(n));
    std::string t(buf);
    uint256 v;
    v.SetHex(std::string(64 - t.size(), '0') + t);
    return v;
}

ltc::MergedMiningShare* make(uint64_t id, const uint256& prev, uint32_t ts)
{
    auto* sh = new ltc::MergedMiningShare();
    sh->m_hash = hx(id);
    sh->m_prev_hash = prev;
    sh->m_desired_version = 36;
    sh->m_bits = kBits;
    sh->m_max_bits = kBits;
    sh->m_timestamp = ts;
    sh->m_donation = 50;
    sh->m_pubkey_hash.SetHex(std::string(38, '0') + std::to_string(id % 7 + 1) + "1");
    sh->m_hash_link.m_state.m_data.assign(32, 0x4c);
    sh->m_hash_link.m_length = 64;
    return sh;
}

uint256 build_chain(ltc::ShareTracker& tr, uint64_t id0, int n, uint32_t ts0)
{
    uint256 prev;
    for (int i = 0; i < n; ++i)
    {
        auto* sh = make(id0 + i, prev, ts0 + i);
        prev = sh->m_hash;
        ltc::ShareType st;
        st = sh;
        tr.add(st);
    }
    return prev;
}

// Records every Boost.Log line while it lives.
class LogCapture
{
public:
    LogCapture() : stream_(boost::make_shared<std::ostringstream>())
    {
        was_enabled_ = boost::log::core::get()->get_logging_enabled();
        boost::log::core::get()->set_logging_enabled(true);
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(stream_);
        backend->auto_flush(true);
        sink_ = boost::make_shared<sink_t>(backend);
        boost::log::core::get()->add_sink(sink_);
    }
    ~LogCapture()
    {
        boost::log::core::get()->remove_sink(sink_);
        boost::log::core::get()->set_logging_enabled(was_enabled_);
    }
    std::string str() const { return stream_->str(); }

private:
    using sink_t = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> stream_;
    boost::shared_ptr<sink_t> sink_;
    bool was_enabled_{false};
};

size_t count_of(const std::string& text, const std::string& needle)
{
    size_t n = 0;
    for (size_t at = text.find(needle); at != std::string::npos; at = text.find(needle, at + needle.size()))
        ++n;
    return n;
}

size_t lines_of(const std::string& text)
{
    return count_of(text, "\n");
}

class GentxMismatchDump : public ::testing::Test {
protected:
    void SetUp() override
    {
        was_testnet_ = ltc::PoolConfig::is_testnet;
        ltc::PoolConfig::is_testnet = true;   // CHAIN_LENGTH 400
        ltc::PoolConfig::v3601_activation_time_override = kT;
        was_on_ = ltc::gentx_full_dump_ref().load();
        was_left_ = ltc::gentx_full_dumps_left_ref().load();
        tip_ = build_chain(tr_, 0x1000, kChain, kT - 1000);
    }
    void TearDown() override
    {
        ltc::gentx_full_dumps_left_ref().store(was_left_);
        ltc::gentx_full_dump_ref().store(was_on_);
        ltc::PoolConfig::v3601_activation_time_override.reset();
        ltc::PoolConfig::is_testnet = was_testnet_;
    }

    // share_check on a V36 child of the tip that claims coinbase txid
    // `gentx`; returns the refusal message ("" when it passed).
    std::string check(uint64_t id, const uint256& gentx)
    {
        std::unique_ptr<ltc::MergedMiningShare> x(make(id, tip_, kT - 1));
        const auto params = ltc::make_coin_params(true);
        try {
            ltc::share_check(*x, x->m_hash, gentx, tr_, params);
            return "";
        } catch (const std::exception& e) {
            return e.what();
        }
    }

    // The coinbase txid share_check expects of that child.
    uint256 expected(uint64_t id)
    {
        std::unique_ptr<ltc::MergedMiningShare> x(make(id, tip_, kT - 1));
        const auto params = ltc::make_coin_params(true);
        return ltc::generate_share_transaction(*x, tr_, params, false, true);
    }

    ltc::ShareTracker tr_;
    uint256 tip_;
    bool was_testnet_{false};
    bool was_on_{false};
    int was_left_{0};
};

} // namespace

TEST(GentxFullDumpSwitch, OnlyExactlyOneTurnsItOn)
{
    EXPECT_FALSE(ltc::gentx_full_dump_of(nullptr));
    EXPECT_FALSE(ltc::gentx_full_dump_of(""));
    EXPECT_FALSE(ltc::gentx_full_dump_of("0"));
    EXPECT_FALSE(ltc::gentx_full_dump_of("true"));
    EXPECT_FALSE(ltc::gentx_full_dump_of("yes"));
    EXPECT_FALSE(ltc::gentx_full_dump_of(" 1"));
    EXPECT_FALSE(ltc::gentx_full_dump_of("11"));
    EXPECT_TRUE(ltc::gentx_full_dump_of("1"));
}

TEST(GentxFullDumpSwitch, BudgetIsTakenOneAtATimeAndNeverBelowZero)
{
    const int was = ltc::gentx_full_dumps_left_ref().load();
    ltc::gentx_full_dumps_left_ref().store(2);
    EXPECT_TRUE(ltc::take_gentx_full_dump());
    EXPECT_TRUE(ltc::take_gentx_full_dump());
    EXPECT_FALSE(ltc::take_gentx_full_dump());
    EXPECT_FALSE(ltc::take_gentx_full_dump());
    EXPECT_EQ(ltc::gentx_full_dumps_left_ref().load(), 0);
    ltc::gentx_full_dumps_left_ref().store(was);
}

// The share with the expected coinbase is not refused for its coinbase (a
// later step may still refuse these synthetic shares): the fixture reaches
// step 3 and the mismatch below is the coinbase's.
TEST_F(GentxMismatchDump, ExpectedCoinbasePassesStepThree)
{
    const uint256 want = expected(0xa000);
    ASSERT_FALSE(want.IsNull());
    const std::string m = check(0xa000, want);
    EXPECT_EQ(m.find("GenerateShareTransaction mismatch"), std::string::npos) << m;
}

// Default: a mismatching share is refused and its log does not walk the
// window: no re-run, no [PPLNS-WALK] line, a few lines per refusal.
TEST_F(GentxMismatchDump, OffByDefaultRefusesWithAFewLines)
{
    ltc::gentx_full_dump_ref().store(false);
    ltc::gentx_full_dumps_left_ref().store(5);
    std::string logged;
    std::string m1, m2;
    {
        LogCapture cap;
        m1 = check(0xa001, uint256());
        m2 = check(0xa002, uint256());
        logged = cap.str();
    }
    EXPECT_NE(m1.find("GenerateShareTransaction mismatch"), std::string::npos) << m1;
    EXPECT_NE(m2.find("GenerateShareTransaction mismatch"), std::string::npos) << m2;
    EXPECT_EQ(count_of(logged, "GENTX-MISMATCH detail"), 2u) << logged;
    EXPECT_EQ(count_of(logged, "[PPLNS-WALK]"), 0u) << logged;
    EXPECT_EQ(count_of(logged, "Re-running generate_share_transaction"), 0u) << logged;
    EXPECT_LE(count_of(logged, "full dump off"), 1u) << logged;
    EXPECT_LT(lines_of(logged), 60u) << logged;
    EXPECT_EQ(ltc::gentx_full_dumps_left_ref().load(), 5) << "the budget is untouched while the dump is off";
}

// Switched on: the first mismatch logs the full dump (one [PPLNS-WALK] line
// per window share), and once the budget is spent a mismatch logs a few
// lines again.
TEST_F(GentxMismatchDump, OnDumpsUntilTheBudgetIsSpent)
{
    ltc::gentx_full_dump_ref().store(true);
    ltc::gentx_full_dumps_left_ref().store(1);
    std::string first, second;
    std::string m1, m2;
    {
        LogCapture cap;
        m1 = check(0xa003, uint256());
        first = cap.str();
    }
    {
        LogCapture cap;
        m2 = check(0xa004, uint256());
        second = cap.str();
    }
    EXPECT_NE(m1.find("GenerateShareTransaction mismatch"), std::string::npos) << m1;
    EXPECT_NE(m2.find("GenerateShareTransaction mismatch"), std::string::npos) << m2;

    EXPECT_EQ(count_of(first, "Re-running generate_share_transaction"), 1u);
    EXPECT_GE(count_of(first, "[PPLNS-WALK]"), 400u) << "one line per share of the testnet window";

    EXPECT_EQ(count_of(second, "GENTX-MISMATCH detail"), 1u) << second;
    EXPECT_EQ(count_of(second, "[PPLNS-WALK]"), 0u) << second;
    EXPECT_EQ(count_of(second, "Re-running generate_share_transaction"), 0u) << second;
    EXPECT_LT(lines_of(second), 30u) << second;
    EXPECT_EQ(ltc::gentx_full_dumps_left_ref().load(), 0);
}

// Timing on the mainnet window (8640 shares), logged to a file as a node
// logs: one mismatch with the dump off, one with it on. Prints the times;
// asserts only that the refusal and the dump happened. Run by hand:
//   --gtest_also_run_disabled_tests --gtest_filter='*MainnetWindowTiming*'
TEST(GentxMismatchDumpTiming, DISABLED_MainnetWindowTiming)
{
    const bool was_testnet = ltc::PoolConfig::is_testnet;
    const bool was_on = ltc::gentx_full_dump_ref().load();
    const int was_left = ltc::gentx_full_dumps_left_ref().load();
    ltc::PoolConfig::is_testnet = false;   // REAL_CHAIN_LENGTH 8640
    ltc::PoolConfig::v3601_activation_time_override = kT;

    ltc::ShareTracker tr;
    const int n = static_cast<int>(ltc::PoolConfig::real_chain_length()) + 10;
    const uint256 tip = build_chain(tr, 0x100000, n, kT - 20000);
    const auto params = ltc::make_coin_params(false);

    const std::string path = ::testing::TempDir() + "gentx_dump_timing_"
        + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".log";
    auto file = boost::make_shared<std::ofstream>(path);
    auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
    backend->add_stream(file);
    backend->auto_flush(true);
    using sink_t = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    auto sink = boost::make_shared<sink_t>(backend);
    const bool was_enabled = boost::log::core::get()->get_logging_enabled();
    boost::log::core::get()->set_logging_enabled(true);
    boost::log::core::get()->add_sink(sink);

    auto timed = [&](uint64_t id, std::string& msg) {
        std::unique_ptr<ltc::MergedMiningShare> x(make(id, tip, kT - 1));
        const auto t0 = std::chrono::steady_clock::now();
        try {
            ltc::share_check(*x, x->m_hash, uint256(), tr, params);
        } catch (const std::exception& e) {
            msg = e.what();
        }
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    };

    std::string m_off, m_on;
    ltc::gentx_full_dump_ref().store(false);
    const auto ms_off = timed(0xb001, m_off);
    ltc::gentx_full_dump_ref().store(true);
    ltc::gentx_full_dumps_left_ref().store(1);
    const auto ms_on = timed(0xb002, m_on);

    boost::log::core::get()->remove_sink(sink);
    boost::log::core::get()->set_logging_enabled(was_enabled);
    file->close();
    std::ifstream in(path);
    const std::string logged((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::remove(path.c_str());

    ltc::gentx_full_dumps_left_ref().store(was_left);
    ltc::gentx_full_dump_ref().store(was_on);
    ltc::PoolConfig::v3601_activation_time_override.reset();
    ltc::PoolConfig::is_testnet = was_testnet;

    std::printf("GENTX-DUMP-TIMING window=%d off_ms=%lld on_ms=%lld walk_lines=%zu\n",
                n - 10, static_cast<long long>(ms_off), static_cast<long long>(ms_on),
                count_of(logged, "[PPLNS-WALK]"));
    EXPECT_NE(m_off.find("GenerateShareTransaction mismatch"), std::string::npos) << m_off;
    EXPECT_NE(m_on.find("GenerateShareTransaction mismatch"), std::string::npos) << m_on;
    EXPECT_GE(count_of(logged, "[PPLNS-WALK]"), 8640u);
}
