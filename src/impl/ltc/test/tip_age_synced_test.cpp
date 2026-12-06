// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The tip-age rule of the embedded LTC and DOGE header chains (is_synced):
// the tip-age part of Litecoin Core's and Dogecoin Core's
// IsInitialBlockDownload, for every tip Core can hold. The chain is synced
// unless the tip's timestamp is more than 86400 s before the clock; the age
// is signed, so a tip exactly 86400 s behind is synced. A tip dated more than
// 7200 s after the local clock is not synced (Core refuses such a header as
// "time-too-new" against its adjusted time); a tip up to 7200 s ahead is.
//
// The rule's values are checked on a fixed clock (synced_at); is_synced is
// checked on real header chains whose tip is dated ahead of the wall clock,
// and the DOGE merged-mining backend (AuxChainEmbedded, which the LTC and DGB
// nodes run) serves work on a tip up to 7200 s ahead and none on a tip
// further ahead.
//
// Folded into the EXISTING allowlisted share_test target.
// ---------------------------------------------------------------------------

#include "doge_utxo_lane_harness.hpp"
#include "ltc_mined_headers.hpp"

#include <impl/doge/coin/aux_chain_embedded.hpp>

#include <cstdint>
#include <ctime>

namespace {

constexpr int64_t kClock = 1'800'000'000;  // a fixed clock for the rule's values
constexpr int64_t kDay = 86'400;         // DEFAULT_MAX_TIP_AGE
constexpr int64_t kAhead = 7'200;        // MAX_FUTURE_BLOCK_TIME

/// The wall clock moved by `s` seconds, as a header timestamp.
uint32_t clock_plus(int64_t s)
{
    return static_cast<uint32_t>(static_cast<int64_t>(std::time(nullptr)) + s);
}

template <typename Chain>
void expect_core_tip_age_rule()
{
    EXPECT_TRUE(Chain::synced_at(kClock, static_cast<uint32_t>(kClock + 15))) << "15 s ahead";
    EXPECT_TRUE(Chain::synced_at(kClock, static_cast<uint32_t>(kClock + kAhead))) << "7200 s ahead";
    EXPECT_FALSE(Chain::synced_at(kClock, static_cast<uint32_t>(kClock + kAhead + 1))) << "7201 s ahead";
    EXPECT_TRUE(Chain::synced_at(kClock, static_cast<uint32_t>(kClock))) << "0 s behind";
    EXPECT_TRUE(Chain::synced_at(kClock, static_cast<uint32_t>(kClock - kDay))) << "86400 s behind";
    EXPECT_FALSE(Chain::synced_at(kClock, static_cast<uint32_t>(kClock - kDay - 1))) << "86401 s behind";
    EXPECT_FALSE(Chain::synced_at(kClock, 0xffffffffu)) << "the last timestamp a header holds";
    EXPECT_FALSE(Chain::synced_at(kClock, 0u)) << "timestamp 0";
}

/// An LTC header chain (easy testnet parameters) whose tip is one mined
/// header above genesis, timed `time`.
struct LtcTipAt {
    ltc::coin::LTCChainParams params = ltc_test::easy_testnet_params();
    ltc::coin::HeaderChain chain{params};

    explicit LtcTipAt(uint32_t time)
    {
        // The chain takes a header up to 2 h ahead of its clock; is_synced reads the wall clock.
        chain.set_clock([] { return static_cast<int64_t>(std::time(nullptr)) + 4 * 3600; });
        EXPECT_TRUE(chain.init());
        const auto g = ltc_test::easy_testnet_genesis();
        EXPECT_TRUE(chain.add_header(g));
        ltc::coin::BlockHeaderType h;
        h.m_version = 0x20000000;
        h.m_previous_block = ltc::coin::block_hash(g);
        h.m_merkle_root.SetHex("71a9e");
        h.m_timestamp = time;
        h.m_bits = ltc_test::kEasyBits;
        h.m_nonce = 0;
        ltc_test::mine(h, params);
        EXPECT_TRUE(chain.add_header(h));
        EXPECT_EQ(chain.height(), 1u);
    }
};

/// A DOGE tip at `height` timed `time`.
BlockType doge_header_timed(uint32_t height, uint32_t time)
{
    BlockType b = DogeTip::header_at(height);
    b.m_timestamp = time;
    return b;
}

c2pool::merged::AuxChainConfig doge_aux_config()
{
    c2pool::merged::AuxChainConfig cfg;
    cfg.symbol = "DOGE";
    cfg.chain_id = doge::coin::DOGEChainParams::AUXPOW_CHAIN_ID;
    return cfg;
}

}  // namespace

TEST(TipAgeSynced, LtcRuleIsCoresIbdTipAge)
{
    expect_core_tip_age_rule<ltc::coin::HeaderChain>();
}

TEST(TipAgeSynced, DogeRuleIsCoresIbdTipAge)
{
    expect_core_tip_age_rule<doge::coin::HeaderChain>();
}

TEST(TipAgeSynced, LtcTipAheadOfTheClockIsSynced)
{
    LtcTipAt ahead(clock_plus(15));
    EXPECT_TRUE(ahead.chain.is_synced()) << "a tip 15 s ahead of the clock";

    LtcTipAt two_hours(clock_plus(kAhead - 15));
    EXPECT_TRUE(two_hours.chain.is_synced()) << "a tip 7185 s ahead of the clock";

    LtcTipAt three_hours(clock_plus(3 * 60 * 60));
    EXPECT_FALSE(three_hours.chain.is_synced()) << "a tip 3 h ahead of the clock";

    LtcTipAt behind(clock_plus(-kDay - 60));
    EXPECT_FALSE(behind.chain.is_synced()) << "a tip 86460 s behind";
}

TEST(TipAgeSynced, DogeTipAheadOfTheClockIsSynced)
{
    constexpr uint32_t TIP = 5'000'001;
    DogeTip ahead(doge_header_timed(TIP, clock_plus(15)), TIP);
    EXPECT_TRUE(ahead.chain.is_synced()) << "a tip 15 s ahead of the clock";

    DogeTip two_hours(doge_header_timed(TIP, clock_plus(kAhead - 15)), TIP);
    EXPECT_TRUE(two_hours.chain.is_synced()) << "a tip 7185 s ahead of the clock";

    DogeTip three_hours(doge_header_timed(TIP, clock_plus(3 * 60 * 60)), TIP);
    EXPECT_FALSE(three_hours.chain.is_synced()) << "a tip 3 h ahead of the clock";

    DogeTip behind(doge_header_timed(TIP, clock_plus(-kDay - 60)), TIP);
    EXPECT_FALSE(behind.chain.is_synced()) << "a tip 86460 s behind";
}

// The DOGE merged-mining backend serves work on a tip 15 s ahead of the clock,
// and none on a tip 3 h ahead or 86460 s behind.
TEST(TipAgeSynced, DogeMergedWorkOnATipAheadOfTheClock)
{
    constexpr uint32_t TIP = 5'000'001;
    const auto cfg = doge_aux_config();
    Mempool pool(C2_LANE_LIMITS);

    DogeTip ahead(doge_header_timed(TIP, clock_plus(15)), TIP);
    doge::coin::AuxChainEmbedded aux(ahead.chain, pool, ahead.params, cfg);
    const auto work = aux.get_work_template();
    EXPECT_EQ(work.height, static_cast<int>(TIP + 1));
    EXPECT_FALSE(work.block_template.is_null());
    EXPECT_EQ(work.coinbase_value, static_cast<uint64_t>(ahead.subsidy()));
    EXPECT_EQ(work.prev_block_hash, ahead.hash().GetHex());

    DogeTip three_hours(doge_header_timed(TIP, clock_plus(3 * 60 * 60)), TIP);
    doge::coin::AuxChainEmbedded three_hours_aux(three_hours.chain, pool, three_hours.params, cfg);
    const auto none_ahead = three_hours_aux.get_work_template();
    EXPECT_EQ(none_ahead.height, 0) << "a tip 3 h ahead of the clock";
    EXPECT_TRUE(none_ahead.block_template.is_null());

    DogeTip behind(doge_header_timed(TIP, clock_plus(-kDay - 60)), TIP);
    doge::coin::AuxChainEmbedded behind_aux(behind.chain, pool, behind.params, cfg);
    const auto none = behind_aux.get_work_template();
    EXPECT_EQ(none.height, 0) << "a tip 86460 s behind";
    EXPECT_TRUE(none.block_template.is_null());
}
