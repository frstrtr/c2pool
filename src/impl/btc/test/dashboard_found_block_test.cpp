// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The BTC /recent_blocks row of a won block (impl/btc/dashboard_found_block.hpp)
// carries the block's own facts: nTime and nBits off its header, the BIP34
// height off its coinbase scriptSig, the coinbase value as the sum of its
// coinbase outputs. The won-block reporter in main_btc.cpp runs for every
// verified share of any member that meets the block target, one learned long
// after its block was found included; it recorded the clock, the tip + 1, the
// live template's difficulty and (subsidy 0) the live template's coinbase
// value instead.
//
//   * a block bitcoind produced (btc_regtest_cmpct_fixtures.hpp: height 111,
//     segwit coinbase, 6 spends) reads back exactly;
//   * a won share reassembled the way the reporter receives it
//     (assemble_won_block), its block three days old, recorded on a node whose
//     tip, template and difficulty are a later block's: the row holds the
//     block's values, and no rate of today (record_found_block's
//     kLiveRateAtFindMaxLag rule);
//   * main_btc.cpp's reporter records from the row (source-structural).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <ctime>
#include <fstream>
#include <limits>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <btclibs/util/strencodings.h>

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <impl/btc/coin/block_assembly.hpp>
#include <impl/btc/dashboard_found_block.hpp>
#include <impl/btc/found_block_ledger.hpp>
#include <impl/btc/stratum/bip34_height.hpp>

#include "btc_regtest_cmpct_fixtures.hpp"

#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined by CMake to the path of src/c2pool/main_btc.cpp"
#endif

namespace {

using core::MiningInterface;
namespace fx = btc_regtest_cmpct_fixture;

double difficulty_of(uint32_t bits)
{
    return chain::target_to_difficulty(chain::bits_to_target(bits));
}

std::optional<MiningInterface::FoundBlock> row_of(const MiningInterface& mi,
                                                  const std::string& hash)
{
    for (const auto& b : mi.get_found_blocks())
        if (b.hash == hash) return b;
    return std::nullopt;
}

// The record main_btc.cpp's reporter makes from a row, on a node whose
// header chain does not hold the block's prev.
void record_as_the_reporter(MiningInterface& mi, const btc::dashboard::WonBlockRow& row,
                            uint64_t tip_height)
{
    const auto height = btc::dashboard::won_block_height(
        row, [](const uint256&) -> std::optional<uint64_t> { return std::nullopt; },
        tip_height);
    mi.record_found_block(height.height, row.block_hash, row.timestamp,
                          btc::found_block_ledger::kChainLabel,
                          /*miner=*/"", row.block_hash.GetHex(),
                          row.network_difficulty, /*share_difficulty=*/0.0,
                          /*pool_hashrate=*/0.0, row.subsidy,
                          MiningInterface::BlockAuthorship::unknown,
                          height.from_block);
}

const char* kPrevHex = "00000000000000000001b6e2e0bd38c3e2a0fa18d3cbeaa4a49ce0ef6c2a96d1";

// A won share reassembled into the block the reporter is handed
// (assemble_won_block, coinbase-only): header time `found_at`, bits `bits`, a
// segwit coinbase whose scriptSig starts with `script_sig_head` (a BIP34 push,
// or not) and pays `values` to P2WPKH outputs.
std::vector<unsigned char> won_block(uint32_t found_at, uint32_t bits,
                                     const std::vector<unsigned char>& script_sig_head,
                                     const std::vector<int64_t>& values)
{
    btc::coin::SmallBlockHeaderType sh;
    sh.m_version = 0x20000000;
    sh.m_previous_block.SetHex(kPrevHex);
    sh.m_timestamp = found_at;
    sh.m_bits = bits;
    sh.m_nonce = 0x1234abcd;

    btc::coin::MutableTransaction gentx;
    gentx.version = 1;
    gentx.locktime = 0;
    btc::coin::TxIn in;
    in.prevout.hash.SetNull();
    in.prevout.index = 0xffffffffu;
    in.scriptSig.m_data = script_sig_head;
    for (unsigned char extra : {0x0a, 0x2f, 0x63, 0x32, 0x70, 0x6f, 0x6f, 0x6c, 0x2f})
        in.scriptSig.m_data.push_back(extra);
    in.sequence = 0xffffffffu;
    in.scriptWitness.stack.assign(1, std::vector<unsigned char>(32, 0x00));
    gentx.vin.push_back(in);
    unsigned char tag = 0x11;
    for (const int64_t value : values) {
        btc::coin::TxOut out;
        out.value = value;
        out.scriptPubKey.m_data = {0x00, 0x14};
        out.scriptPubKey.m_data.resize(22, tag++);
        gentx.vout.push_back(out);
    }
    std::vector<unsigned char> commitment{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    commitment.resize(38, 0x5c);
    btc::coin::TxOut op_return;
    op_return.value = 0;
    op_return.scriptPubKey.m_data = commitment;
    gentx.vout.push_back(op_return);

    const uint256 gentx_hash = Hash(pack(btc::coin::TX_NO_WITNESS(gentx)).get_span());
    auto [bytes, hex] = btc::coin::assemble_won_block(sh, gentx, gentx_hash,
                                                      ::btc::MerkleLink{}, {});
    (void)hex;
    return bytes;
}

std::vector<unsigned char> bip34(uint32_t height)
{
    const auto push = btc::stratum::bip34_height_push(height);
    return std::vector<unsigned char>(push.begin(), push.end());
}

// A BTC node whose tip, template and difficulty are a later block's.
std::unique_ptr<MiningInterface> live_node(uint64_t tip_height, double live_difficulty,
                                           uint64_t template_coinbase_value)
{
    auto mi = std::make_unique<MiningInterface>(false, nullptr,
                                                c2pool::address::Blockchain::BITCOIN);
    mi->set_coin_label("BTC");
    mi->set_coin_work_fn([=] {
        MiningInterface::CoinWorkInfo cw;
        cw.valid = true;
        cw.network_difficulty = live_difficulty;
        cw.coinbase_value_sat = template_coinbase_value;
        cw.height = tip_height + 1;
        return cw;
    });
    mi->update_network_difficulty(live_difficulty, "test");
    mi->set_pool_hashrate_fn([] { return 7.0e20; });
    return mi;
}

std::string main_btc_reporter()
{
    std::ifstream in(BTC_MAIN_SRC);
    EXPECT_TRUE(in.good()) << "cannot open " << BTC_MAIN_SRC;
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string src = ss.str();
    const auto a = src.find("*found_block_report =");
    if (a == std::string::npos) return "";
    const auto b = src.find("\n            };", a);
    return b == std::string::npos ? "" : src.substr(a, b - a);
}

} // namespace

// A block bitcoind 27.0 produced on regtest: header, tx count 7, a segwit
// coinbase (marker, flag, the witness reserved value) pushing height 111 and
// paying 50 BTC + 17200 sat of fees to one output plus the 0-value witness
// commitment.
TEST(BtcDashboardFoundBlock, RowOfABitcoindBlockIsItsOwn)
{
    const auto bytes = ParseHex(fx::kBlockHex);
    const auto row = btc::dashboard::row_from_won_block(bytes);
    ASSERT_TRUE(row.has_value());
    EXPECT_EQ(row->block_hash.GetHex(), fx::kBlockHash);
    EXPECT_EQ(row->prev_hash.GetHex(),
              "71ddbe3992edfab09b0a83d87fb36fe999e8808539d4d96463b382d632356982");
    EXPECT_EQ(row->timestamp, 1792913488u);
    EXPECT_DOUBLE_EQ(row->network_difficulty, difficulty_of(0x207fffffu));
    EXPECT_EQ(row->height, static_cast<uint64_t>(fx::kHeight));
    EXPECT_EQ(row->subsidy, 5000017200u);

    // Recorded on a node at a later tip, with a later template.
    auto mi = live_node(/*tip_height=*/5000, /*live_difficulty=*/123.0,
                        /*template_coinbase_value=*/312500000);
    record_as_the_reporter(*mi, *row, /*tip_height=*/5000);
    const auto got = row_of(*mi, fx::kBlockHash);
    ASSERT_TRUE(got.has_value());
    EXPECT_EQ(got->height, 111u);
    EXPECT_EQ(got->ts, 1792913488u);
    EXPECT_DOUBLE_EQ(got->network_difficulty, difficulty_of(0x207fffffu));
    EXPECT_EQ(got->subsidy, 5000017200u);
    EXPECT_EQ(got->chain, "BTC");
}

// Shorter than a header: no row. A body that does not parse: the header's
// facts, no height and no coinbase value.
TEST(BtcDashboardFoundBlock, TruncatedBlockKeepsOnlyWhatItHolds)
{
    auto bytes = ParseHex(fx::kBlockHex);
    EXPECT_FALSE(btc::dashboard::row_from_won_block(
        std::vector<unsigned char>(bytes.begin(), bytes.begin() + 79)).has_value());

    const std::vector<unsigned char> cut(bytes.begin(), bytes.begin() + 80 + 1 + 20);
    const auto row = btc::dashboard::row_from_won_block(cut);
    ASSERT_TRUE(row.has_value());
    EXPECT_EQ(row->block_hash.GetHex(), fx::kBlockHash);
    EXPECT_EQ(row->timestamp, 1792913488u);
    EXPECT_EQ(row->height, 0u);
    EXPECT_EQ(row->subsidy, 0u);
}

// A won share, reassembled into the block the reporter is handed: header time
// three days ago, mainnet bits 0x17034219, BIP34 height 925000, a segwit
// coinbase paying two members 3.125 BTC + 12345 sat of fees with a 0-value
// OP_RETURN. The node records it at tip 930000, whose template pays
// 3.13 BTC at 1.5e14 difficulty. The row is the block's on every field.
TEST(BtcDashboardFoundBlock, LateWonShareRecordsTheBlocksOwnFacts)
{
    const uint32_t kBits = 0x17034219u;
    const uint32_t kHeight = 925000;
    const uint32_t found_at = static_cast<uint32_t>(std::time(nullptr)) - 3 * 86400;
    const uint64_t kCoinbaseValue = 312512345;
    const auto bytes = won_block(found_at, kBits, bip34(kHeight), {200000000, 112512345});

    const auto row = btc::dashboard::row_from_won_block(bytes);
    ASSERT_TRUE(row.has_value());
    EXPECT_EQ(row->block_hash, Hash(std::span<const unsigned char>(bytes.data(), 80)));
    EXPECT_EQ(row->prev_hash.GetHex(), kPrevHex);
    EXPECT_EQ(row->timestamp, found_at);
    EXPECT_DOUBLE_EQ(row->network_difficulty, difficulty_of(kBits));
    EXPECT_EQ(row->height, kHeight);
    EXPECT_EQ(row->subsidy, kCoinbaseValue);

    const double live_difficulty = 1.5e14;
    const uint64_t template_value = 313000000;
    auto mi = live_node(/*tip_height=*/930000, live_difficulty, template_value);
    ASSERT_NE(difficulty_of(kBits), live_difficulty);
    const auto before = static_cast<uint64_t>(std::time(nullptr));
    record_as_the_reporter(*mi, *row, /*tip_height=*/930000);

    const auto got = row_of(*mi, row->block_hash.GetHex());
    ASSERT_TRUE(got.has_value());
    EXPECT_EQ(got->ts, found_at) << "the header's nTime, not the time it was recorded";
    EXPECT_LT(got->ts + 86400, before);
    EXPECT_EQ(got->height, kHeight) << "the BIP34 height, not the tip + 1 (930001)";
    EXPECT_DOUBLE_EQ(got->network_difficulty, difficulty_of(kBits))
        << "the header's nBits, not the live " << live_difficulty;
    EXPECT_EQ(got->subsidy, kCoinbaseValue)
        << "the coinbase outputs, not the template's " << template_value;
    EXPECT_DOUBLE_EQ(got->pool_hashrate, 0.0)
        << "a block three days old is not stored at today's pool rate";
}

// The height a won block is recorded at: its BIP34 height (the block's own);
// without a BIP34 push, the header chain's height of its prev + 1, else the
// tip + 1 -- neither of them the block's own.
TEST(BtcDashboardFoundBlock, WonBlockHeightIsTheBlocksOwnOnlyFromBip34)
{
    btc::dashboard::WonBlockRow row;
    row.prev_hash.SetHex(kPrevHex);
    std::vector<uint256> asked;
    auto held = [&asked](const uint256& prev) -> std::optional<uint64_t> {
        asked.push_back(prev);
        return 924999;
    };
    auto not_held = [&asked](const uint256& prev) -> std::optional<uint64_t> {
        asked.push_back(prev);
        return std::nullopt;
    };

    row.height = 925000;
    auto h = btc::dashboard::won_block_height(row, held, /*tip_height=*/930000);
    EXPECT_EQ(h.height, 925000u);
    EXPECT_TRUE(h.from_block);
    EXPECT_TRUE(asked.empty()) << "a BIP34 height needs no lookup";

    row.height = 0;
    h = btc::dashboard::won_block_height(row, held, /*tip_height=*/930000);
    EXPECT_EQ(h.height, 925000u) << "the prev's height + 1, not the tip + 1";
    EXPECT_FALSE(h.from_block);
    ASSERT_EQ(asked.size(), 1u);
    EXPECT_EQ(asked[0], row.prev_hash);

    h = btc::dashboard::won_block_height(row, not_held, /*tip_height=*/930000);
    EXPECT_EQ(h.height, 930001u);
    EXPECT_FALSE(h.from_block);

    // A coinbase that starts with no height push, through the parser.
    const auto bytes = won_block(1792913488u, 0x17034219u, {0x6a}, {312500000});
    const auto parsed = btc::dashboard::row_from_won_block(bytes);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->height, 0u);
    h = btc::dashboard::won_block_height(*parsed, held, /*tip_height=*/930000);
    EXPECT_EQ(h.height, 925000u);
    EXPECT_FALSE(h.from_block);
}

// The coinbase value is a money amount or unknown (0): an output below 0 or
// above MAX_MONEY, or outputs summing above MAX_MONEY, leave the subsidy 0 --
// which record_found_block then fills from the live template's coinbasevalue.
TEST(BtcDashboardFoundBlock, CoinbaseValueThatIsNotMoneyIsUnknown)
{
    using btc::dashboard::kMaxMoney;
    EXPECT_EQ(kMaxMoney, 2100000000000000LL);
    const uint32_t t = 1792913488u, bits = 0x17034219u;
    auto subsidy = [&](const std::vector<int64_t>& values) {
        const auto row = btc::dashboard::row_from_won_block(
            won_block(t, bits, bip34(925000), values));
        EXPECT_TRUE(row.has_value());
        EXPECT_EQ(row ? row->height : 0u, 925000u) << "the height does not depend on the value";
        return row ? row->subsidy : ~uint64_t{0};
    };
    EXPECT_EQ(subsidy({kMaxMoney}), static_cast<uint64_t>(kMaxMoney)) << "MAX_MONEY itself is money";
    EXPECT_EQ(subsidy({kMaxMoney - 1, 1}), static_cast<uint64_t>(kMaxMoney));
    EXPECT_EQ(subsidy({kMaxMoney + 1}), 0u);
    EXPECT_EQ(subsidy({312500000, -1}), 0u);
    EXPECT_EQ(subsidy({kMaxMoney, 1}), 0u) << "a sum above MAX_MONEY";
    EXPECT_EQ(subsidy({std::numeric_limits<int64_t>::max(), std::numeric_limits<int64_t>::max()}), 0u)
        << "a sum that would wrap";

    // Recorded, the unknown subsidy takes the live template's.
    auto mi = live_node(/*tip_height=*/930000, /*live_difficulty=*/1.5e14,
                        /*template_coinbase_value=*/313000000);
    const auto row = btc::dashboard::row_from_won_block(
        won_block(t, bits, bip34(925000), {312500000, -1}));
    ASSERT_TRUE(row.has_value());
    record_as_the_reporter(*mi, *row, /*tip_height=*/930000);
    const auto got = row_of(*mi, row->block_hash.GetHex());
    ASSERT_TRUE(got.has_value());
    EXPECT_EQ(got->subsidy, 313000000u);
}

// main_btc.cpp: the reporter records the row's values at won_block_height.
TEST(BtcDashboardFoundBlock, MainBtcReporterRecordsTheWonBlocksOwnFacts)
{
    const std::string reporter = main_btc_reporter();
    ASSERT_FALSE(reporter.empty()) << "no *found_block_report = in main_btc.cpp";
    const auto parse = reporter.find("btc::dashboard::row_from_won_block(block_bytes)");
    const auto height_of = reporter.find("btc::dashboard::won_block_height(");
    const auto call = reporter.find("mi->record_found_block(");
    ASSERT_NE(parse, std::string::npos) << reporter;
    ASSERT_NE(height_of, std::string::npos) << reporter;
    ASSERT_NE(call, std::string::npos) << reporter;
    EXPECT_LT(parse, height_of);
    EXPECT_LT(height_of, call);
    // The prev lookup is the header chain's, and the tip its height.
    const std::string height_args = reporter.substr(height_of, call - height_of);
    EXPECT_NE(height_args.find("header_chain.get_header(prev)"), std::string::npos) << height_args;
    EXPECT_NE(height_args.find("header_chain.height()"), std::string::npos) << height_args;
    const auto end = reporter.find(");", call);
    ASSERT_NE(end, std::string::npos);
    const std::string args = reporter.substr(call, end - call);
    for (const char* want : {"height.height, block_hash, row->timestamp,",
                             "row->network_difficulty,", "row->subsidy,",
                             "height.from_block"})
        EXPECT_NE(args.find(want), std::string::npos) << "missing " << want << " in\n" << args;
    for (const char* stale : {"std::time(nullptr)", "get_network_difficulty()",
                              "/*subsidy=*/0", "header_chain"})
        EXPECT_EQ(args.find(stale), std::string::npos) << "records " << stale << ":\n" << args;
}
