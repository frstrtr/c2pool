// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The BTC stratum job's guards (impl/btc/stratum/job_block_fit.hpp,
// BTCWorkSource, Mempool):
//   [1] job_block_weight / job_block_fits: the won block's weight to the byte
//       (the header, the tx count's CompactSize over the template's txs and
//       the coinbase, the coinbase with its 8-byte nonce slot and, under
//       segwit, its witness) and Core's limits, inclusive.
//   [2] template_tx_totals: a template transaction without a "weight" or
//       "sigops" cannot be measured, and its job is refused.
//   [3] No template: the job is held ("no block template yet"), not served
//       as an empty coinbase, and not counted as oversize.
//   [4] mining_submit: extranonces that do not fill the 8-byte nonce slot
//       are refused and counted; the right length is accepted.
//   [5] The tx-data memo keys on the wtxids: the same leaf txids with another
//       witness are rebuilt, the same wtxids reuse the slot.
//   [6] A required UTXO view: without one the selection is empty (the
//       template coinbase-only), counted; main_btc sets and requires the view
//       before it builds the work source.
// The won block's bytes against the measure: coinbase_budget_test.cpp.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <impl/btc/stratum/job_block_fit.hpp>
#include <impl/btc/stratum/tx_data_memo.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <core/stratum_types.hpp>
#include <core/uint256.hpp>

#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined by CMake to the path of src/c2pool/main_btc.cpp"
#endif

namespace {

using btc::coin::Mempool;
using btc::coin::MutableTransaction;
using btc::coin::TxIn;
using btc::coin::TxOut;
using btc::coin::compute_txid;

MutableTransaction pay(unsigned tag)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    TxIn in;
    in.prevout.hash.SetHex(std::to_string(3000 + tag));
    in.prevout.index = 0;
    in.sequence      = 0xffffffff;
    tx.vin.push_back(in);
    TxOut out;
    out.value = 1000;
    out.scriptPubKey.m_data.assign(22, 0x51);
    tx.vout.push_back(out);
    return tx;
}

core::stratum::JobSnapshot won_job()
{
    core::stratum::JobSnapshot j;
    j.coinb1       = "01000000";
    j.coinb2       = "00000000";
    j.gbt_prevhash = std::string(64, '0');
    j.nbits        = "2100ffff";
    j.block_nbits  = "2100ffff";   // ~2^256: every digest is a block
    j.share_bits   = 0x2100ffffu;
    j.version      = 0x20000000u;
    return j;
}

}  // namespace

// [1]
TEST(BtcJobGuards, BlockWeightToTheByte)
{
    using namespace btc::stratum;
    EXPECT_EQ(kNonceSlotBytes, 8u);
    // No template txs: the header and a 1-byte count, 81 bytes (324 WU); the
    // coinbase 100 + 8 + 4 bytes (448 WU).
    EXPECT_EQ(job_block_weight(100, 4, false, 0, 0), 324u + 448u);
    // Segwit: the coinbase's marker, flag, item count, item length and the
    // 32-byte reserved value, 36 WU.
    EXPECT_EQ(job_coinbase_weight(100, 4, true), 448u + 36u);
    EXPECT_EQ(job_block_weight(100, 4, true, 0, 0), 324u + 448u + 36u);
    // The template's transactions at their own weight.
    EXPECT_EQ(job_block_weight(100, 4, false, 1000, 3), 324u + 448u + 1000u);
    // The count covers the coinbase too: 251 + 1 = 252 is one byte, 252 + 1
    // = 253 (0xfd) three.
    EXPECT_EQ(job_block_weight(100, 4, false, 0, 251), job_block_weight(100, 4, false, 0, 0));
    EXPECT_EQ(job_block_weight(100, 4, false, 0, 252) - job_block_weight(100, 4, false, 0, 251), 8u);
    EXPECT_EQ(compact_size_len(0xfc), 1u);
    EXPECT_EQ(compact_size_len(0xfd), 3u);
    EXPECT_EQ(compact_size_len(0xffff), 3u);
    EXPECT_EQ(compact_size_len(0x10000), 5u);
    EXPECT_EQ(compact_size_len(0x100000000ull), 9u);
    // Core's limits, inclusive.
    EXPECT_TRUE(job_block_fits(4'000'000, 80'000));
    EXPECT_FALSE(job_block_fits(4'000'001, 0));
    EXPECT_FALSE(job_block_fits(0, 80'001));
}

// [2]
TEST(BtcJobGuards, AnUnmeasuredTemplateTxRefusesTheJob)
{
    using btc::stratum::template_tx_totals;
    const auto ok = template_tx_totals(nlohmann::json::parse(
        R"([{"weight": 400, "sigops": 4}, {"weight": 1000, "sigops": 0}])"));
    EXPECT_TRUE(ok.measured);
    EXPECT_EQ(ok.weight, 1400u);
    EXPECT_EQ(ok.sigops, 4);
    EXPECT_EQ(ok.count, 2u);
    for (const char* bad : {R"([{"weight": 400, "sigops": 4}, {"sigops": 0}])",
                            R"([{"weight": 400, "sigops": 4}, {"weight": 1000}])",
                            R"([{"weight": -1, "sigops": 0}])",
                            R"([{"weight": 400, "sigops": -4}])",
                            R"([{"weight": "400", "sigops": 0}])",
                            R"([{"weight": 400.5, "sigops": 0}])",
                            R"(["00"])"})
        EXPECT_FALSE(template_tx_totals(nlohmann::json::parse(bad)).measured) << bad;
    EXPECT_TRUE(template_tx_totals(nlohmann::json::array()).measured);

    // The work source refuses a job it cannot measure.
    std::ifstream in(std::string(BTC_MAIN_SRC).substr(0, std::string(BTC_MAIN_SRC).rfind("/c2pool/"))
                     + "/impl/btc/stratum/work_source.cpp");
    const std::string src((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ASSERT_FALSE(src.empty());
    EXPECT_NE(src.find("fit.fits = fit.measured && job_block_fits(block_weight, block_sigops);"),
              std::string::npos);
}

// [3]
TEST(BtcJobGuards, NoTemplateHoldsTheJob)
{
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain chain{params};   // not initialised: no tip, no template
    ASSERT_FALSE(chain.tip().has_value());
    Mempool pool;
    btc::stratum::BTCWorkSource ws(chain, pool, /*is_testnet=*/false,
                                   [](const std::vector<unsigned char>&, uint32_t) { return true; });
    uint256 prev;
    const auto cb = ws.build_connection_coinbase(prev, "0a0b0c0d", {0x51}, {});
    EXPECT_TRUE(cb.held);
    EXPECT_TRUE(cb.coinb1.empty());
    EXPECT_EQ(cb.held_reason, "no block template yet");
    EXPECT_EQ(core::stratum::held_log_reason(cb), "no block template yet");
    EXPECT_EQ(ws.jobs_refused_oversize(), 0u);
}

// [4]
TEST(BtcJobGuards, ExtranoncesMustFillTheNonceSlot)
{
    using btc::stratum::extranonces_fill_slot;
    EXPECT_TRUE(extranonces_fill_slot("0a0b0c0d", "00000000"));
    EXPECT_TRUE(extranonces_fill_slot("0A0B0C0D", "ffFF0000"));
    EXPECT_FALSE(extranonces_fill_slot("0a0b0c0d", "0000"));
    EXPECT_FALSE(extranonces_fill_slot("0a0b0c0d", "0000000000"));
    EXPECT_FALSE(extranonces_fill_slot("0a0b0c0d", "000000000"));
    EXPECT_FALSE(extranonces_fill_slot("0a0b0c0d", "0000000z"));
    EXPECT_FALSE(extranonces_fill_slot("0a0b0c", "00000000"));
    EXPECT_FALSE(extranonces_fill_slot("0a0b0c0d0e", "00000000"));

    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain chain{params};
    Mempool pool;
    int submitted = 0;
    btc::stratum::BTCWorkSource ws(chain, pool, /*is_testnet=*/false,
                                   [&](const std::vector<unsigned char>&, uint32_t) {
                                       ++submitted;
                                       return true;
                                   });
    auto job = won_job();
    const std::string user = "1BitcoinEaterAddressDontSendf59kuE";
    for (const char* en2 : {"0000", "0000000000", "zzzzzzzz"}) {
        const auto r = ws.mining_submit(user, "j", "00000000", en2, "60000000", "00000000", "rid", {}, &job);
        ASSERT_TRUE(r.is_array()) << en2 << " " << r.dump();
        EXPECT_FALSE(r[0].get<bool>());
        EXPECT_EQ(r[1][0].get<int>(), 20);
    }
    EXPECT_EQ(ws.submits_refused_extranonce(), 3u);
    EXPECT_EQ(submitted, 0) << "no block from a refused submit";
    const auto ok = ws.mining_submit(user, "j", "00000000", "00000000", "60000000", "00000000", "rid", {}, &job);
    ASSERT_TRUE(ok.is_boolean()) << ok.dump();
    EXPECT_TRUE(ok.get<bool>());
    EXPECT_EQ(submitted, 1);
    EXPECT_EQ(ws.submits_refused_extranonce(), 3u);

    const std::string main = [] {
        std::ifstream f(BTC_MAIN_SRC);
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    }();
    EXPECT_NE(main.find("out[\"submits_refused_extranonce\"] = ws->submits_refused_extranonce();"),
              std::string::npos);
}

// [5]
TEST(BtcJobGuards, TxDataMemoKeysOnTheWtxids)
{
    using btc::stratum::detail::tx_data_memo_get_or_build;
    std::vector<uint256> leaves(2);
    leaves[0].SetHex("01");
    leaves[1].SetHex("02");
    const auto a = nlohmann::json::parse(R"([{"data": "aa01", "hash": "a1"}, {"data": "bb", "hash": "b1"}])");
    // The same txids, another witness for the first: another wtxid and data.
    const auto b = nlohmann::json::parse(R"([{"data": "aa0102", "hash": "a2"}, {"data": "bb", "hash": "b1"}])");
    uint256 fp;
    std::shared_ptr<std::vector<std::string>> slot;
    const auto p1 = tx_data_memo_get_or_build(leaves, a, fp, slot);
    const auto p2 = tx_data_memo_get_or_build(leaves, a, fp, slot);
    EXPECT_EQ(p1.get(), p2.get()) << "the same tx set reuses the slot";
    const auto p3 = tx_data_memo_get_or_build(leaves, b, fp, slot);
    EXPECT_NE(p3.get(), p1.get());
    ASSERT_EQ(p3->size(), 2u);
    EXPECT_EQ((*p3)[0], "aa0102") << "the new witness is served, not the slot's";
}

// [6]
TEST(BtcJobGuards, ARequiredViewThatIsMissingServesCoinbaseOnly)
{
    Mempool pool;
    const auto tx = pay(1);
    ASSERT_TRUE(pool.add_tx(tx));
    pool.set_tx_fee(compute_txid(tx), 5000);
    // Not required (tests, the legacy path): the tx is selected.
    EXPECT_EQ(pool.get_sorted_txs_with_fees(4'000'000).first.size(), 1u);
    pool.set_require_utxo(true);
    auto [sel, fees] = pool.get_sorted_txs_with_fees(4'000'000);
    EXPECT_TRUE(sel.empty());
    EXPECT_EQ(fees, 0u);
    EXPECT_EQ(pool.selections_without_view(), 1u);

    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain chain{params};
    ASSERT_TRUE(chain.init());
    auto wd = btc::coin::TemplateBuilder::build_template(chain, pool);
    ASSERT_TRUE(wd.has_value());
    EXPECT_TRUE(wd->m_data.at("transactions").empty()) << "coinbase-only";

    // With a view the selection runs again.
    core::coin::UTXOViewCache view(nullptr);
    pool.set_utxo(&view);
    core::coin::Coin coin;
    coin.value = 10'000;
    coin.scriptPubKey.m_data.assign(22, 0x51);
    view.add_coin(core::coin::Outpoint(tx.vin[0].prevout.hash, 0), coin);
    EXPECT_EQ(pool.get_sorted_txs_with_fees(4'000'000).first.size(), 1u);

    // main_btc: the view is set and required before the work source is built.
    std::ifstream f(BTC_MAIN_SRC);
    const std::string main((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    const auto set = main.find("mempool.set_utxo(&utxo_cache);");
    const auto req = main.find("mempool.set_require_utxo(true);");
    const auto ws  = main.find("std::make_shared<btc::stratum::BTCWorkSource>(");
    ASSERT_NE(set, std::string::npos);
    ASSERT_NE(req, std::string::npos);
    ASSERT_NE(ws, std::string::npos);
    EXPECT_LT(set, ws);
    EXPECT_LT(req, ws);
}
