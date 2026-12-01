// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The BTC block template's fee invariant, the mempool's fee coverage
// (core::MempoolFeeStats on /local_stats) and the BIP 35 mempool gate.
//
//   [1] TemplateBuilder over a mempool of priced and unpriced txs:
//       coinbasevalue == subsidy + the sum of the included txs' fees; every
//       included tx carries a numeric fee; no unpriced tx is included.
//   [2] Mempool::fee_coverage: counts, unpriced vbytes and the marginal fee
//       estimate (greedy by-feerate fill; the unpriced at the median priced
//       feerate); core::MempoolFeeStats' fixed JSON schema.
//   [3] BTCWorkSource::mempool_fee_stats: the coverage plus the current
//       template (height, tx count, fees), built even with no miner.
//   [4] BIP 35: `mempool` only to a NODE_BLOOM peer; the standalone pool
//       arms every pooled peer; /local_stats carries "mempool".
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/p2p_node.hpp>
#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <core/mempool_fee_stats.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <fstream>
#include <iterator>
#include <set>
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

MutableTransaction pay(unsigned tag, size_t script_len = 25)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    TxIn in;
    in.prevout.hash.SetHex(std::to_string(1000 + tag));   // a confirmed-looking outpoint
    in.prevout.index = 0;
    in.sequence      = 0xffffffff;
    tx.vin.push_back(in);
    TxOut out;
    out.value = 10'000 + tag;
    out.scriptPubKey.m_data.assign(script_len, 0x51);
    tx.vout.push_back(out);
    return tx;
}

std::string slurp(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

std::string src_dir()
{
    std::string p = BTC_MAIN_SRC;   // .../src/c2pool/main_btc.cpp
    p = p.substr(0, p.rfind('/'));
    return p.substr(0, p.rfind('/'));   // .../src
}

}  // namespace

// [1]
TEST(BtcFeeInvariant, TemplateCarriesOnlyPricedTxsAndTheirFees)
{
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain chain{params};
    ASSERT_TRUE(chain.init());
    Mempool pool;
    std::set<std::string> priced, unpriced;
    uint64_t priced_fees = 0;
    for (unsigned i = 0; i < 6; ++i) {
        const auto tx = pay(i);
        ASSERT_TRUE(pool.add_tx(tx));
        const uint256 id = compute_txid(tx);
        if (i % 2 == 0) {
            const uint64_t fee = 1'000 * (i + 1);
            pool.set_tx_fee(id, fee);
            priced.insert(id.GetHex());
            priced_fees += fee;
        } else {
            unpriced.insert(id.GetHex());   // no UTXO view, no fee: unpriced
        }
    }
    auto wd = btc::coin::TemplateBuilder::build_template(chain, pool);
    ASSERT_TRUE(wd.has_value());
    const auto& d = wd->m_data;
    const uint32_t height = d.value("height", 0u);
    const uint64_t subsidy = btc::coin::get_block_subsidy(height, params.subsidy_halving_interval);
    uint64_t sum = 0;
    std::set<std::string> included;
    for (const auto& t : d.at("transactions")) {
        ASSERT_TRUE(t.contains("fee") && t["fee"].is_number_integer()) << t.dump();
        sum += static_cast<uint64_t>(t["fee"].get<int64_t>());
        included.insert(t.at("txid").get<std::string>());
    }
    EXPECT_EQ(d.at("coinbasevalue").get<uint64_t>(), subsidy + sum);
    EXPECT_EQ(sum, priced_fees);
    EXPECT_EQ(included, priced);
    for (const auto& id : unpriced)
        EXPECT_EQ(included.count(id), 0u) << "unpriced tx in the template: " << id;
}

// [2]
TEST(BtcFeeInvariant, SchemaIsFixed)
{
    const auto j = core::MempoolFeeStats{}.to_json();
    const std::set<std::string> keys{"tx_count", "priced", "unpriced", "unpriced_vbytes",
                                     "marginal_fee_estimate_sat", "template_tx_count",
                                     "template_fees_sat", "template_height"};
    std::set<std::string> got;
    for (auto it = j.begin(); it != j.end(); ++it)
        got.insert(it.key());
    EXPECT_EQ(got, keys);
}

TEST(BtcFeeInvariant, GreedyBlockFee)
{
    using It = Mempool::FeeItem;
    // 10, 5 and 20 sat/vB at 100 vbytes (400 WU) each: a 800-WU block takes
    // the 20 and the 10.
    EXPECT_EQ(Mempool::greedy_block_fee({It{10, 400, 1000}, It{5, 400, 500}, It{20, 400, 2000}}, 800), 3000u);
    EXPECT_EQ(Mempool::greedy_block_fee({}, 800), 0u);
    // An item that does not fit is skipped; a smaller one after it still is taken.
    EXPECT_EQ(Mempool::greedy_block_fee({It{30, 1200, 9000}, It{10, 400, 1000}}, 800), 1000u);
}

TEST(BtcFeeInvariant, FeeCoverageEstimatesTheMarginalFee)
{
    Mempool pool;
    const auto a = pay(1), b = pay(2), u = pay(3);
    ASSERT_TRUE(pool.add_tx(a));
    ASSERT_TRUE(pool.add_tx(b));
    ASSERT_TRUE(pool.add_tx(u));
    const uint32_t vsize = (pack(btc::coin::TX_WITH_WITNESS(a)).size());   // witnessless: weight = 4 * size
    pool.set_tx_fee(compute_txid(a), 10 * vsize);   // 10 sat/vB
    pool.set_tx_fee(compute_txid(b), 5 * vsize);    //  5 sat/vB
    const uint32_t two = 2 * 4 * vsize;              // room for two of the three
    const auto st = pool.fee_coverage(two);
    EXPECT_EQ(st.tx_count, 3u);
    EXPECT_EQ(st.priced, 2u);
    EXPECT_EQ(st.unpriced, 1u);
    EXPECT_EQ(st.unpriced_vbytes, vsize);
    // Priced only: 10 + 5 sat/vB. With the unpriced one at the median priced
    // feerate (10: the upper of two), the block takes 10 + 10: the estimate is
    // the difference, 5 sat/vB * vsize.
    EXPECT_EQ(st.marginal_fee_estimate_sat, 5u * vsize);
    // All priced: nothing foregone.
    Mempool all_priced;
    ASSERT_TRUE(all_priced.add_tx(a));
    all_priced.set_tx_fee(compute_txid(a), 10 * vsize);
    EXPECT_EQ(all_priced.fee_coverage(two).marginal_fee_estimate_sat, 0u);
    EXPECT_EQ(all_priced.fee_coverage(two).unpriced, 0u);
}

// [3]
TEST(BtcFeeInvariant, WorkSourceStatsCarryTheCurrentTemplate)
{
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain chain{params};
    ASSERT_TRUE(chain.init());
    Mempool pool;
    const auto a = pay(1), u = pay(2);
    ASSERT_TRUE(pool.add_tx(a));
    ASSERT_TRUE(pool.add_tx(u));
    pool.set_tx_fee(compute_txid(a), 4321);
    btc::stratum::BTCWorkSource ws(chain, pool, /*is_testnet=*/false,
                                   [](const std::vector<unsigned char>&, uint32_t) { return true; });
    const auto st = ws.mempool_fee_stats();
    EXPECT_EQ(st.tx_count, 2u);
    EXPECT_EQ(st.priced, 1u);
    EXPECT_EQ(st.unpriced, 1u);
    EXPECT_EQ(st.template_height, 1u);   // the next block after genesis
    EXPECT_EQ(st.template_tx_count, 1u);
    EXPECT_EQ(st.template_fees_sat, 4321u);
}

// [4]
TEST(BtcFeeInvariant, Bip35OnlyToNodeBloomPeers)
{
    using btc::coin::p2p::bip35_mempool_allowed;
    EXPECT_FALSE(bip35_mempool_allowed(0));
    EXPECT_TRUE(bip35_mempool_allowed(4));
    EXPECT_FALSE(bip35_mempool_allowed(1 | 8 | 1024));   // NETWORK | WITNESS | NETWORK_LIMITED
    EXPECT_TRUE(bip35_mempool_allowed(1 | 4 | 8));

    // The driver sends `mempool` only behind the predicate.
    const std::string node = slurp(src_dir() + "/impl/btc/coin/p2p_node.hpp");
    ASSERT_FALSE(node.empty());
    const auto gate = node.find("if (bip35_mempool_allowed(m_peer_services)) {");
    ASSERT_NE(gate, std::string::npos);
    EXPECT_NE(node.find("send_mempool();", gate), std::string::npos);
    EXPECT_LT(node.find("send_mempool();", gate), gate + 200);

    // main_btc: the standalone pool arms every pooled peer, and /local_stats
    // carries "mempool".
    const std::string main = slurp(BTC_MAIN_SRC);
    ASSERT_FALSE(main.empty());
    EXPECT_NE(main.find("[](auto& peer) { peer.enable_mempool_request(); });"), std::string::npos);
    EXPECT_NE(main.find("out[\"mempool\"] = ws->mempool_fee_stats().to_json();"), std::string::npos);
    EXPECT_NE(main.find("auto prev_metrics = mi->coin_metrics_fn();"), std::string::npos);
}
