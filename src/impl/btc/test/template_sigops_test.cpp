// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Sigop-cost accounting in the BTC block template (Core
// GetTransactionSigOpCost; block cap MAX_BLOCK_SIGOPS_COST 80,000 with the
// coinbase's 400 reserved).
//
//   [1] btc::coin::sigops::tx_sigop_cost: legacy sigops x4, P2SH redeem-script
//       sigops x4 (accurate multisig count), witness sigops x1, an
//       unresolvable prevout -> unknown.
//   [2] Mempool::get_sorted_txs_with_fees keeps the block's sigop cost within
//       the cap: txs past it are left out, and a tx over the cap alone never
//       ships.
//   [3] TemplateBuilder: a tx over the sigop cap never reaches the template.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/sigops.hpp>
#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace {

using btc::coin::Mempool;
using btc::coin::MutableTransaction;
using btc::coin::TxIn;
using btc::coin::TxOut;
using btc::coin::compute_txid;
namespace sigops = btc::coin::sigops;

constexpr unsigned char OP_2 = 0x52, OP_3 = 0x53, OP_CHECKSIG = 0xac, OP_CHECKMULTISIG = 0xae,
                        OP_HASH160 = 0xa9, OP_EQUAL = 0x87;

// One input (outpoint `tag`:0), one output with `checksigs` OP_CHECKSIGs.
MutableTransaction tx_with_checksigs(unsigned tag, size_t checksigs)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    TxIn in;
    in.prevout.hash.SetHex(std::to_string(5000 + tag));
    in.prevout.index = 0;
    in.sequence      = 0xffffffff;
    tx.vin.push_back(in);
    TxOut out;
    out.value = 1000;
    out.scriptPubKey.m_data.assign(checksigs, OP_CHECKSIG);
    if (checksigs == 0)
        out.scriptPubKey.m_data = {0x51};
    tx.vout.push_back(out);
    return tx;
}

std::vector<unsigned char> push(const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> s;
    s.push_back(static_cast<unsigned char>(data.size()));   // < 0x4c
    s.insert(s.end(), data.begin(), data.end());
    return s;
}

auto empty_prevouts = [](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> {
    return std::vector<unsigned char>{};
};

}  // namespace

// [1]
TEST(BtcTemplateSigops, TxSigopCost)
{
    EXPECT_EQ(sigops::BTC_SIGOP_RULES.max_block_cost, 80000);
    EXPECT_EQ(sigops::COINBASE_SIGOP_RESERVE, 400);
    // Legacy: 20 OP_CHECKSIG in an output -> 20 x 4.
    EXPECT_EQ(sigops::tx_sigop_cost(tx_with_checksigs(1, 20), empty_prevouts).value(), 80);
    // A bare OP_CHECKMULTISIG counts 20 (inaccurate) -> 80.
    {
        auto tx = tx_with_checksigs(2, 0);
        tx.vout[0].scriptPubKey.m_data = {OP_CHECKMULTISIG};
        EXPECT_EQ(sigops::tx_sigop_cost(tx, empty_prevouts).value(), 80);
    }
    // P2SH: a 2-of-3 redeem script counts 3 (accurate) x 4 = 12.
    {
        std::vector<unsigned char> redeem{OP_2};
        for (int i = 0; i < 3; ++i) {
            const auto pk = push(std::vector<unsigned char>(33, 0x02));
            redeem.insert(redeem.end(), pk.begin(), pk.end());
        }
        redeem.push_back(OP_3);
        redeem.push_back(OP_CHECKMULTISIG);
        auto tx = tx_with_checksigs(3, 0);
        std::vector<unsigned char> ss{0x00};   // OP_0 (the multisig dummy)
        ss.push_back(0x4c);                    // OP_PUSHDATA1
        ss.push_back(static_cast<unsigned char>(redeem.size()));
        ss.insert(ss.end(), redeem.begin(), redeem.end());
        tx.vin[0].scriptSig.m_data = ss;
        std::vector<unsigned char> p2sh{OP_HASH160, 0x14};
        p2sh.insert(p2sh.end(), 20, 0x33);
        p2sh.push_back(OP_EQUAL);
        auto prevout = [&](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> { return p2sh; };
        EXPECT_EQ(sigops::tx_sigop_cost(tx, prevout).value(), 12);
    }
    // P2WPKH: 1 (unscaled).
    {
        auto tx = tx_with_checksigs(4, 0);
        std::vector<unsigned char> p2wpkh{0x00, 0x14};
        p2wpkh.insert(p2wpkh.end(), 20, 0x44);
        auto prevout = [&](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> { return p2wpkh; };
        EXPECT_EQ(sigops::tx_sigop_cost(tx, prevout).value(), 1);
    }
    // An unresolvable prevout: unknown.
    {
        auto none = [](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> { return std::nullopt; };
        EXPECT_FALSE(sigops::tx_sigop_cost(tx_with_checksigs(5, 1), none).has_value());
    }
}

// [2] 20 txs of 1000 OP_CHECKSIG (cost 4000 each): 19 fit with the coinbase's
// 400 (76,400), the 20th would make 80,400. A tx of 20,000 (cost 80,000) never
// gets that far: its sigop-adjusted size, 400,000 vbytes, is past the package
// limit, and the mempool refuses it.
TEST(BtcTemplateSigops, SelectionStaysWithinTheBlockCap)
{
    Mempool pool;
    std::set<uint256> heavy;
    for (unsigned i = 0; i < 20; ++i) {
        const auto tx = tx_with_checksigs(i, 1000);
        ASSERT_TRUE(pool.add_tx(tx));
        pool.set_tx_fee(compute_txid(tx), 100'000 - i);   // distinct feerates, in order
    }
    const auto over = tx_with_checksigs(99, 20000);
    EXPECT_FALSE(pool.add_tx(over));
    EXPECT_EQ(pool.refused_too_long_chain(), 1u);
    const auto light = tx_with_checksigs(98, 0);
    ASSERT_TRUE(pool.add_tx(light));
    pool.set_tx_fee(compute_txid(light), 100);

    auto [sel, fees] = pool.get_sorted_txs_with_fees(4'000'000);
    int64_t cost = sigops::COINBASE_SIGOP_RESERVE;
    std::set<uint256> ids;
    for (const auto& s : sel) {
        cost += sigops::tx_sigop_cost(s.tx, empty_prevouts).value();
        ids.insert(compute_txid(s.tx));
    }
    EXPECT_LE(cost, sigops::BTC_SIGOP_RULES.max_block_cost);
    EXPECT_EQ(ids.count(compute_txid(over)), 0u);
    EXPECT_EQ(ids.count(compute_txid(light)), 1u);   // a sigop-free tx still fits
    EXPECT_EQ(sel.size(), 19u + 1u);
}

// [3]
TEST(BtcTemplateSigops, OverTheCapNeverReachesTheTemplate)
{
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain chain{params};
    ASSERT_TRUE(chain.init());
    Mempool pool;
    // Four txs of 5,000 OP_CHECKSIG (cost 20,000 each; 100,000 sigop-adjusted
    // vbytes, within the package limit): with the coinbase's 400 the fourth
    // would pass 80,000, and stays out.
    std::vector<uint256> heavy;
    for (unsigned i = 0; i < 4; ++i) {
        const auto tx = tx_with_checksigs(70 + i, 5000);
        ASSERT_TRUE(pool.add_tx(tx)) << i;
        pool.set_tx_fee(compute_txid(tx), 5'000'000 - i);
        heavy.push_back(compute_txid(tx));
    }
    const auto ok = tx_with_checksigs(8, 1);
    ASSERT_TRUE(pool.add_tx(ok));
    pool.set_tx_fee(compute_txid(ok), 1'000);
    auto wd = btc::coin::TemplateBuilder::build_template(chain, pool);
    ASSERT_TRUE(wd.has_value());
    std::set<std::string> txids;
    for (const auto& t : wd->m_data.at("transactions"))
        txids.insert(t.at("txid").get<std::string>());
    size_t heavy_in = 0;
    for (const auto& h : heavy)
        heavy_in += txids.count(h.GetHex());
    EXPECT_EQ(heavy_in, 3u);
    EXPECT_EQ(txids.count(compute_txid(ok).GetHex()), 1u);
}
