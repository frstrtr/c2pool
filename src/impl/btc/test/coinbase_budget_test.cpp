// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The coinbase's room in a BTC block (bad-blk-weight / bad-blk-sigops).
//
// Over a mempool that fills a block, a job built for a PPLNS coinbase of
// 1, 14, 200 or 4,000 payees yields a block of at most MAX_BLOCK_WEIGHT
// (4,000,000) and MAX_BLOCK_SIGOPS_COST (80,000), or no job. The template
// leaves the coinbase the room of the largest one built (BTCWorkSource
// coinbase_weight_reserve / coinbase_sigop_reserve), and a job whose coinbase
// outgrows it is built again on a template with that room
// (build_connection_coinbase). LTC has the same rule
// (MiningInterface::coinbase_weight_reserve, web_server_block_budget_test).
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/sigops.hpp>
#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/coin/template_other_txs.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <core/coin/sigop_cost.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>

#include <cstdint>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

using btc::coin::Mempool;
using btc::coin::MutableTransaction;
using btc::coin::TxIn;
using btc::coin::TxOut;
using btc::coin::compute_txid;

constexpr unsigned char OP_CHECKSIG = 0xac;

// One input, one output of `script_len` bytes of `fill`.
MutableTransaction tx_of(unsigned tag, size_t script_len, unsigned char fill = 0x51)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    TxIn in;
    in.prevout.hash.SetHex(std::to_string(70000 + tag));
    in.prevout.index = 0;
    in.sequence      = 0xffffffff;
    tx.vin.push_back(in);
    TxOut out;
    out.value = 1000;
    out.scriptPubKey.m_data.assign(script_len, fill);
    tx.vout.push_back(out);
    return tx;
}

std::vector<unsigned char> p2pkh(uint32_t n)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i)
        s.push_back(static_cast<unsigned char>((n >> (8 * (i % 4))) + i));
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

struct Rig {
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain    chain{params};
    Mempool                   pool;
    std::unique_ptr<btc::stratum::BTCWorkSource> ws;
    std::shared_ptr<size_t> payees = std::make_shared<size_t>(0);

    explicit Rig(size_t n_payees)
    {
        *payees = n_payees;
        EXPECT_TRUE(chain.init());
        // A mempool past one block: 21 txs of 50 kB at a high feerate, then
        // 1,500 of 61 bytes (244 WU) that fill the gaps to within 244 WU of
        // the template's room, and 18 sigop-heavy ones (1,000 OP_CHECKSIG:
        // cost 4,000 each, 72,000 together).
        unsigned tag = 0;
        for (int i = 0; i < 21; ++i) {
            const auto tx = tx_of(tag++, 50'000);
            EXPECT_TRUE(pool.add_tx(tx));
            pool.set_tx_fee(compute_txid(tx), 10'000'000);
        }
        for (int i = 0; i < 1500; ++i) {
            const auto tx = tx_of(tag++, 1);
            EXPECT_TRUE(pool.add_tx(tx));
            pool.set_tx_fee(compute_txid(tx), 500);
        }
        for (int i = 0; i < 18; ++i) {
            const auto tx = tx_of(tag++, 1000, OP_CHECKSIG);
            EXPECT_TRUE(pool.add_tx(tx));
            pool.set_tx_fee(compute_txid(tx), 1'000'000);
        }
        ws = std::make_unique<btc::stratum::BTCWorkSource>(
            chain, pool, /*is_testnet=*/false, [](const std::vector<unsigned char>&, uint32_t) { return true; });
        ws->set_donation_script(p2pkh(0xd0d0d0d0u));
        ws->set_pplns_fn([n = payees](const uint256&, const uint256&, uint64_t subsidy,
                                      const std::vector<unsigned char>&) {
            std::map<std::vector<unsigned char>, double> out;
            for (size_t i = 0; i < *n; ++i)
                out[p2pkh(static_cast<uint32_t>(i + 1))] = static_cast<double>(subsidy) / *n;
            return out;
        });
        ws->set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&,
                               const std::vector<unsigned char>&, uint64_t, uint32_t, uint32_t, bool,
                               const std::vector<uint256>&, const uint256&,
                               const std::vector<unsigned char>&,
                               const btc::stratum::BTCWorkSource::MergedScripts&) {
            core::stratum::RefHashResult r;
            r.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
            return r;
        });
    }
};

struct BlockSize {
    uint64_t weight{0};
    int64_t  sigops{0};
};

// The block a job makes: the header, the tx count, its coinbase (with the
// 8-byte extranonce and, under segwit, the witness reserved value) and the
// template's transactions.
BlockSize block_of(const core::stratum::CoinbaseResult& cb, const nlohmann::json& tmpl)
{
    namespace sg = core::coin::sigops;
    const auto cb1 = ParseHex(cb.coinb1), cb2 = ParseHex(cb.coinb2);
    std::vector<unsigned char> coinbase = cb1;
    coinbase.insert(coinbase.end(), 8, 0x00);
    coinbase.insert(coinbase.end(), cb2.begin(), cb2.end());
    BlockSize b;
    uint64_t txs = 1;
    for (const auto& t : tmpl.at("transactions")) {
        b.weight += t.at("weight").get<uint64_t>();
        b.sigops += t.at("sigops").get<int64_t>();
        ++txs;
    }
    const uint64_t count_bytes = txs < 0xfd ? 1 : txs <= 0xffff ? 3 : 5;
    b.weight += (80 + count_bytes) * 4 + coinbase.size() * 4 + (cb.snapshot.segwit_active ? 36 : 0);
    // A coinbase's sigops are its legacy ones: every output script (and the
    // scriptSig), counted on the serialized outputs by parsing the tx.
    const btc::coin::MutableTransaction ctx =
        btc::coin::deserialize_template_tx(HexStr(std::span<const unsigned char>(coinbase.data(), coinbase.size())));
    int64_t legacy = 0;
    for (const auto& in : ctx.vin)
        legacy += sg::script_sigops(sg::Bytes(in.scriptSig.m_data.data(), in.scriptSig.m_data.size()), false);
    for (const auto& out : ctx.vout)
        legacy += sg::script_sigops(sg::Bytes(out.scriptPubKey.m_data.data(), out.scriptPubKey.m_data.size()), false);
    b.sigops += legacy * 4;
    return b;
}

}  // namespace

TEST(BtcCoinbaseBudget, EveryJobsBlockFitsTheLimits)
{
    for (size_t payees : {size_t{1}, size_t{14}, size_t{200}, size_t{4000}}) {
        Rig r(payees);
        uint256 prev;
        prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
        // Two jobs: the first one sizes the coinbase's room, the second is
        // built on a template that has it.
        for (int job = 0; job < 2; ++job) {
            const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", p2pkh(0xabcdefu), {});
            if (cb.held) {
                SUCCEED() << "payees=" << payees << ": no job";
                continue;
            }
            ASSERT_FALSE(cb.coinb1.empty()) << "payees=" << payees;
            const auto b = block_of(cb, r.ws->get_current_work_template());
            EXPECT_LE(b.weight, 4'000'000u) << "payees=" << payees << " job=" << job;
            EXPECT_LE(b.sigops, 80'000) << "payees=" << payees << " job=" << job;
            // The template is full: the block is near the weight limit.
            EXPECT_GT(b.weight, 3'900'000u) << "payees=" << payees << " job=" << job;
        }
    }
}

// The room follows the payout set back down: after it shrinks, the template
// is full again within two work generations.
TEST(BtcCoinbaseBudget, TheRoomShrinksWithThePayoutSet)
{
    Rig r(4000);
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    auto job = [&]() {
        const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", p2pkh(0xabcdefu), {});
        EXPECT_FALSE(cb.held);
        return block_of(cb, r.ws->get_current_work_template());
    };
    const auto big = job();
    EXPECT_LE(big.weight, 4'000'000u);
    // (The template json is held in a local: a range-for over a member of a
    // temporary would dangle.)
    uint64_t tx_room_big = 0;
    const auto big_tmpl = r.ws->get_current_work_template();
    for (const auto& t : big_tmpl.at("transactions"))
        tx_room_big += t.at("weight").get<uint64_t>();
    EXPECT_LT(tx_room_big, 3'500'000u);   // a 4,000-output coinbase's room

    *r.payees = 1;
    uint64_t tx_room = 0;
    for (int generation = 0; generation < 2; ++generation) {
        r.ws->bump_work_generation();
        const auto b = job();
        EXPECT_LE(b.weight, 4'000'000u);
        tx_room = 0;
        const auto tmpl = r.ws->get_current_work_template();
        for (const auto& t : tmpl.at("transactions"))
            tx_room += t.at("weight").get<uint64_t>();
    }
    EXPECT_GT(tx_room, 3'990'000u);   // a 1-payee coinbase's room
}

// A coinbase that cannot fit any template (more than 20,000 legacy sigops:
// over 80,000 cost alone): no job, counted, and /local_stats shows it.
TEST(BtcCoinbaseBudget, AnOversizeJobIsRefusedAndCounted)
{
    Rig r(20'001);
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    EXPECT_EQ(r.ws->jobs_refused_oversize(), 0u);
    const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", p2pkh(0xabcdefu), {});
    EXPECT_TRUE(cb.held);
    EXPECT_TRUE(cb.coinb1.empty());
    EXPECT_EQ(r.ws->jobs_refused_oversize(), 1u);

    std::ifstream in(BTC_MAIN_SRC);
    const std::string src((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ASSERT_FALSE(src.empty());
    EXPECT_NE(src.find("out[\"jobs_refused_oversize\"] = ws->jobs_refused_oversize();"), std::string::npos);
}
