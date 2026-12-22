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
// The won block, as mining_submit hands it to the network, weighs exactly
// what the job measured (job_block_fit.hpp), its weight and sigops counted
// from its bytes. Every job of these payout sets is served: a held one fails.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/sigops.hpp>
#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/coin/template_other_txs.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <impl/btc/stratum/job_block_fit.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <core/coin/sigop_cost.hpp>
#include <core/stratum_types.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>

#include <cstdint>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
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
    std::shared_ptr<int> pplns_calls = std::make_shared<int>(0);   // one per coinbase built
    std::shared_ptr<std::vector<unsigned char>> won = std::make_shared<std::vector<unsigned char>>();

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
            chain, pool, /*is_testnet=*/false, [w = won](const std::vector<unsigned char>& block, uint32_t) {
                *w = block;
                return true;
            });
        ws->set_donation_script(p2pkh(0xd0d0d0d0u));
        ws->set_pplns_fn([n = payees, calls = pplns_calls](const uint256&, const uint256&, uint64_t subsidy,
                                                           const std::vector<unsigned char>&) {
            ++*calls;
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
            ASSERT_FALSE(cb.held) << "payees=" << payees << ": " << cb.held_reason;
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
    // A V36 job keeps the 4000 largest payouts, as the V36 rebuild: this
    // coinbase is a V35 job's outputs list of 20,001 payouts (one count per
    // coinbase built).
    r.ws->set_v35_outputs_fn([n = r.payees, calls = r.pplns_calls](const uint256&, const uint256&, uint64_t subsidy,
                                                                   const std::vector<unsigned char>&)
                                 -> std::optional<btc::stratum::BTCWorkSource::V35JobOutputs> {
        ++*calls;
        btc::stratum::BTCWorkSource::V35JobOutputs o;
        for (size_t i = 0; i < *n; ++i)
            o.payouts.emplace_back(p2pkh(static_cast<uint32_t>(i + 1)), subsidy / *n);
        o.donation_amount = subsidy - (subsidy / *n) * *n;
        o.donation_script = p2pkh(0xd0d0d0d0u);
        return o;
    });
    r.ws->set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&,
                             const std::vector<unsigned char>&, uint64_t, uint32_t, uint32_t, bool,
                             const std::vector<uint256>&, const uint256&,
                             const std::vector<unsigned char>&,
                             const btc::stratum::BTCWorkSource::MergedScripts&) {
        core::stratum::RefHashResult ref;
        ref.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
        ref.share_version = 35;
        ref.desired_version = 35;
        return ref;
    });
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    EXPECT_EQ(r.ws->jobs_refused_oversize(), 0u);
    const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", p2pkh(0xabcdefu), {});
    EXPECT_TRUE(cb.held);
    EXPECT_TRUE(cb.coinb1.empty());
    EXPECT_EQ(cb.held_reason, "the block with this coinbase would exceed the block weight or sigop limit");
    EXPECT_EQ(r.ws->jobs_refused_oversize(), 1u);
    // The first job raised the room and was built twice. The next one has
    // that room already: building it again on the same template cannot fit,
    // so it is built once.
    EXPECT_EQ(*r.pplns_calls, 2);
    EXPECT_TRUE(r.ws->build_connection_coinbase(prev, "0a0b0c0d", p2pkh(0xabcdefu), {}).held);
    EXPECT_EQ(*r.pplns_calls, 3);
    EXPECT_EQ(r.ws->jobs_refused_oversize(), 2u);

    std::ifstream in(BTC_MAIN_SRC);
    const std::string src((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ASSERT_FALSE(src.empty());
    EXPECT_NE(src.find("out[\"jobs_refused_oversize\"] = ws->jobs_refused_oversize();"), std::string::npos);
    EXPECT_NE(src.find("out[\"jobs_refused_unmeasured\"] = ws->jobs_refused_unmeasured();"), std::string::npos);
}

// The won block's bytes. For each payout set, the job's solved block as
// mining_submit hands it to the network: its weight counted from its bytes
// (each tx parsed, BIP141: 3 x the stripped size + the total size, the header
// and the count at 4 WU a byte) equals job_block_weight over the coinbase it
// carries and those txs, to the unit; it is within MAX_BLOCK_WEIGHT and, its
// sigops counted from its bytes, within MAX_BLOCK_SIGOPS_COST. On the second
// job (built on the room the first one left, so the current template is the
// job's), the template's per-tx weights are the txs' own. Every job is
// served: a held one fails.
TEST(BtcCoinbaseBudget, TheWonBlockWeighsWhatTheJobMeasured)
{
    namespace sg = core::coin::sigops;
    auto no_prevouts = [](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> {
        return std::vector<unsigned char>{};
    };
    for (size_t payees : {size_t{1}, size_t{14}, size_t{200}, size_t{4000}}) {
        Rig r(payees);
        uint256 prev;
        prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
        for (int job = 0; job < 2; ++job) {
            const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", p2pkh(0xabcdefu), {});
            ASSERT_FALSE(cb.held) << "payees=" << payees << " job=" << job << ": " << cb.held_reason;

            core::stratum::JobSnapshot j;
            j.coinb1          = cb.coinb1;
            j.coinb2          = cb.coinb2;
            j.gbt_prevhash    = std::string(64, '0');
            j.nbits           = "2100ffff";
            j.block_nbits     = "2100ffff";   // every digest is a block
            j.share_bits      = 0x2100ffffu;
            j.version         = 0x20000000u;
            j.merkle_branches = cb.snapshot.merkle_branches;
            j.tx_data         = cb.snapshot.tx_data;
            j.segwit_active   = cb.snapshot.segwit_active;
            r.won->clear();
            const auto res = r.ws->mining_submit("1BitcoinEaterAddressDontSendf59kuE", "job", "0a0b0c0d",
                                                 "00000001", "60000000", "00000000", "rid", {}, &j);
            ASSERT_TRUE(res.is_boolean() && res.get<bool>()) << res.dump();
            ASSERT_FALSE(r.won->empty()) << "payees=" << payees;
            const std::vector<unsigned char>& block = *r.won;

            // Parse the block: header, count, coinbase, the template's txs.
            ASSERT_NE(j.tx_data, nullptr);
            const auto& txs = *j.tx_data;
            const uint64_t n = 1 + txs.size();
            const uint64_t count_len = btc::stratum::compact_size_len(n);
            size_t txs_bytes = 0;
            for (const auto& h : txs)
                txs_bytes += h.size() / 2;
            ASSERT_GT(block.size(), 80 + count_len + txs_bytes);
            const size_t cb_len = block.size() - 80 - count_len - txs_bytes;
            const std::span<const unsigned char> cb_bytes(block.data() + 80 + count_len, cb_len);
            const auto coinbase = btc::coin::deserialize_template_tx(HexStr(cb_bytes));
            EXPECT_EQ(HexStr(std::span<const unsigned char>(block.data() + 80 + count_len + cb_len, txs_bytes)),
                      [&] {
                          std::string all;
                          for (const auto& h : txs)
                              all += h;
                          return all;
                      }())
                << "the template's txs follow the coinbase, in order";

            auto weight_of = [](const MutableTransaction& tx) {
                return pack(btc::coin::TX_NO_WITNESS(tx)).size() * 3 + pack(btc::coin::TX_WITH_WITNESS(tx)).size();
            };
            ASSERT_EQ(pack(btc::coin::TX_WITH_WITNESS(coinbase)).size(), cb_len);
            uint64_t weight = (80 + count_len) * 4 + weight_of(coinbase);
            uint64_t tx_weight = 0;
            int64_t sigops = 0;
            for (const auto& in : coinbase.vin)
                sigops += 4 * sg::script_sigops(sg::Bytes(in.scriptSig.m_data.data(), in.scriptSig.m_data.size()), false);
            for (const auto& out : coinbase.vout)
                sigops += 4 * sg::script_sigops(sg::Bytes(out.scriptPubKey.m_data.data(), out.scriptPubKey.m_data.size()), false);
            for (const auto& h : txs) {
                const auto tx = btc::coin::deserialize_template_tx(h);
                tx_weight += weight_of(tx);
                sigops += btc::coin::sigops::tx_sigop_cost(tx, no_prevouts).value();
            }
            weight += tx_weight;

            EXPECT_EQ(weight, btc::stratum::job_block_weight(cb.coinb1.size() / 2, cb.coinb2.size() / 2,
                                                             j.segwit_active, tx_weight, txs.size()))
                << "payees=" << payees << " job=" << job;
            EXPECT_EQ(weight, r.ws->last_job_block_weight())
                << "the work source measured this job's block: payees=" << payees << " job=" << job;
            if (job == 1) {
                const auto tmpl = r.ws->get_current_work_template();
                const auto totals = btc::stratum::template_tx_totals(tmpl.at("transactions"));
                ASSERT_TRUE(totals.measured);
                EXPECT_EQ(totals.count, txs.size()) << "payees=" << payees;
                EXPECT_EQ(totals.weight, tx_weight) << "the template's per-tx weights are the txs' own";
            }
            EXPECT_LE(weight, 4'000'000u) << "payees=" << payees << " job=" << job;
            EXPECT_LE(sigops, 80'000) << "payees=" << payees << " job=" << job;
            EXPECT_GT(weight, 3'900'000u) << "the template is full";
        }
    }
}

// A work generation that moves on between jobs lowers the coinbase's room
// (the marks decay); a job whose coinbase outgrows the room its template was
// built with is built again, not refused. 20 payees, 1 payee in the next
// generation, then 20 again (19 outputs past the 2,000-WU margin).
TEST(BtcCoinbaseBudget, AJobOutgrowingADecayedRoomIsBuiltAgain)
{
    Rig r(20);
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    auto job = [&]() { return r.ws->build_connection_coinbase(prev, "0a0b0c0d", p2pkh(0xabcdefu), {}); };
    ASSERT_FALSE(job().held);
    r.ws->bump_work_generation();
    *r.payees = 1;
    ASSERT_FALSE(job().held);
    r.ws->bump_work_generation();
    *r.payees = 20;
    const auto cb = job();
    EXPECT_FALSE(cb.held) << cb.held_reason;
    EXPECT_EQ(r.ws->jobs_refused_oversize(), 0u);
    EXPECT_EQ(r.ws->jobs_refused_unmeasured(), 0u);
}
