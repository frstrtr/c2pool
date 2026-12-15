// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The BTC stratum merkle checks run over a job's own leaf set.
//
// A job's branches, coinbase and transactions (tx_data) come from one
// template, and its won block is its header, its coinbase and its tx_data.
// The mempool changing after the job is built changes the current template
// (its cache follows the mempool epoch) but not the job: the won block still
// carries the job's transactions, its body root is its header's, and neither
// check counts it. A job whose branches do not fold to the root over its own
// txids, or whose tx_data is not one transaction per txid, is not served; a
// won block whose transactions' root is not its header's is counted (after
// its dispatch, which nothing delays). Regtest headers mined here.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/block.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <impl/btc/stratum/job_merkle_check.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/stratum_types.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>

#include <cstdint>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace {

void mine(btc::coin::HeaderChain& chain, uint32_t n)
{
    const auto now = static_cast<uint32_t>(std::time(nullptr));
    uint256 prev = chain.tip()->block_hash;
    for (uint32_t i = 0; i < n; ++i) {
        btc::coin::BlockHeaderType h;
        h.m_version = 0x20000000;
        h.m_previous_block = prev;
        h.m_merkle_root.SetHex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
        h.m_timestamp = now - 60 - (n - 1 - i) * 600;
        h.m_bits = 0x207fffff;   // regtest powLimit
        h.m_nonce = 0;
        const uint256 limit = btc::coin::target_from_bits(h.m_bits);
        while (!(btc::coin::block_hash(h) <= limit))
            ++h.m_nonce;
        ASSERT_TRUE(chain.add_header(h)) << "header " << i + 1;
        prev = btc::coin::block_hash(h);
    }
}

std::vector<unsigned char> p2pkh(unsigned char fill)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

uint256 tag_hash(uint32_t i)
{
    uint256 h;
    std::memset(h.data(), 0, 32);
    std::memcpy(h.data(), &i, sizeof i);
    h.data()[31] = 0x5a;
    return h;
}

// A segwit spend of a made-up outpoint: no UTXO view is set, so the template
// takes it as the legacy path does.
btc::coin::MutableTransaction witness_tx(uint32_t i)
{
    btc::coin::MutableTransaction tx;
    tx.version = 2;
    tx.locktime = 0;
    btc::coin::TxIn in;
    in.prevout.hash = tag_hash(0xF0000 + i);
    in.prevout.index = 0;
    in.sequence = 0xffffffff;
    in.scriptWitness.stack = {std::vector<unsigned char>(72, uint8_t(0x30 + i)),
                              std::vector<unsigned char>(33, 0x02)};
    tx.vin.push_back(in);
    btc::coin::TxOut out;
    out.value = 50000 + i;
    out.scriptPubKey.m_data = {0x00, 0x14};
    out.scriptPubKey.m_data.insert(out.scriptPubKey.m_data.end(), 20, uint8_t(i));
    tx.vout.push_back(out);
    return tx;
}

uint256 add(btc::coin::Mempool& pool, uint32_t i)
{
    const auto tx = witness_tx(i);
    const uint256 id = btc::coin::compute_txid(tx);
    EXPECT_TRUE(pool.add_tx(tx));
    pool.set_tx_fee(id, 1000 + 37 * i);
    return id;
}

std::unique_ptr<btc::stratum::BTCWorkSource> work_source(
    btc::coin::HeaderChain& chain, btc::coin::Mempool& pool,
    std::shared_ptr<std::vector<unsigned char>> won)
{
    auto ws = std::make_unique<btc::stratum::BTCWorkSource>(
        chain, pool, /*is_testnet=*/false, [won](const std::vector<unsigned char>& block, uint32_t) {
            *won = block;
            return true;
        });
    ws->set_donation_script(p2pkh(0xd0));
    ws->set_pplns_fn([](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>&) {
        return std::map<std::vector<unsigned char>, double>{{p2pkh(0x01), static_cast<double>(subsidy)}};
    });
    ws->set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&, const std::vector<unsigned char>&,
                           uint64_t, uint32_t, uint32_t, bool, const std::vector<uint256>&, const uint256&,
                           const std::vector<unsigned char>&, const btc::stratum::BTCWorkSource::MergedScripts&) {
        core::stratum::RefHashResult r;
        r.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
        return r;
    });
    return ws;
}

// The job a session serves from a coinbase build; every digest meets its
// block target.
core::stratum::JobSnapshot job_of(const core::stratum::CoinbaseResult& cbr)
{
    core::stratum::JobSnapshot j;
    j.coinb1          = cbr.coinb1;
    j.coinb2          = cbr.coinb2;
    j.gbt_prevhash    = cbr.snapshot.gbt_prevhash;
    j.version         = cbr.snapshot.header_version;
    j.nbits           = "2100ffff";
    j.block_nbits     = "2100ffff";
    j.share_bits      = 0x2100ffffu;
    j.merkle_branches = cbr.snapshot.merkle_branches;
    j.tx_data         = cbr.snapshot.tx_data;
    j.segwit_active   = cbr.snapshot.segwit_active;
    return j;
}

btc::coin::BlockType decode_block(const std::vector<unsigned char>& bytes)
{
    PackStream ps(bytes);
    btc::coin::BlockType b;
    b.Unserialize(ps);
    EXPECT_TRUE(ps.empty());
    return b;
}

std::vector<uint256> decode_branches(const std::vector<std::string>& hexes)
{
    std::vector<uint256> out;
    for (const auto& h : hexes) {
        const auto b = ParseHex(h);
        uint256 u;
        if (b.size() == 32)
            std::memcpy(u.data(), b.data(), 32);
        out.push_back(u);
    }
    return out;
}

// The branch builder before the coinbase placeholder (stratum_merkle_branch_test
// PreFixBuilderDivergesOnPopulated): it folds the txids without leaf 0.
std::vector<uint256> branches_without_the_coinbase_leaf(const std::vector<uint256>& txids)
{
    std::vector<uint256> out;
    std::vector<uint256> level = txids;
    while (level.size() > 1) {
        out.push_back(level[1]);
        if (level.size() & 1u)
            level.push_back(level.back());
        std::vector<uint256> next;
        for (size_t i = 0; i < level.size(); i += 2)
            next.push_back(btc::coin::merkle_hash_pair(level[i], level[i + 1]));
        level = std::move(next);
    }
    return out;
}

}  // namespace

// The mempool changes after the job is built: the current template has two
// more transactions, the won block carries the job's five, its coinbase is
// the job's, and its body root is its header's. Neither check counts it.
TEST(BtcJobMerkle, AWonBlockAfterAMempoolChangeCarriesItsJobsTransactions)
{
    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());
    ASSERT_TRUE(chain.init());
    mine(chain, 20);
    btc::coin::Mempool pool;
    std::set<uint256> job_txids;
    for (uint32_t i = 0; i < 5; ++i)
        job_txids.insert(add(pool, i));
    auto won = std::make_shared<std::vector<unsigned char>>();
    auto ws = work_source(chain, pool, won);

    const auto cbr = ws->build_connection_coinbase(uint256(), "0a0b0c0d", p2pkh(0x02), {});
    ASSERT_FALSE(cbr.held) << cbr.held_reason;
    ASSERT_TRUE(cbr.snapshot.tx_data);
    ASSERT_EQ(cbr.snapshot.tx_data->size(), 5u);
    ASSERT_FALSE(cbr.snapshot.merkle_branches.empty());

    add(pool, 5);
    add(pool, 6);
    const auto now_tmpl = ws->get_current_work_template();
    ASSERT_EQ(now_tmpl["transactions"].size(), 7u) << "the current template follows the mempool";

    const auto j = job_of(cbr);
    const auto res = ws->mining_submit("1BitcoinEaterAddressDontSendf59kuE", "job", "0a0b0c0d", "00000001",
                                       "60000000", "00000000", "rid", {}, &j);
    ASSERT_TRUE(res.is_boolean() && res.get<bool>()) << res.dump();
    ASSERT_GT(won->size(), 81u);

    const auto block = decode_block(*won);
    ASSERT_EQ(block.m_txs.size(), 6u) << "the coinbase and the job's five";
    std::set<uint256> body;
    for (size_t i = 1; i < block.m_txs.size(); ++i)
        body.insert(btc::coin::compute_txid(block.m_txs[i]));
    EXPECT_EQ(body, job_txids);

    // The coinbase is the job's: coinb1 ‖ extranonce1 ‖ extranonce2 ‖ coinb2.
    const auto cb_bytes = ParseHex(cbr.coinb1 + "0a0b0c0d" + "00000001" + cbr.coinb2);
    const uint256 cb_txid = Hash(std::span<const unsigned char>(cb_bytes.data(), cb_bytes.size()));
    EXPECT_EQ(btc::coin::compute_txid(block.m_txs[0]), cb_txid);

    const auto chk = btc::stratum::check_won_block_body(
        std::span<const unsigned char>(won->data(), won->size()));
    EXPECT_TRUE(chk.ok) << chk.reason;
    EXPECT_EQ(chk.tx_count, 6u);

    // The current template's leaves give another root: a check against it
    // would call this good block bad.
    std::vector<uint256> now_leaves{cb_txid};
    for (const auto& t : now_tmpl["transactions"]) {
        uint256 id;
        id.SetHex(t["txid"].get<std::string>());
        now_leaves.push_back(id);
    }
    EXPECT_NE(btc::coin::compute_merkle_root(now_leaves), chk.header_root);

    EXPECT_EQ(ws->won_blocks_merkle_mismatch(), 0u);
    EXPECT_EQ(ws->jobs_refused_merkle(), 0u);
}

// A won block whose transactions are not its job's (one dropped, two
// swapped) is still dispatched, and the body check counts it.
TEST(BtcJobMerkle, AWonBlockWhoseBodyIsNotItsHeadersIsCounted)
{
    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());
    ASSERT_TRUE(chain.init());
    mine(chain, 20);
    btc::coin::Mempool pool;
    for (uint32_t i = 0; i < 4; ++i)
        add(pool, i);
    auto won = std::make_shared<std::vector<unsigned char>>();
    auto ws = work_source(chain, pool, won);
    const auto cbr = ws->build_connection_coinbase(uint256(), "0a0b0c0d", p2pkh(0x02), {});
    ASSERT_FALSE(cbr.held) << cbr.held_reason;
    ASSERT_TRUE(cbr.snapshot.tx_data);
    ASSERT_EQ(cbr.snapshot.tx_data->size(), 4u);

    uint64_t expected = 0;
    auto dropped = *cbr.snapshot.tx_data;
    dropped.pop_back();
    auto swapped = *cbr.snapshot.tx_data;
    std::swap(swapped[0], swapped[1]);
    for (const auto& body : {dropped, swapped}) {
        auto j = job_of(cbr);
        j.tx_data = std::make_shared<const std::vector<std::string>>(body);
        won->clear();
        const auto res = ws->mining_submit("1BitcoinEaterAddressDontSendf59kuE", "job", "0a0b0c0d", "00000001",
                                           "60000000", "00000000", "rid", {}, &j);
        ASSERT_TRUE(res.is_boolean() && res.get<bool>()) << res.dump();
        EXPECT_GT(won->size(), 81u) << "dispatched all the same";
        EXPECT_EQ(ws->won_blocks_merkle_mismatch(), ++expected);
    }

    EXPECT_FALSE(btc::stratum::check_won_block_body(
        std::span<const unsigned char>(won->data(), 80)).ok) << "a header alone";
    auto trailing = *won;
    trailing.push_back(0x00);
    const auto chk = btc::stratum::check_won_block_body(
        std::span<const unsigned char>(trailing.data(), trailing.size()));
    EXPECT_FALSE(chk.ok);
    EXPECT_EQ(chk.reason, "trailing bytes after the last transaction");
}

// The job check: the production branches fold to the root over the job's
// txids at every size; the pre-placeholder builder's, a swapped leaf order,
// a missing leaf and a tx_data of another length do not.
TEST(BtcJobMerkle, TheJobCheckHoldsBranchesThatDoNotFoldToItsOwnLeaves)
{
    for (unsigned n : {0u, 1u, 2u, 3u, 4u, 5u, 7u, 8u, 9u, 33u}) {
        SCOPED_TRACE("N=" + std::to_string(n));
        std::vector<uint256> txids;
        for (unsigned i = 0; i < n; ++i)
            txids.push_back(tag_hash(i + 1));
        const auto branches = btc::coin::stratum_merkle_siblings(txids);
        EXPECT_TRUE(btc::stratum::job_leaves_ok(branches, txids, n));
        EXPECT_FALSE(btc::stratum::job_leaves_ok(branches, txids, n + 1));
        if (n == 0)
            continue;
        EXPECT_FALSE(btc::stratum::job_leaves_ok(branches, txids, n - 1));
        EXPECT_FALSE(btc::stratum::job_branches_fold_to_leaves(branches_without_the_coinbase_leaf(txids), txids));
        auto fewer = txids;
        fewer.pop_back();
        EXPECT_FALSE(btc::stratum::job_branches_fold_to_leaves(branches, fewer));
        if (n >= 3) {
            auto swapped = txids;
            std::swap(swapped[1], swapped[2]);
            EXPECT_FALSE(btc::stratum::job_branches_fold_to_leaves(branches, swapped));
        }
    }

    // The work source's own branches pass, and its build path holds a job
    // that fails.
    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());
    ASSERT_TRUE(chain.init());
    mine(chain, 20);
    btc::coin::Mempool pool;
    std::vector<uint256> ids;
    for (uint32_t i = 0; i < 9; ++i)
        ids.push_back(add(pool, i));
    auto won = std::make_shared<std::vector<unsigned char>>();
    auto ws = work_source(chain, pool, won);
    const auto cbr = ws->build_connection_coinbase(uint256(), "0a0b0c0d", p2pkh(0x02), {});
    ASSERT_FALSE(cbr.held) << cbr.held_reason;
    EXPECT_EQ(ws->jobs_refused_merkle(), 0u);

    std::ifstream in(std::string(BTC_MAIN_SRC).substr(0, std::string(BTC_MAIN_SRC).rfind("/c2pool/"))
                     + "/impl/btc/stratum/work_source.cpp");
    const std::string src((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ASSERT_FALSE(src.empty());
    const auto at = src.find("ok = job_leaves_ok(frozen_branches_u256, wd->m_hashes,");
    ASSERT_NE(at, std::string::npos);
    const auto hold = src.find("held.held_reason = \"the job's merkle branches do not match its own transactions\";", at);
    EXPECT_NE(hold, std::string::npos);
    EXPECT_LT(hold - at, 1500u) << "the hold follows the check";
    const auto refuse = src.find("        if (!ok) {\n            const uint64_t refused = jobs_refused_merkle_", at);
    EXPECT_LT(refuse, hold) << "a failed check, and only that, holds the job";
    EXPECT_EQ(src.find("cached_template()->m_hashes"), std::string::npos);
    EXPECT_EQ(src.find("wd_chk"), std::string::npos) << "no compare against the current template at submit";
}
