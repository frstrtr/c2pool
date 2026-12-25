// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// New work for every miner on BTC (core/job_push.hpp), on the real header
// chain, mempool, work source and coin events: what the pushed job is built
// on. A new header moves the previous block at once; the job after a block's
// body carries none of that block's transactions, the one after a held block's
// late connect none of its parent's either. Headers sent again, an older
// block's body and a new transaction send no job. The wiring in main_btc.cpp.
// Regtest headers mined here.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/events.hpp>
#include <core/job_push.hpp>
#include <core/uint256.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/node_interface.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <impl/btc/stratum/work_source.hpp>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <ctime>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

using btc::coin::BlockHeaderType;
using btc::coin::BlockType;

// One transaction the mempool prices, distinct by `tag`.
btc::coin::MutableTransaction tx_of(unsigned tag)
{
    btc::coin::MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    btc::coin::TxIn in;
    in.prevout.hash.SetHex(std::to_string(70000 + tag));
    in.prevout.index = 0;
    in.sequence      = 0xffffffff;
    tx.vin.push_back(in);
    btc::coin::TxOut out;
    out.value = 1000;
    out.scriptPubKey.m_data.assign(22, 0x51);
    tx.vout.push_back(out);
    return tx;
}

// The node side of main_btc.cpp on the real parts, in its order: the header
// chain, the mempool, then the push. `sent` is the template under each push.
struct Rig {
    struct Job {
        std::string prev;
        std::size_t txs;
        bool operator==(const Job&) const = default;
    };

    btc::interfaces::Node coin_node;
    btc::coin::HeaderChain chain{btc::coin::BTCChainParams::regtest()};
    btc::coin::Mempool pool;
    std::shared_ptr<bool> caught_up = std::make_shared<bool>(true);
    std::shared_ptr<btc::stratum::BTCWorkSource> ws = std::make_shared<btc::stratum::BTCWorkSource>(
        chain, pool, /*is_testnet=*/false, [](const std::vector<unsigned char>&, uint32_t) { return true; });
    std::shared_ptr<core::JobPush> jobs = std::make_shared<core::JobPush>([this]() {
        const auto tip = chain.tip();
        return tip && *caught_up ? tip->block_hash : uint256();
    });
    std::vector<Job> sent;

    Rig()
    {
        EXPECT_TRUE(chain.init());
        coin_node.new_headers.subscribe([this](const std::vector<BlockHeaderType>& h) { chain.add_headers(h); });
        coin_node.full_block.subscribe([this](const BlockType& b) { pool.remove_for_block(b); });
        core::push_jobs_on_new_block(coin_node, ws, jobs,
                                     [](const BlockHeaderType& h) { return btc::coin::block_hash(h); });
        for (int i = 0; i < 20; ++i)
            EXPECT_TRUE(chain.add_header(next(chain.tip()->block_hash, 3000 - i * 100)));
        jobs->bind([this] {
            const auto t = ws->get_current_work_template();
            sent.push_back({t.value("previousblockhash", std::string()), t.at("transactions").size()});
        });
    }
    void hold(const btc::coin::MutableTransaction& tx)
    {
        ASSERT_TRUE(pool.add_tx(tx));
        pool.set_tx_fee(btc::coin::compute_txid(tx), 10'000);
    }
    // A block on `prev`, `age` seconds old, with `txs`.
    static BlockType next(const uint256& prev, uint32_t age, std::vector<btc::coin::MutableTransaction> txs = {})
    {
        BlockType b;
        b.m_version = 0x20000000;
        b.m_previous_block = prev;
        b.m_merkle_root.SetHex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
        b.m_timestamp = static_cast<uint32_t>(std::time(nullptr)) - age;
        b.m_bits = 0x207fffff;   // regtest powLimit
        b.m_nonce = 0;
        const uint256 limit = btc::coin::target_from_bits(b.m_bits);
        while (!(btc::coin::block_hash(b) <= limit))
            ++b.m_nonce;
        b.m_txs = std::move(txs);
        return b;
    }
};

std::string hex_of(const BlockType& b) { return btc::coin::block_hash(b).GetHex(); }

} // namespace

TEST(BtcJobPush, TheHeaderAndThenTheBodyGiveEachANewJob)
{
    Rig r;
    const auto confirmed = tx_of(1), waiting = tx_of(2);
    r.hold(confirmed);
    r.hold(waiting);
    ASSERT_EQ(r.ws->get_current_work_template().at("transactions").size(), 2u);

    const auto block = Rig::next(r.chain.tip()->block_hash, 60, {confirmed});
    r.coin_node.new_headers.happened(std::vector<BlockHeaderType>{block});
    ASSERT_EQ(r.sent.size(), 1u);
    EXPECT_EQ(r.sent[0].prev, hex_of(block)) << "on the new block at once";
    r.coin_node.full_block.happened(block);
    ASSERT_EQ(r.sent.size(), 2u);
    EXPECT_EQ(r.sent[1], (Rig::Job{hex_of(block), 1})) << "and again, without the block's transactions";
}

TEST(BtcJobPush, WhatMovesNothingSendsNothing)
{
    Rig r;
    const auto below = Rig::next(r.chain.tip()->block_hash, 120);
    const auto tip = Rig::next(btc::coin::block_hash(below), 60);
    r.coin_node.new_headers.happened(std::vector<BlockHeaderType>{below, tip});
    r.coin_node.full_block.happened(tip);
    ASSERT_EQ(r.sent.size(), 2u);

    const uint64_t generation = r.ws->get_work_generation();
    r.coin_node.new_headers.happened(std::vector<BlockHeaderType>{below, tip});   // sent again
    r.coin_node.new_headers.happened(std::vector<BlockHeaderType>{below});
    r.coin_node.full_block.happened(below);
    r.coin_node.full_block.happened(tip);
    EXPECT_GT(r.ws->get_work_generation(), generation) << "the generation moves with every message";
    r.hold(tx_of(3));
    r.coin_node.new_tx.happened(btc::coin::Transaction(tx_of(3)));
    EXPECT_EQ(r.sent.size(), 2u);
}

TEST(BtcJobPush, AHeldBodysLateConnectSendsAJobWithoutTheParentsTransactions)
{
    Rig r;
    const auto in_parent = tx_of(1), in_tip = tx_of(2), waiting = tx_of(3);
    for (const auto& tx : {in_parent, in_tip, waiting})
        r.hold(tx);
    const auto parent = Rig::next(r.chain.tip()->block_hash, 120, {in_parent});
    const auto tip = Rig::next(btc::coin::block_hash(parent), 60, {in_tip});
    r.coin_node.new_headers.happened(std::vector<BlockHeaderType>{parent, tip});
    r.coin_node.full_block.happened(tip);       // held: its parent's body is not here
    r.coin_node.full_block.happened(parent);
    r.ws->bump_work_generation();               // the late connect, as main_btc.cpp's hook ends it
    r.jobs->on_late_connect(btc::coin::block_hash(tip));
    const auto prev = hex_of(tip);
    ASSERT_EQ(r.sent.size(), 3u);
    EXPECT_EQ(r.sent[0].prev, prev);
    EXPECT_EQ(r.sent[1].prev, prev);
    EXPECT_LE(r.sent[1].txs, 2u) << "without the tip's";
    EXPECT_EQ(r.sent[2], (Rig::Job{prev, 1})) << "without the parent's either";
}

TEST(BtcJobPush, WhileTheHeadersSyncNoBlockSendsAJob)
{
    Rig r;
    *r.caught_up = false;
    const auto a = Rig::next(r.chain.tip()->block_hash, 120);
    r.coin_node.new_headers.happened(std::vector<BlockHeaderType>{a});
    r.coin_node.full_block.happened(a);
    EXPECT_TRUE(r.sent.empty());
    *r.caught_up = true;                        // an empty headers answer ends the sync
    r.jobs->on_headers();
    EXPECT_EQ(r.sent, (std::vector<Rig::Job>{{hex_of(a), 0}}));
}

// ── main_btc.cpp ────────────────────────────────────────────────────────────

#ifdef BTC_MAIN_SRC
namespace {

// The source without comments and spaces.
std::string squeezed_main()
{
    std::ifstream f(BTC_MAIN_SRC, std::ios::binary);
    std::string line, out;
    while (std::getline(f, line)) {
        if (const auto c = line.find("//"); c != std::string::npos)
            line.erase(c);
        for (char ch : line)
            if (ch != ' ' && ch != '\t' && ch != '\r')
                out += ch;
    }
    return out;
}

std::size_t count_of(const std::string& s, const std::string& what)
{
    std::size_t n = 0;
    for (auto at = s.find(what); at != std::string::npos; at = s.find(what, at + what.size()))
        ++n;
    return n;
}

} // namespace

TEST(BtcJobPushWiring, TheTipIsTheHeaderChainsOnceItsHeadersAreIn)
{
    const std::string src = squeezed_main();
    const auto made = src.find("autojob_push=std::make_shared<core::JobPush>([&header_chain,hdr_caught_up](){"
                               "constautotip=header_chain.tip();"
                               "returntip&&*hdr_caught_up?tip->block_hash:uint256();});");
    ASSERT_NE(made, std::string::npos);
    // The answer that ends the sync without a header.
    const auto empty = src.find("ph.on_empty_headers=[hdr_caught_up,job_push](){", made);
    ASSERT_NE(empty, std::string::npos);
    const auto ends = src.find("};", empty);
    const auto flag = src.find("*hdr_caught_up=true;", empty);
    const auto push = src.find("job_push->on_headers();", empty);
    ASSERT_NE(flag, std::string::npos);
    ASSERT_NE(push, std::string::npos);
    EXPECT_LT(flag, push) << "the flag first";
    EXPECT_LT(push, ends);
}

TEST(BtcJobPushWiring, EveryBestShareHookPushesFirst)
{
    const std::string src = squeezed_main();
    const auto plain = src.find("p2p_node_raw->set_on_best_share_changed(core::push_jobs_then(ioc,job_push,{}));");
    const auto merged = src.find("p2p_node_raw->set_on_best_share_changed(btc::with_nmc_resplit("
                                 "core::push_jobs_then(ioc,job_push,{}),mm_manager.get()));");
    const auto web = src.find("p2p_node_raw->set_on_best_share_changed(btc::with_nmc_resplit("
                              "core::push_jobs_then(ioc,job_push,[mi](){mi->refresh_tip_sensitive_caches();}),"
                              "mm_manager.get()));");
    ASSERT_NE(plain, std::string::npos);
    ASSERT_NE(merged, std::string::npos);
    ASSERT_NE(web, std::string::npos);
    EXPECT_LT(plain, merged);
    EXPECT_LT(merged, web);
    EXPECT_EQ(count_of(src, "p2p_node_raw->set_on_best_share_changed("), 3u) << "no hook without the push";
}

TEST(BtcJobPushWiring, ABlockPushesBehindEverythingItsMessageStarts)
{
    const std::string src = squeezed_main();
    const std::string call = "core::push_jobs_on_new_block(coin_node,work_source,job_push,header_block_hash);";
    const auto push = src.find(call);
    ASSERT_NE(push, std::string::npos);
    EXPECT_EQ(count_of(src, call), 1u);
    for (const char* before : {"header_chain.add_headers(headers);", "utxo_connect_block(block);",
                               "mempool.remove_for_block(block);", "mempool.revalidate_inputs(&utxo_cache);"}) {
        const auto at = src.find(before);
        ASSERT_NE(at, std::string::npos) << before;
        EXPECT_LT(at, push) << before;
    }
    EXPECT_EQ(src.find("mempool.remove_for_block(", push), std::string::npos) << "no later pass takes transactions out";

    // The late connect: the block goes through, the passes and the bump first.
    EXPECT_NE(src.find("if(*pool_late_connect)(*pool_late_connect)(b);"), std::string::npos);
    const auto late = src.find("*pool_late_connect=[");
    ASSERT_NE(late, std::string::npos);
    const auto reval = src.find("mempool.revalidate_inputs(&utxo_cache);", late);
    const auto bump = src.find("work_source->bump_work_generation();", late);
    const auto again = src.find("job_push->on_late_connect(header_block_hash(block));", late);
    ASSERT_NE(again, std::string::npos);
    EXPECT_LT(reval, bump);
    EXPECT_LT(bump, again);
    EXPECT_LT(again, src.find("};", bump));
}

TEST(BtcJobPushWiring, TheServerIsBoundWithCleanJobsAndUnboundBeforeItGoes)
{
    const std::string src = squeezed_main();
    const auto kept = src.find("stratum_server_for_shutdown=std::move(stratum_server);");
    ASSERT_NE(kept, std::string::npos);
    const auto bind = src.find("if(auto*srv=stratum_server_for_shutdown.get())"
                               "job_push->bind([srv](){srv->notify_all(/*force_clean=*/true);});"
                               "core::JobPushGuardjob_push_guard{job_push};", kept);
    ASSERT_NE(bind, std::string::npos);
    // The guard goes before the server: declared after it.
    const auto server = src.find("std::unique_ptr<core::StratumServer>stratum_server_for_shutdown;");
    ASSERT_NE(server, std::string::npos);
    EXPECT_LT(server, bind);
    // ioc runs again after the node's stop, with the server stopped.
    const auto unbind = src.find("job_push->unbind();");
    const auto stop = src.find("!p2p_node->stop_for_teardown(COMPUTE_DEADLINE)");
    ASSERT_NE(unbind, std::string::npos);
    ASSERT_NE(stop, std::string::npos);
    EXPECT_LT(unbind, stop);
}
#endif
