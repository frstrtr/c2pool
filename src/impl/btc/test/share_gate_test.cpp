// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The share gate (core/share_gate.hpp) on BTC: the shared lane KATs
// (src/pool/test/share_gate_kat.hpp) through the REAL btc::NodeImpl and
// BTCWorkSource, and main_btc.cpp's wiring: the gate is set before the
// io_context first runs, and the mint asks it under its own lock.
//
// FOLDED into the EXISTING allowlisted btc_share_test target.

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/messages.hpp>
#include <impl/btc/node.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/stratum/work_source.hpp>

#include <core/address_utils.hpp>
#include <pool/test/share_gate_kat.hpp>

#include <cstdint>
#include <ctime>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

struct BtcGate {
    using Impl      = btc::NodeImpl;
    using Version   = btc::message_version;
    using Reply     = btc::ShareReplyData;
    using ShareType = btc::ShareType;
    static const char* name() { return "btc"; }
    static uint32_t version() { return btc::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return btc::PoolConfig::P2P_PORT; }
    static ShareType share(const uint256& hash, const uint256& prev)
    {
        ShareType v;
        v = new btc::MergedMiningShare(hash, prev);
        return v;
    }

    struct Miner {
        btc::coin::HeaderChain chain{btc::coin::BTCChainParams::regtest()};
        btc::coin::Mempool pool;
        std::shared_ptr<btc::stratum::BTCWorkSource> ws;
        std::string login = "1BitcoinEaterAddressDontSendf59kuE";
        std::vector<unsigned char> payout = core::address_to_script(login);
        int blocks = 0;

        Miner()
        {
            EXPECT_TRUE(chain.init());
            const auto now = static_cast<uint32_t>(std::time(nullptr));
            uint256 prev = chain.tip()->block_hash;
            for (uint32_t i = 0; i < 20; ++i) {   // regtest headers, the last one a minute ago
                btc::coin::BlockHeaderType h;
                h.m_version = 0x20000000;
                h.m_previous_block = prev;
                h.m_merkle_root = uint256::ONE;
                h.m_timestamp = now - 60 - (19 - i) * 600;
                h.m_bits = 0x207fffff;
                h.m_nonce = 0;
                while (!(btc::coin::block_hash(h) <= btc::coin::target_from_bits(h.m_bits)))
                    ++h.m_nonce;
                EXPECT_TRUE(chain.add_header(h));
                prev = btc::coin::block_hash(h);
            }
            ws = std::make_shared<btc::stratum::BTCWorkSource>(
                chain, pool, /*is_testnet=*/false, [this](const std::vector<unsigned char>&, uint32_t) {
                    ++blocks;
                    return true;
                });
        }
        void on_mint(std::function<uint256(const core::stratum::JobSnapshot&)> fn)
        {
            ws->set_create_share_fn(
                [fn = std::move(fn)](const std::vector<unsigned char>&, const std::vector<uint8_t>&,
                                     const core::stratum::JobSnapshot& job, const std::vector<unsigned char>&,
                                     const btc::stratum::BTCWorkSource::MergedScripts&) { return fn(job); });
        }
        void submit_block(const uint256& prev)
        {
            core::stratum::JobSnapshot j;
            j.coinb1 = "01000000";
            j.coinb2 = "00000000";
            j.gbt_prevhash = std::string(64, '0');
            j.nbits = "1e0fffff";
            j.version = 0x20000000u;
            j.share_bits = 0x2100ffffu;      // every hash meets both targets
            j.block_nbits = "2100ffff";
            j.subsidy = 312500000ULL;
            j.prev_share_hash = prev;
            ws->mining_submit(login, "job", "00000000", "00000000", "60000000", "00000000", "rid", {}, &j);
        }
    };
};

} // namespace

TEST(BtcShareGate, NodeAndWorkSource)
{
    const auto r = pool::share_gate_kat::run<BtcGate>();
    EXPECT_GE(r.checks, 90);
    for (const auto& f : r.failures)
        ADD_FAILURE() << f;
}

TEST(BtcShareGate, MainSetsTheGateBeforeTheIoContextRunsAndTheMintAsksIt)
{
    std::ifstream in(BTC_MAIN_SRC);
    const std::string src = pool::share_gate_kat::squeezed(in);
    ASSERT_GT(src.size(), 50'000u);
    std::ifstream mint_in(BTC_MINT_SRC);
    const std::string mint_src = pool::share_gate_kat::squeezed(mint_in);
    const auto r = pool::share_gate_kat::check_main(src, mint_src, {
        .dials = "p2p_node->start_outbound_connections();",
        .server = "stratum_server=std::make_unique<core::StratumServer>(",
        .gate = "if(p2p_node)pool::run_share_gate(ioc,*p2p_node,work_source,"
                "[&stratum_server_for_shutdown]{returnstratum_server_for_shutdown.get();});",
        .run = "ioc.run",
        .mint_lock = "std::unique_lock<std::shared_mutex>lk(node.tracker_mutex(),std::try_to_lock);",
        .mint_asks = "if(!pool::mint_makes_share(\"BTC-CREATE-SHARE\",job.prev_share_hash,"
                     "node.share_gate_inputs(lk)))returndropped(MintDropReason::gate);",
        .mint_makes = "share_hash=btc::create_local_share(",
        .mint_stores = "node.persist_local_share(share_hash)",
        .chain_start_log = "pool::log_chain_start(\"BTC-CREATE-SHARE\",job.prev_share_hash,unverified);",
    });
    for (const auto& f : r.failures)
        ADD_FAILURE() << f;

    std::ifstream node_in(BTC_NODE_SRC);
    for (const auto& f : pool::share_gate_kat::check_node(pool::share_gate_kat::squeezed(node_in)).failures)
        ADD_FAILURE() << f;
}
