// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The share gate (core/share_gate.hpp) on BCH: the shared lane KATs
// (src/pool/test/share_gate_kat.hpp) through the REAL bch::NodeImpl and
// BCHWorkSource, and pool_entrypoint.hpp's wiring: the gate is set before the
// io_context first runs, and the mint asks it under its own lock.
//
// FOLDED into bch_embedded_block_broadcast_test (its main() calls
// run_share_gate_checks()).

#include "../coin/header_chain.hpp"
#include "../coin/mempool.hpp"
#include "../messages.hpp"
#include "../node.hpp"
#include "../share.hpp"
#include "../stratum/work_source.hpp"

#include <core/address_utils.hpp>
#include <pool/test/share_gate_kat.hpp>

#include <cstdint>
#include <exception>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

struct BchGate {
    using Impl      = bch::NodeImpl;
    using Version   = bch::message_version;
    using Reply     = bch::ShareReplyData;
    using ShareType = bch::ShareType;
    static const char* name() { return "bch"; }
    static uint32_t version() { return bch::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return bch::PoolConfig::P2P_PORT; }
    static ShareType share(const uint256& hash, const uint256& prev)
    {
        ShareType v;
        v = new bch::MergedMiningShare(hash, prev);
        return v;
    }
    static bch::coin::BCHChainParams params()
    {
        auto p = bch::coin::BCHChainParams::mainnet();
        uint256 checkpoint;
        checkpoint.SetHex("00000000000000000002c0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ffee00");
        p.fast_start_checkpoint = bch::coin::BCHChainParams::Checkpoint{100000, checkpoint};
        return p;
    }

    struct Miner {
        bch::coin::BCHChainParams chain_params = params();
        bch::coin::HeaderChain chain{chain_params};
        bch::coin::Mempool pool;
        std::shared_ptr<bch::stratum::BCHWorkSource> ws;
        std::string login = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
        std::vector<unsigned char> payout = core::address_to_script(login);
        int blocks = 0;

        Miner()
        {
            chain.init();
            ws = std::make_shared<bch::stratum::BCHWorkSource>(
                chain, pool, /*is_testnet=*/false, [this](const std::vector<unsigned char>&, uint32_t) {
                    ++blocks;
                    return true;
                });
        }
        void on_mint(std::function<uint256(const core::stratum::JobSnapshot&)> fn)
        {
            ws->set_create_share_fn(
                [fn = std::move(fn)](const std::vector<unsigned char>&, const std::vector<uint8_t>&,
                                     const core::stratum::JobSnapshot& job,
                                     const std::vector<unsigned char>&) { return fn(job); });
        }
        void submit_block(const uint256& prev)
        {
            core::stratum::JobSnapshot j;
            j.has_payout = true;
            j.payout_script = payout;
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

int run_share_gate_checks()
{
    int failures = 0;
    auto report = [&](const pool::share_gate_kat::Report& r, int least) {
        for (const auto& f : r.failures) {
            std::cerr << "  FAIL: share gate: " << f << "\n";
            ++failures;
        }
        if (r.checks < least) {
            std::cerr << "  FAIL: share gate: only " << r.checks << " checks ran\n";
            ++failures;
        }
    };
    try {
        report(pool::share_gate_kat::run<BchGate>(), 90);
        std::ifstream in(BCH_POOL_ENTRYPOINT_SRC);
        const std::string src = pool::share_gate_kat::squeezed(in);
        report(pool::share_gate_kat::check_main(src, src, {
            .dials = "node.start_outbound_connections();",
            .server = "stratum_server=std::make_unique<core::StratumServer>(",
            .gate = "pool::run_share_gate(ioc,node,work_source,[&stratum_server]{returnstratum_server.get();});",
            .run = "ioc.run();",
            .mint_lock = "std::unique_lock<std::shared_mutex>lk(node.tracker_mutex(),std::try_to_lock);",
            .mint_asks = "if(!pool::mint_makes_share(\"BCH-CREATE-SHARE\",job.prev_share_hash,"
                         "node.share_gate_inputs(lk)))returnuint256::ZERO;",
            .mint_makes = "share_hash=bch::create_local_share(",
            .mint_stores = "node.persist_local_share(share_hash)",
            .chain_start_log = "pool::log_chain_start(\"BCH-CREATE-SHARE\",job.prev_share_hash,unverified);",
        }), 10);
        std::ifstream node_in(BCH_NODE_SRC);
        report(pool::share_gate_kat::check_node(pool::share_gate_kat::squeezed(node_in)), 2);
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: share gate: threw: " << e.what() << "\n";
        ++failures;
    }
    std::cout << "share_gate (bch): " << (failures == 0 ? "PASS" : "FAIL") << "\n";
    return failures;
}
