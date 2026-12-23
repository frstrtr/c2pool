// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The share gate (core/share_gate.hpp) on bip110: the shared lane KATs
// (src/pool/test/share_gate_kat.hpp) through the REAL bip110::pool::NodeImpl
// and Bip110WorkSource, and the wiring: main_bip110.cpp sets the gate before
// its io_context first runs, with --bip110-sharechain only, and the mint
// (stratum/sharechain_wiring.hpp) asks it under its own lock. Without the
// sharechain the work source serves every job on no share.
//
// FOLDED into the EXISTING allowlisted bip110_peer_info_snapshot_kat target
// (invoked from its main()).

#include "../config_pool.hpp"
#include "../messages.hpp"
#include "../node.hpp"
#include "../share.hpp"
#include "../../coin/header_chain.hpp"
#include "../../params.hpp"
#include "../../stratum/work_source.hpp"

#include <core/address_utils.hpp>
#include <pool/test/share_gate_kat.hpp>

#include <cstdint>
#include <cstdio>
#include <exception>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

struct Bip110Gate {
    using Impl      = bip110::pool::NodeImpl;
    using Version   = bip110::pool::message_version;
    using Reply     = bip110::pool::ShareReplyData;
    using ShareType = bip110::pool::ShareType;
    static const char* name() { return "bip110"; }
    static uint32_t version() { return bip110::pool::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return bip110::pool::PoolConfig::P2P_PORT; }
    static ShareType share(const uint256& hash, const uint256& prev)
    {
        ShareType v;
        v = new bip110::pool::MergedMiningShare(hash, prev);
        return v;
    }

    struct Miner {
        bip110::coin::HeaderChain chain{bip110::coin::BTCChainParams::regtest()};
        std::shared_ptr<bip110::stratum::Bip110WorkSource> ws;
        std::vector<unsigned char> payout;
        std::string login;
        int blocks = 0;
        // The job of submit_block, built once (before any hold), and the
        // nonce that makes it a block.
        core::stratum::JobSnapshot job;
        std::string ntime, nonce;
        bool mint_on = false;

        Miner()
        {
            payout = {0x76, 0xa9, 0x14};
            payout.insert(payout.end(), 20, 0xc3);
            payout.insert(payout.end(), {0x88, 0xac});
            const auto& enc = bip110::REGTEST_ADDR;
            login = core::script_to_address(payout, enc.hrp_bare, enc.p2pkh, enc.p2sh);
            chain.init();
            ws = std::make_shared<bip110::stratum::Bip110WorkSource>(
                chain, /*is_testnet=*/true, [this](const std::vector<unsigned char>&, uint32_t) {
                    ++blocks;
                    return true;
                });
            ws->set_regtest(true);
            ws->set_donation_script(bip110::pool::PoolConfig::get_donation_script(36));

            const auto cbr = ws->build_connection_coinbase(uint256(), "00000001", payout, {});
            job.coinb1 = cbr.coinb1;
            job.coinb2 = cbr.coinb2;
            char t[9];
            std::snprintf(t, sizeof t, "%08x", static_cast<unsigned>(cbr.snapshot.curtime));
            ntime = t;
            for (uint32_t n = 0; n < 256 && blocks == 0; ++n) {   // regtest: every other hash is a block
                char b[9];
                std::snprintf(b, sizeof b, "%08x", static_cast<unsigned>(n));
                nonce = b;
                submit_block(uint256());
            }
            if (blocks != 1)
                throw std::runtime_error("no nonce makes the job a block");
            blocks = 0;
            mint_on = true;
        }
        void on_mint(std::function<uint256(const core::stratum::JobSnapshot&)> fn)
        {
            ws->set_create_share_fn(
                [this, fn = std::move(fn)](const std::vector<unsigned char>&, const std::vector<unsigned char>&,
                                           const core::stratum::JobSnapshot& j,
                                           const std::vector<unsigned char>&) {
                    return mint_on ? fn(j) : uint256();
                });
        }
        void submit_block(const uint256& prev)
        {
            job.prev_share_hash = prev;
            ws->mining_submit(login, "job", "00000001", "00000002", ntime, nonce, "rid", {}, &job);
        }
    };
};

} // namespace

int run_bip110_share_gate_checks()
{
    int failures = 0;
    auto fail = [&failures](const std::string& what) {
        std::cerr << "  FAIL: share gate: " << what << "\n";
        ++failures;
    };
    try {
        const auto r = pool::share_gate_kat::run<Bip110Gate>();
        for (const auto& f : r.failures)
            fail(f);
        if (r.checks < 90)
            fail("only " + std::to_string(r.checks) + " checks ran");

        {   // Without the sharechain: no node, nothing wired, work is served.
            Bip110Gate::Miner m;
            if (!m.ws->authorize_refusal(m.login).empty() || m.ws->get_current_work_template().empty()
                || m.ws->build_connection_coinbase(uint256(), "00000001", m.payout, {}).coinb1.empty())
                fail("bip110: a node without the sharechain does not serve work");
        }

        std::ifstream main_in(BIP110_MAIN_SRC), mint_in(BIP110_SHARECHAIN_WIRING_SRC);
        const auto pins = pool::share_gate_kat::check_main(
            pool::share_gate_kat::squeezed(main_in), pool::share_gate_kat::squeezed(mint_in), {
                .dials = "node_raw->start_outbound_connections();",
                .server = "stratum_server=std::make_unique<core::StratumServer>(",
                .gate = "if(sharechain_node)::pool::run_share_gate(ioc,*sharechain_node,work_source,"
                        "[&stratum_server]{returnstratum_server.get();});",
                .run = "ioc.run();",
                .mint_lock = "std::unique_lock<std::shared_mutex>lk(node_raw->tracker_mutex(),std::try_to_lock);",
                .mint_asks = "if(!::pool::mint_makes_share(\"BIP110-CREATE-SHARE\",job.prev_share_hash,"
                             "node_raw->share_gate_inputs(lk)))returnuint256::ZERO;",
                .mint_makes = "share_hash=bip110::pool::create_local_share(",
                .mint_stores = "node_raw->verify_and_persist_local_share_locked(share_hash)",
                .chain_start_log = "::pool::log_chain_start(\"BIP110-CREATE-SHARE\",job.prev_share_hash,unverified);",
            });
        for (const auto& f : pins.failures)
            fail(f);
        std::ifstream node_in(BIP110_POOL_NODE_SRC);
        for (const auto& f : pool::share_gate_kat::check_node(pool::share_gate_kat::squeezed(node_in), "clean_desired").failures)
            fail(f);
    } catch (const std::exception& e) {
        fail(std::string("threw: ") + e.what());
    }
    std::cout << "share_gate (bip110): " << (failures == 0 ? "PASS" : "FAIL") << "\n";
    return failures;
}
