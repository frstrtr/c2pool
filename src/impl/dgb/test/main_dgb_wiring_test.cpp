// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Source guard: main_dgb.cpp binds the live seams (rides dgb_work_source_test).
//
// The unit KATs drive the seams through the same functions main_dgb calls; a
// deleted or reordered call in main_dgb would leave them green. This pins the
// calls themselves, in main_dgb's run_node, and the order the hooks need:
//   - the payout acceptance and DGB's merged_parent_versions;
//   - the stratum best-share cell + the one best-change hook (wire_best_share);
//   - the DOGE wiring (wire_doge_merged_payouts) with the split rule and the
//     cell as the provider's best-share source, BEFORE wire_best_share (the
//     hook marks the DOGE payouts dirty);
//   - the owner's merged scripts for node-fee shares.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>

#ifndef DGB_MAIN_SRC
#error "DGB_MAIN_SRC must be defined by CMake to the path of src/c2pool/main_dgb.cpp"
#endif

namespace {
std::string main_src()
{
    std::ifstream in(DGB_MAIN_SRC);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}
} // namespace

TEST(DgbMainWiring, LiveSeamsAreBound)
{
    const std::string s = main_src();
    ASSERT_FALSE(s.empty()) << DGB_MAIN_SRC;
    const auto at = [&](const std::string& needle) { return s.find(needle); };

    EXPECT_NE(at("work_source->set_payout_acceptance("), std::string::npos);
    EXPECT_NE(at("work_source->set_merged_parent_versions(dgb::merged_parent_versions())"), std::string::npos);
    EXPECT_NE(at("work_source->set_merged_mining_manager(mm_manager.get())"), std::string::npos);
    EXPECT_NE(at("work_source->set_owner_merged_scripts("), std::string::npos);
    EXPECT_NE(at("work_source->set_pplns_inputs_fn("), std::string::npos);
    EXPECT_NE(at("work_source->set_mint_share_fn("), std::string::npos);
    // The share target is sized by the login's local rate (the server's
    // per-address rates), unbound before the server goes.
    const auto rate = at("work_source->set_local_rate_fn(");
    ASSERT_NE(rate, std::string::npos) << "the share target ignores the login's rate";
    EXPECT_NE(s.find("srv->get_local_addr_rates()", rate), std::string::npos);
    const auto unbind = at("if (work_source) work_source->set_local_rate_fn(nullptr);");
    ASSERT_NE(unbind, std::string::npos);
    EXPECT_LT(unbind, s.find("    stratum_server.reset();", unbind));

    const auto doge = at("dgb::coin::wire_doge_merged_payouts(mm_manager.get(), p2p_node, work_source.get(), doge_p2sh_split,");
    const auto best = at("dgb::wire_best_share(p2p_node, stratum_best_share, work_source.get(), ioc,");
    ASSERT_NE(doge, std::string::npos) << "the DOGE payout provider is not registered";
    ASSERT_NE(best, std::string::npos) << "the stratum best share is not bound";
    EXPECT_LT(doge, best) << "the best-change hook is bound before the DOGE wiring";
    EXPECT_NE(s.find("[cell = stratum_best_share]() { return cell->get(); }", doge), std::string::npos)
        << "the provider does not read the best share from the cell";
    EXPECT_NE(s.find("mm->mark_pplns_dirty()", best - 400), std::string::npos)
        << "the best-change hook does not mark the DOGE payouts dirty";
    // Clean jobs on a new tip / best share, stopped before the server goes.
    const auto push = at("dgb::start_job_push_watch(ioc, work_source.get(),");
    ASSERT_NE(push, std::string::npos) << "no job push on a new DGB tip";
    EXPECT_NE(s.find("srv->notify_all(clean)", push), std::string::npos);
    const auto stop = at("if (stop_job_push) stop_job_push();");
    ASSERT_NE(stop, std::string::npos);
    EXPECT_LT(stop, s.find("    stratum_server.reset();", stop)) << "the push watch outlives the server";
    // Nothing else binds the single-slot best-change hook.
    EXPECT_EQ(at("set_on_best_share_changed("), std::string::npos);
}

// The DGB --redistribute split (#2347 re-applied on this mint): the default
// spec, the owner armed, and the job's donation through the producer and mint.
TEST(DgbMainWiring, TheRedistributeSplitIsWired)
{
    std::ifstream f(DGB_MAIN_SRC);
    ASSERT_TRUE(f.good()) << DGB_MAIN_SRC;
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string s = ss.str();
    for (const char* line : {
             "std::string redistribute_spec = \"split\";",
             "if (dgb::spec_names_split(redistribute_spec)) {",
             "work_source->set_split_owner(owner_script);",
             "req.donation          = block.share_donation;",
             "req.give_author_pct   = give_author_pct;",
             "/*donation=*/core::job_share_donation(in.donation, give_author_pct, in.share_version));",
             "dgb::coin::DogeP2shSplit{std::move(owner_doge), std::move(owner_parent)});",
             // No usable owner: the spec's other terms, else pplns (#2347).
             "redistributor_spec = dgb::spec_without_split(redistribute_spec);",
             "if (!redistributor_spec.empty()) {",
             "redistributor->set_hybrid_weights(dgb::parse_redistribute_spec(redistributor_spec));"})
        EXPECT_NE(s.find(line), std::string::npos) << line;
    EXPECT_EQ(s.find("split is not available on DGB yet"), std::string::npos);
}

// The X1 audit (master 8e5b12995: main_dgb.cpp pool hashrate,
// redistribute.hpp refresh_pplns_cache): no dashboard or redistribute
// callback reads the tracker without the read guard.
TEST(DgbMainWiring, TrackerReadsFromCallbacksAreGuarded)
{
    std::ifstream f(DGB_MAIN_SRC);
    ASSERT_TRUE(f.good()) << DGB_MAIN_SRC;
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string s = ss.str();
    EXPECT_EQ(s.find("auto& redist_tracker = p2p_node.tracker();"), std::string::npos);
    const auto fb = s.find("work_source->set_fallback_payout_fn(");
    ASSERT_NE(fb, std::string::npos);
    const std::string body = s.substr(fb, s.find("});", fb) - fb);
    EXPECT_NE(body.find("auto guard = p2p_node.read_tracker();"), std::string::npos);
    // The pick, paid as its own script type, else the donation (as LTC), by
    // the one helper; never a hand-built script.
    EXPECT_NE(body.find("return dgb::redistribute_payout_script(*redistributor, *guard, best);"),
              std::string::npos);
    EXPECT_EQ(body.find("0x88"), std::string::npos) << "a hand-built script in the closure";
    EXPECT_EQ(s.find("set_fallback_refusal_fn"), std::string::npos);
    EXPECT_NE(s.find("\" pays only the donation: its fee terms need a usable --node-owner-address"), std::string::npos);
    EXPECT_NE(s.find("dgb::donation_pick_for(dgb::DGB_BASE_VERSION)"), std::string::npos);
    const auto hr = s.find("mi->set_pool_hashrate_fn(");
    ASSERT_NE(hr, std::string::npos);
    EXPECT_EQ(s.substr(hr, s.find("});", hr) - hr).find("p2p_node.tracker()"), std::string::npos);
}

// The header chain's rules per network: dgb_header_policy (its values are
// pinned in HeaderChainValidate.TheNetworkPolicies), the mainnet checkpoint
// before the ingest is wired, the network's Odo interval.
TEST(DgbMainWiring, TheHeaderChainRulesAreBound)
{
    const std::string s = main_src();
    ASSERT_FALSE(s.empty()) << DGB_MAIN_SRC;
    const auto net = s.find("const c2pool::dgb::DgbNetwork dgb_net = regtest ? c2pool::dgb::DgbNetwork::REGTEST");
    ASSERT_NE(net, std::string::npos);
    EXPECT_NE(s.find(": testnet ? c2pool::dgb::DgbNetwork::TESTNET", net), std::string::npos);
    const auto policy = s.find("header_chain.set_policy(c2pool::dgb::dgb_header_policy(dgb_net));");
    const auto seed = s.find(
        "dgb_net == c2pool::dgb::DgbNetwork::MAINNET && !c2pool::dgb::seed_mainnet_checkpoint(header_chain)");
    const auto odo = s.find("header_opts.odo_interval = c2pool::dgb::dgb_odo_interval(dgb_net);");
    const auto ingest = s.find("c2pool::dgb::wire_header_ingest(coin_iface, header_chain, header_opts)");
    ASSERT_NE(policy, std::string::npos) << "the header chain runs the default policy";
    ASSERT_NE(seed, std::string::npos) << "the mainnet chain starts at genesis";
    ASSERT_NE(odo, std::string::npos);
    ASSERT_NE(ingest, std::string::npos);
    EXPECT_LT(net, policy);
    EXPECT_LT(policy, seed);
    EXPECT_LT(seed, ingest) << "headers ingested before the checkpoint is seeded";
    EXPECT_LT(odo, ingest);
    const auto clock = s.find("header_chain.set_clock(");
    ASSERT_NE(clock, std::string::npos) << "time-too-new unchecked";
    EXPECT_LT(clock, ingest);
    EXPECT_EQ(s.find("header_chain.set_policy(", policy + 1), std::string::npos) << "a second policy";
    EXPECT_EQ(s.find("policy.all_algos_from_height"), std::string::npos);
}

// One stratum listener: run_node's own core::StratumServer on stratum_port;
// the web server's built-in one is off (set_stratum_port(0)), else its
// second bind on the same port fails.
TEST(DgbMainWiring, StratumIsBoundOnce)
{
    const std::string s = main_src();
    ASSERT_FALSE(s.empty()) << DGB_MAIN_SRC;
    EXPECT_NE(s.find("stratum_server = std::make_unique<core::StratumServer>("), std::string::npos);
    EXPECT_NE(s.find("web_server->set_stratum_port(0);"), std::string::npos) << "the web server starts a second stratum";
    EXPECT_EQ(s.find("web_server->set_stratum_port(stratum_port)"), std::string::npos);
    EXPECT_NE(s.find("mi->set_worker_port(stratum_port);"), std::string::npos) << "the dashboard's worker port";
}

// The mint records each share's block body (the job's transactions) for the
// won-block rebuild, keyed by the share hash; the GBT poller replaces the
// in-thread GBT seam.
TEST(DgbMainWiring, TheMintRecordsTheShareBodyAndTheGbtPollerIsBound)
{
    std::ifstream f(DGB_MAIN_SRC);
    ASSERT_TRUE(f.good()) << DGB_MAIN_SRC;
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string s = ss.str();
    const auto cap = s.find("template_capture.capture(share_hash, std::move(txs));");
    ASSERT_NE(cap, std::string::npos);
    EXPECT_NE(s.find("in.won_block && in.tx_data"), std::string::npos) << "a body recorded for a share that is no block";
    EXPECT_LT(cap, s.find("lk.unlock();", s.find("share_hash = dgb::mint_local_share_at_frozen_version(")))
        << "the body is recorded after the tracker lock is released";
    for (const char* line : {"template_capture.capture(share_hash, std::move(txs));",
                             "work_source->set_gbt_poller_bound(true);",
                             "ws->publish_gbt(tip);",
                             "if (gbt_poller) gbt_poller->stop();",
                             "req.segwit_data       = dgb::coin::segwit_data_of(block.txs());",
                             "req.share_difficulty  = block.share_difficulty;",
                             "r[\"gbt_cross_check\"] = g;",
                             "g[\"height_mismatches\"] = x.height_mismatches;"})
        EXPECT_NE(s.find(line), std::string::npos) << line;
    EXPECT_EQ(s.find("work_source->set_gbt_tip_fn("), std::string::npos) << "the IO thread still asks digibyted";
}

// The coin peer pool: built with a --coin-daemon pin or --coin-p2p-discover;
// the pin protected in the peer set; the peer set filled unless pins-only,
// digibyted's getpeerinfo asked once (never on the io thread); the dashboard
// reads the pool; the pool stops before the stratum server goes.
TEST(DgbMainWiring, TheCoinPeerPoolIsWired)
{
    const std::string s = main_src();
    ASSERT_FALSE(s.empty()) << DGB_MAIN_SRC;
    for (const char* line : {
             "if (coin_p2p_discover || (!coin_daemon.empty() && !coin_pool_pins_only)) {",
             "dgb::coin::coin_pool_pins_only(coin_p2p_exclusive || offline, regtest, coin_p2p_discover);",
             "if (!coin_daemon.empty() || coin_p2p_discover) {",
             "coin_p2p = std::make_unique<dgb::coin::CoinPool<dgb::Config>>(std::move(w));",
             "coin_peer_mgr->set_local_node(target);   // protected: never penalised",
             "w.pins.push_back(target);",
             "w.pin_to_resolve = target;",
             "w.pins_only = coin_pool_pins_only;",
             "w.manager = coin_peer_mgr.get();",
             "r[\"dgb_peers\"]  = coin_p2p ? coin_p2p->live_count() : 0;",
             "coin_p2p ? coin_p2p->rows() : std::vector<btc::coin::CoinPeerRow>{}, {});",
             // /api/coin_peers in-use sets: the pin as resolved too (the
             // manager's protected local nodes).
             "mi->set_coin_peers_in_use_fn([&coin_p2p, &coin_peer_mgr, pin = coin_daemon]() {\n"
             "            return dgb::coin::coin_peers_in_use(\n"
             "                coin_p2p ? coin_p2p->rows() : std::vector<btc::coin::CoinPeerRow>{},\n"
             "                coin_peer_mgr.get(), pin);",
             "else if (std::strcmp(argv[i], \"--coin-p2p-exclusive\") == 0) coin_p2p_exclusive = true;",
             "rc.get_string(\"coin_p2p.exclusive\").value_or(\"\") == \"true\") coin_p2p_exclusive = true;"})
        EXPECT_NE(s.find(line), std::string::npos) << line;
    // The manager is built after digibyted's RPC (its getpeerinfo), before
    // the pool.
    const auto rpc = s.find("std::unique_ptr<dgb::coin::NodeRPC> rpc;");
    const auto mgr = s.find("std::unique_ptr<dgb::coin::DgbCoinPeerManager> coin_peer_mgr;");
    const auto pool = s.find("coin_p2p = std::make_unique<dgb::coin::CoinPool<dgb::Config>>(std::move(w));");
    ASSERT_NE(rpc, std::string::npos);
    ASSERT_NE(mgr, std::string::npos);
    EXPECT_LT(rpc, mgr);
    EXPECT_LT(mgr, pool);
    // getpeerinfo: once, its answer kept.
    const auto gpi = s.find("coin_peer_mgr->set_getpeerinfo_fn([&rpc, coin_port, coind_peers]() {");
    ASSERT_NE(gpi, std::string::npos);
    const std::string body = s.substr(gpi, s.find("});", gpi) - gpi);
    EXPECT_NE(body.find("if (*coind_peers)\n                    return **coind_peers;"), std::string::npos);
    EXPECT_NE(body.find("*coind_peers = out;"), std::string::npos);
    EXPECT_NE(body.find("if (p.value(\"inbound\", false))"), std::string::npos);
    EXPECT_LT(body.find("if (*coind_peers)"), body.find("rpc->getpeerinfo()"));
    // Teardown: stopped once the run loop is over, before the stratum server
    // goes (the HTTP functions read an empty pool from then on).
    const auto run = s.find("    ioc.run();");
    const auto stop = s.find("if (coin_p2p) coin_p2p->stop();", run);
    ASSERT_NE(run, std::string::npos);
    ASSERT_NE(stop, std::string::npos);
    EXPECT_LT(stop, s.find("    stratum_server.reset();\n", run));
    // Gone: the single-driver arms.
    for (const char* old : {"dial_standalone_peer", "stop_coin_header_driver", "coin_getheaders_timer",
                            "standalone_driver_keepalive", "header_opts.request_headers"})
        EXPECT_EQ(s.find(old), std::string::npos) << old;
    // Regtest needs block 0 to place block 1: refused in main(), before
    // run_node starts anything.
    const auto genesis_check = s.find(
        "if (want_run && regtest && coin_genesis.IsNull() && (!coin_daemon.empty() || coin_p2p_discover)) {");
    ASSERT_NE(genesis_check, std::string::npos);
    EXPECT_LT(genesis_check, s.find("    if (want_run)\n        return run_node("));
    EXPECT_GT(genesis_check, s.find("int run_node("));
}

// A coin peer misbehaving on headers: the ingest's state and callback bound;
// the coin peer pool drops it off the peer's own handler (posted), reports it
// disconnected, then penalises it in the peer set; a pin is kept; each
// pooled peer has its own score (the sender of the headers read), and a slot
// that leaves the pool takes its score with it.
TEST(DgbMainWiring, AMisbehavingCoinPeerIsDropped)
{
    const std::string s = main_src();
    ASSERT_FALSE(s.empty()) << DGB_MAIN_SRC;
    const auto state = s.find("header_opts.state = header_state;");
    const auto cb = s.find("header_opts.on_misbehaving = [coin_peer_misbehaving, header_state]");
    const auto ingest = s.find("c2pool::dgb::wire_header_ingest(coin_iface, header_chain, header_opts)");
    ASSERT_NE(state, std::string::npos);
    ASSERT_NE(cb, std::string::npos);
    EXPECT_LT(state, ingest);
    EXPECT_LT(cb, ingest);
    const auto set = s.find("*coin_peer_misbehaving = [&ioc, &coin_p2p, &coin_peer_mgr, header_state]");
    ASSERT_NE(set, std::string::npos) << "the coin peer pool keeps a misbehaving peer";
    const std::string body = s.substr(set, s.find("};", s.find("});", set)) - set);
    for (const char* line : {"boost::asio::post(ioc,", "coin_p2p->current_peer()",
                             "coin_p2p->drop_peer(peer, \"misbehaving on headers\");",
                             "coin_peer_mgr->notify_misbehaving(peer);",
                             "if (coin_p2p->is_pin(peer) || (coin_peer_mgr && coin_peer_mgr->is_protected(peer))) {",
                             "header_state->forget(peer);   // kept: its headers are read again"})
        EXPECT_NE(body.find(line), std::string::npos) << line;
    EXPECT_LT(body.find("coin_p2p->drop_peer(peer"), body.find("coin_peer_mgr->notify_misbehaving(peer);"))
        << "the disconnect's backoff would replace the day-long one";
    // The sender is read before the post (inside the ingest's delivery).
    EXPECT_LT(body.find("coin_p2p->current_peer()"), body.find("boost::asio::post(ioc,"));
    // Each pooled peer's own score.
    const auto peer = s.find("header_opts.peer = [&coin_p2p]() -> std::string {");
    ASSERT_NE(peer, std::string::npos);
    EXPECT_LT(peer, ingest);
    EXPECT_NE(s.find("return coin_p2p ? coin_p2p->current_peer() : std::string();", peer), std::string::npos);
    EXPECT_NE(s.find("w.on_peer_gone = [header_state](const std::string& key) { header_state->forget(key); };"),
              std::string::npos);
    EXPECT_EQ(s.find("header_opts.connection_generation"), std::string::npos)
        << "one score for every pooled peer";
}

// The dashboard's live node (embedded_coin.live_status(), read by
// /api/node_topology and /api/spv_progress on the HTTP thread): set where the
// coin peer pool starts, from the pool's snapshots: live is the coin side's
// handshake, height the header tip, synced the caught-up flag. Without a
// pool (--offline) nothing is set: "no live node".
TEST(DgbMainWiring, TheLiveNodeIsTheCoinPeerPools)
{
    const std::string s = main_src();
    ASSERT_FALSE(s.empty()) << DGB_MAIN_SRC;
    const auto start = s.find("        coin_p2p->start();\n");
    const auto probe = s.find(
        "        embedded_coin.set_live_node_probe([&coin_p2p]() { return coin_p2p && coin_p2p->is_handshake_complete(); });");
    const auto readings = s.find("        embedded_coin.set_live_node_readings(\n");
    ASSERT_NE(start, std::string::npos);
    ASSERT_NE(probe, std::string::npos);
    ASSERT_NE(readings, std::string::npos);
    // Inside the pool's block: after it starts, before the block closes.
    EXPECT_LT(start, probe);
    EXPECT_LT(probe, readings);
    EXPECT_LT(readings, s.find("\n    }\n", start)) << "set only where the pool exists";
    EXPECT_EQ(s.find("set_live_node_probe("), s.rfind("set_live_node_probe(")) << "set once";
    const std::string body = s.substr(readings, s.find("});", readings) + 3 - readings);
    EXPECT_NE(body.find("return coin_p2p->tip_height();"), std::string::npos);
    EXPECT_NE(body.find("[&coin_p2p]() { return coin_p2p && coin_p2p->caught_up(); });"), std::string::npos);
    EXPECT_EQ(body.find("header_chain"), std::string::npos) << "never the chain from the HTTP thread";
    // Both dashboard rows read it.
    EXPECT_NE(s.find("mi->set_spv_progress_fn([&embedded_coin, &coin_p2p]() {"), std::string::npos);
    EXPECT_NE(s.find("mi->set_node_topology_fn([&embedded_coin, &coin_node, &coin_p2p,"), std::string::npos);
    size_t reads = 0;
    for (auto at = s.find("embedded_coin.live_status();"); at != std::string::npos;
         at = s.find("embedded_coin.live_status();", at + 1))
        ++reads;
    EXPECT_EQ(reads, 2u);
}

// The sharechain window marks the stratum workers' shares as this node's: the
// worker list is read before the tracker lock (the two locks never nest), each
// login is read with the running network's acceptance, and a share's miner is
// written by the same label the addresses are.
TEST(DgbMainWiring, TheWindowMarksTheStratumWorkersAsThisNodes)
{
    const std::string s = main_src();
    ASSERT_FALSE(s.empty()) << DGB_MAIN_SRC;
    const auto fn = s.find("mi->set_sharechain_window_fn([&p2p_node, mi, own = dgb::address_acceptance(testnet, regtest)]()");
    ASSERT_NE(fn, std::string::npos);
    const auto end = s.find("            return result;\n        });", fn);
    ASSERT_NE(end, std::string::npos);
    const std::string body = s.substr(fn, end - fn);

    const auto workers = body.find("for (const auto& [session, worker] : mi->get_stratum_workers())");
    const auto guard = body.find("auto guard = p2p_node.read_tracker();");
    ASSERT_NE(workers, std::string::npos) << "the window does not read the stratum workers";
    ASSERT_NE(guard, std::string::npos);
    EXPECT_LT(workers, guard) << "the worker list is read under the tracker lock";
    EXPECT_NE(body.find("worker_addresses.push_back(worker.username);"), std::string::npos);
    EXPECT_NE(body.find("dgb::explorer::write_self_addresses(result, mi ? mi->get_payout_address() : std::string{},\n"
                        "                                                worker_addresses, own);"),
              std::string::npos)
        << "the window does not write the workers' addresses";
    EXPECT_EQ(body.find("result[\"my_address\"]"), std::string::npos) << "my_address written past the helper";
    EXPECT_NE(body.find("s[\"m\"] = dgb::explorer::miner_label(script);"), std::string::npos);
}
