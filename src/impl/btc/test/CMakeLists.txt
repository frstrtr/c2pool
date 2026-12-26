if (BUILD_TESTING AND GTest_FOUND)
    # btc twin of ltc share_test — uniquely named to avoid the CMP0002 target
    # collision with src/impl/ltc/test (both subdirs build in the same tree).
    # One source per line, sorted: concurrent PRs then edit different lines and stop conflicting (#908).
    add_executable(btc_share_test
        auto_ratchet_origin_test.cpp
        auto_ratchet_sim_test.cpp
        aux_pre36_parent_key_test.cpp
        aux_witness_commitment_test.cpp
        best_share_hash_lock_test.cpp
        bip34_height_push_test.cpp
        block_assembly_test.cpp
        block_body_check_test.cpp
        block_broadcast_connect_test.cpp
        block_broadcast_guard_test.cpp
        broadcast_gate_test.cpp
        broadcast_lock_discipline_test.cpp
        btc_header_chain_checks_test.cpp
        cmpct_bitcoind_vector_test.cpp
        coin_peer_manager_test.cpp
        coin_peer_pool_p2p_test.cpp
        coin_peer_pool_test.cpp
        coin_peer_pool_port_test.cpp
        dashboard_found_block_test.cpp
        dashboard_pplns_current_test.cpp
        dashboard_sharechain_test.cpp
        explorer_api_test.cpp
        explorer_self_addresses_test.cpp
        f10b_version_punish_removal_test.cpp
        f11_donation_invariance_test.cpp
        finder_fee_integer_exact_test.cpp
        found_block_bits_gate_test.cpp
        found_block_ledger_test.cpp
        found_block_verify_test.cpp
        g01_share_format_parity_test.cpp
        g0_share_wire_parity_test.cpp
        genesis_check_test.cpp
        genesis_header_test.cpp
        gentx_coinbase_test.cpp
        gentx_unpack_test.cpp
        header_source_step_test.cpp
        host_port_args_test.cpp
        idle_progress_gate_test.cpp
        ingest_ownership_test.cpp   # inbound share objects and wire bytes follow the sharechain
        share_contents_end_test.cpp # load_share refuses bytes after the share (p2pool LateEnd)
        io_tracker_reads_test.cpp
        stop_for_teardown_test.cpp  # the stop joins the think before main tears down
        won_block_drain_test.cpp    # a won-block relay queued at the stop still runs
        won_block_delivery_test.cpp # the stop waits for the peer's answer to the ping after a won block
        known_txs_cap_test.cpp
        think_slot_test.cpp
        known_txs_retention_test.cpp
        legacy_addrme_self_probe_test.cpp
        listen_port_guard_test.cpp   # #925 (b): addrme only from a bound listener
        deferred_mint_btc_test.cpp   # a share made after the tracker's lock was taken; its wiring
        merged_backend_test.cpp
        merged_commitment_test.cpp
        merged_donation_kat_test.cpp
        merged_payout_hash_memo_test.cpp
        merged_spec_test.cpp
        network_plan_test.cpp   # --offline: btc::plan_network + main_btc / node.cpp wiring
        nmc_aux_block_test.cpp
        nmc_regtest_e2e_test.cpp
        ratchet_entry_test.cpp
        reconstruct_merkle_backstop_test.cpp
        reconstruct_test.cpp
        regtest_sharechain_isolation_test.cpp
        relay_quorum_test.cpp
        remembered_txs_cap_test.cpp
        restart_reorg_supersede_test.cpp
        rpc_conf_test.cpp
        rpc_send_deadline_test.cpp
        seed_bootstrapper_test.cpp
        self_connection_ban_test.cpp
        one_link_per_peer_test.cpp
        serve_from_storage_test.cpp
        own_share_store_test.cpp
        share_gate_test.cpp   # the share gate on the node and work source, main_btc wiring
        share_remove_owns_data_test.cpp
        share_test.cpp
        stale_submit_classifier_test.cpp
        stratum_merkle_branch_test.cpp
        stratum_worker_rtt_test.cpp
        submit_flood_gate_test.cpp
        template_capture_test.cpp
        template_other_txs_test.cpp
        template_parity_test.cpp
        template_parity_window_test.cpp
        template_topology_spend_test.cpp
        tip_reconcile_test.cpp
        witness_commitment_merkle_test.cpp
        won_block_mints_share_test.cpp
        mint_job_payout_test.cpp
        mempool_chain_limits_test.cpp
        mempool_size_bound_test.cpp
        check_transaction_test.cpp
        template_sigops_test.cpp
        coinbase_budget_test.cpp
        v35_address_test.cpp
        v36_job_coinbase_test.cpp   # a job pays the outputs its share's rebuild gives (V35, V36); the V36 mint check
        version_follow_test.cpp
        version_check_drain_test.cpp   # a busy version-message check is parked, drained by the IO phases
        version_check_park_test.cpp
        job_guards_test.cpp
        job_snapshot_header_test.cpp
        job_merkle_check_test.cpp
        job_push_btc_test.cpp   # the job a new block, its body and its late connect push; the wiring
        template_finality_test.cpp
        web_stratum_once_test.cpp
        won_share_dualpath_test.cpp
        segwit_none_value_test.cpp
    )
    target_link_libraries(btc_share_test PRIVATE
        GTest::gtest_main GTest::gtest
        core btc
    )
    # #1131 source-structural KAT: verified.remove(bad) must borrow (owns_data=false),
    # not own — folded into this EXISTING allowlisted target (no new executable).
    target_compile_definitions(btc_share_test PRIVATE
        BTC_NODE_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../node.cpp"   # one_link_per_peer_test.cpp, known_txs_cap_test.cpp
        BTC_SHARE_TRACKER_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../share_tracker.hpp")
    # found_block_bits_gate_test.cpp: its wiring checks read the shipped main_btc.cpp.
    # found_block_ledger_test.cpp: found_blocks_db across a restart, the
    # --import-found-blocks argv pass and the import over a real in-memory
    # btc::coin::HeaderChain (impl/btc/found_block_ledger.hpp), plus a
    # source-structural guard that main_btc.cpp wires them.
    # dashboard_found_block_test.cpp: main_btc.cpp's won-block reporter records
    # the row impl/btc/dashboard_found_block.hpp reads off the block.
    target_compile_definitions(btc_share_test PRIVATE
        BTC_MAIN_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../../../c2pool/main_btc.cpp"
        BTC_MINT_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../deferred_mint_btc.hpp")   # the mint main_btc.cpp wires
    # explorer_api_test.cpp: the methods explorer.py's c2pool client sends, and
    # the shared /api/explorer route that dispatches them.
    target_compile_definitions(btc_share_test PRIVATE
        EXPLORER_PY_SRC="${CMAKE_SOURCE_DIR}/explorer/explorer.py"
        HTTP_SESSION_SRC="${CMAKE_SOURCE_DIR}/src/core/http_session.cpp")
    # best_share_hash_lock_test.cpp: NodeImpl::best_share_hash() reads the
    # tracker under the reader discipline (direct on the compute thread, a
    # shared try-lock elsewhere, the published verified best while busy, the
    # caller's guard when it holds one), driven on a REAL btc::NodeImpl
    # against a compute thread moving the best share (the LTC lane's #2150).
    # btc_stratum: won_block_mints_share_test.cpp (#887) constructs a live
    # BTCWorkSource and drives mining_submit. FOLDED into this EXISTING
    # allowlisted target rather than a new add_executable -- a new one would
    # silently report "Not Run" (see merged PR #868).
    target_link_libraries(btc_share_test PRIVATE c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage btc_coin btc_stratum btclibs pool sharechain ${SECP256K1_LIBRARIES})  # OBJECT-lib SCC direct-naming (#22/#39), btc twin
    # nmc_aux_block_test.cpp: the embedded NMC template + AuxChainEmbedded
    # under the BTC work source (nmc_coin: the out-of-line Transaction ctors).
    target_link_libraries(btc_share_test PRIVATE nmc_coin)

    # legacy_addrme_self_probe_test.cpp (#1716, sibling half of #882): drives the
    # REAL btc::Legacy / btc::Actual addrme handlers over a REAL loopback socket.
    # Needs NodeImpl + protocol_legacy.cpp from the `btc` lib already on this
    # target. FOLDED here, not a new add_executable, which CI would never build
    # and CTest would report "Not Run" (#769).

    include(GoogleTest)
    include_directories(${gtest_SOURCE_DIR}/include ${gtest_SOURCE_DIR})
    gtest_add_tests(btc_share_test "" AUTO)
endif()
