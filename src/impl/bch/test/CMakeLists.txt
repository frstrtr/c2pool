# c2pool-bch coin-module tests (V36). Built when -DCOIN_BCH=ON AND BUILD_TESTING.
# Harness: plain int main() with assert/iostream (CTest treats exit 0 as PASS) —
# matches the existing ABLA seam tests; no GTest dependency.
#
# Link set mirrors src/impl/ltc/test (OBJECT-lib SCC direct-naming, #22/#39):
# `core` is a monolithic OBJECT lib whose objects (stratum_server/web_server)
# reference pool/payout/hashrate/storage symbols, so every consumer must name the
# whole SCC directly. We deliberately link NO coin lib (no bch/ltc/btc) — the ABLA
# tests are header-only over coin/*.hpp + <core/*> (uint256/leveldb/log), so the
# per-coin isolation invariant stays clean.
if(BUILD_TESTING)
    set(BCH_ABLA_TESTS
        abla_floor_invariant_test
        abla_block_feed_test
        abla_block_feed_gap_test
        header_sync_test          # M5: headers-first IBD continuation policy (pure)
        header_sync_progress_test # M5: sync-to-peer-tip convergence + steady-state-follow soak (pure)
        block_download_test       # M5: windowed headers-first block download (pure)
        genesis_conformance_test  # M5: genesis-hash pin vs BCHN v29.0.0 chainparams (pure)
        abla_growth_soak_test     # M5: dynamic ABLA budget-GROWTH proof above 32 MB floor (pure)
        coinbase_kat_segwit_predicate_test # KAT: DGB<->BCH coinbase pairing -- gated-segwit-OFF predicate pin (pure)
        asert_kat_test            # M5: ASERT DAA known-answer vs BCHN @89a591f gold properties + mainnet anchor (pure)
        muldiv_kat_test           # ABLA: 128-bit muldiv native(__int128)==portable(boost uint128) equivalence -- MSVC-portability guard (pure)
        g1_oracle_byte_parity_test # G1: oracle byte-parity vs p2pool-merged-v36 bitcoincash[_testnet].py (pure)
        g1_share_serialization_parity_test # G1: share-serialization byte-parity vs jtoomim oracle wire (pure)
        g0_canonical_pin_test      # G0: canonical-pin vs p2poolBCH @6603b79 baseline + v35->v36 transition rule (pure)
        g2_ratchet_gate_kat_test   # G2: 60%-by-WORK version-switch accept gate + mint-cannot-outrun-accept (pure)
        version_switch_floor_kat_test # G2: version-switch accept gate floors the 60% threshold like oracle sum*60//100 -- a==floor(0.6T) admitted, one below rejected (pure over version_switch_gate.hpp)
        coinbase_author_kat_test  # KAT G2: v36 coinbase output-assembly byte-parity vs p2pool-merged-v36 oracle (pure)
        donation_flip_kat_test    # KAT G2-C3: donation P2PK<->P2SH byte-correctness across the v35<->v36 flip (pure)
        cashaddr_kat_test         # M4: CashAddr codec KAT -- encode/decode roundtrip + PolyMod/version-byte parity vs BCHN vectors, prefix/checksum rejection (pure)
        share_tx_refs_kat_test    # #905: bch::new_tx_hashes accessor -- send-side flat-probe regression pin (v17/v33 nested, v34+ none) (pure)
        idle_watchdog_kat_test    # compact-relay: progress-gated block-download stall watchdog -- at-tip anti-churn + IBD stall-drop predicate (pure)
        seed_tier_kat_test        # Option-A discovery ladder: build_ladder tier-3 ordering/dedup + should_run_ladder explicit-peer-bypass gate + CandidateWalk tail-walk/wrap + EmergencyReArm backoff/re-entry/recovery (pure)
        sharechain_bootstrap_test # sharechain bootstrap: seed_sharechain_bootstrap resolver+builder -- empty-before regression witness + explicit-pin/public-default/regtest-isolated modes + reward-safe identity-constant pins (pure)
        graph_db_shutdown_persist_test # B-STATS.944: graph_db stat-log save-on-clean-shutdown -- Saved N == Loaded N across a graceful stop (site 3/3) (pure over core web_server)
        known_txs_evict_wiring_test # B-BCH.EVICT: clean_tracker() live-pass known_txs cap-enforcement wiring gate (wired bounded / unwired grows-past-cap perturbation) (pure over core::evict_known_txs_to_cap)
        seed_tier_recovery_gate_test # IMPLEMENTED!=PROVEN: drives live resolve_candidates() ladder recovery over a real io_context -- DNS->fixed->http-peer, each tier a SOURCE + each failure a NEGATIVE CONTROL (loopback DNS + in-proc HTTP stub + closed port; network-free)
        found_block_verify_test    # #995 BCH arm: found-block confirm/orphan verdict logic (resolve_status confirmed/orphaned/pending branches) feeding MiningInterface::set_block_verify_fn (pure over coin/block_confirm.hpp)
        dashboard_pplns_current_test # BCH pool-wide "Current Payouts" read-model KAT -- populated window -> non-empty/address-keyed/value-conserving split + honest-empty guards (pure over bch::dashboard::pplns_payouts_current)
        coin_peer_manager_kat_test # BCH FIX-2: BchCoinPeerManager socket-free KATs -- LAN-default regression witness (192.168.86.110 rejected non-routable), valid_ports gate, /16 Sybil cap (bank-before-gate), get_peers_to_connect budget/diversity/exclusion, #940 dial-fail-vs-drop scoring, emergency re-arm 2.1-2.4, JSON persistence round-trip, discovery_enabled gate (pure over coin/coin_peer_manager.hpp + core::CoinAddrMan)
    )
    foreach(t IN LISTS BCH_ABLA_TESTS)
        add_executable(bch_${t} ${t}.cpp)
        target_include_directories(bch_${t} PRIVATE ${CMAKE_SOURCE_DIR}/src)
        target_link_libraries(bch_${t} PRIVATE
            core pool sharechain
            c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
            btclibs)
        add_test(NAME bch_${t} COMMAND bch_${t})
    endforeach()
    # Seed lists per network (seed_tier_kat_test section 6): the pin reads
    # the daemon's two seed callers.
    target_compile_definitions(bch_seed_tier_kat_test PRIVATE
        BCH_EMBEDDED_DAEMON_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/coin/embedded_daemon.hpp")
    # Cold-start catch-up KAT (backfill gates / cap / bucket, tip-follow lane,
    # best-chain-only fold, reorg rewind + record fallback) rides the allowlisted
    # bch_abla_block_feed_gap_test; its main() calls run_abla_catchup_kat_checks().
    target_sources(bch_abla_block_feed_gap_test PRIVATE abla_catchup_kat_test.cpp)
    # #906 (add-only, unwired): the v37 version-switch predicate rejects an
    # empty window, the share-version dispatch, and pins that check_share and
    # every production source under src/ still use only the v36 predicate. Rides
    # the allowlisted bch_version_switch_floor_kat_test; main() calls
    # run_v37_empty_window_checks().
    target_sources(bch_version_switch_floor_kat_test PRIVATE v37_empty_window_kat_test.cpp)
    target_compile_definitions(bch_version_switch_floor_kat_test PRIVATE
        BCH_SHARE_CHECK_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/share_check.hpp"
        BCH_REPO_SRC_DIR="${CMAKE_SOURCE_DIR}/src")
    # The sharechain window's my_addresses (payout + stratum workers, written
    # as the window writes a share's miner) rides the allowlisted
    # bch_cashaddr_kat_test, after its main() registers the CashAddr encoder;
    # main() calls run_window_self_addresses_checks().
    target_sources(bch_cashaddr_kat_test PRIVATE window_self_addresses_kat_test.cpp)
    # #965: the --stratum/--http/--peer/--sharechain-addnode and coin_p2p.connect
    # HOST:PORT splits (host_port_args.hpp) ride the allowlisted
    # bch_sharechain_bootstrap_test; its main() calls run_host_port_args_checks().
    target_sources(bch_sharechain_bootstrap_test PRIVATE host_port_args_kat_test.cpp)
    target_compile_definitions(bch_cashaddr_kat_test PRIVATE
        BCH_POOL_ENTRYPOINT_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/pool_entrypoint.hpp")
    # Header rules on the mainnet anchored root (real 955701 header accepted,
    # PoW / genesis-child / MTP / future-time rejections): rides the allowlisted
    # bch_asert_kat_test; its main() calls run_seed_time_asert_checks().
    target_sources(bch_asert_kat_test PRIVATE seed_time_asert_kat_test.cpp)
    # Header rules on the anchored root + the stored-chain check (store kept
    # only when it is this chain's; otherwise moved aside as .bad-<time>).
    target_sources(bch_asert_kat_test PRIVATE header_store_kat_test.cpp)
    # Header target range, per-header work and stored-chain re-verification
    # (genesis-rooted mainnet and regtest params).
    target_sources(bch_asert_kat_test PRIVATE header_work_kat_test.cpp)
    # A share's block is broadcast only when the network can accept it after
    # its parent (found_block_sink.hpp).
    target_sources(bch_asert_kat_test PRIVATE found_block_sink_kat_test.cpp)
    # A chain of headers with too little work is not stored
    # (core/coin/header_work_floor.hpp), and the time rules hold on a branch.
    target_sources(bch_asert_kat_test PRIVATE header_floor_kat_test.cpp)
    # The sharechain explorer / share page / stats views (bch::dashboard,
    # dashboard_sharechain.hpp): checks run from the pplns test's main, so the
    # target CI already builds and runs covers them.
    target_sources(bch_dashboard_pplns_current_test PRIVATE dashboard_sharechain_test.cpp)
    # The dashboard start on a bound port keeps the WebServer the node and work
    # source hooks hold (bch::start_dashboard), plus a source check of
    # pool_entrypoint.hpp: same executable, same CI coverage.
    target_sources(bch_dashboard_pplns_current_test PRIVATE dashboard_start_test.cpp)
    target_compile_definitions(bch_dashboard_pplns_current_test PRIVATE
        BCH_POOL_ENTRYPOINT_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../pool_entrypoint.hpp")

    # #1131 source-structural KAT (BCH-lane mirror of dash/btc/ltc): the think-P1
    # bad-share removal must borrow from `verified` (owns_data=false) so only the
    # owning `chain` destroys the share. Its own executable (BCH tree is plain
    # main()+CHECK, no GTest to fold into); needs the share_tracker.hpp path.
    add_executable(bch_share_remove_owns_data_test share_remove_owns_data_test.cpp)
    target_include_directories(bch_share_remove_owns_data_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_definitions(bch_share_remove_owns_data_test PRIVATE
        BCH_SHARE_TRACKER_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../share_tracker.hpp")
    add_test(NAME bch_share_remove_owns_data_test COMMAND bch_share_remove_owns_data_test)

    # BIP34 height-push KAT: build_bip34_height_push == BCHN `CScript() << h`
    # (OP_0 / OP_1..OP_16 / minimal push) for 0,1,16,17,0x7f,0x80,21M + the
    # validator's OP_n acceptance and non-canonical rejection. Reads
    # work_source.cpp to pin that stratum calls the one consensus encoder.
    add_executable(bch_bip34_height_push_kat_test bip34_height_push_kat_test.cpp)
    target_include_directories(bch_bip34_height_push_kat_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_definitions(bch_bip34_height_push_kat_test PRIVATE
        BCH_WORK_SOURCE_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../stratum/work_source.cpp")
    add_test(NAME bch_bip34_height_push_kat_test COMMAND bch_bip34_height_push_kat_test)

    # Restart-reorg SupersedeHint behavioral KAT (BCH-lane mirror of the
    # dash/btc/dgb/ltc KATs): drives the REAL bch::ShareTracker accounting —
    # warm full-CL incumbent vs higher-work sub-CL challenger -> the hint
    # activates and names the challenger; lower/equal-work + own-chain-extension
    # + healthy-single-head stay inactive; challenger-first scheduling prevents
    # starvation. Plain main()+CHECK (BCH tree has no GTest); links the ABLA set
    # since bch::ShareTracker/MergedMiningShare are header-only over coin/*.hpp.
    # Standalone add_executable + add_test (the #1131 precedent). Also listed in
    # build.yml's bch --target set so CI compiles+runs it (unregistered = fake green).
    add_executable(bch_restart_reorg_supersede_test restart_reorg_supersede_test.cpp)
    target_include_directories(bch_restart_reorg_supersede_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_restart_reorg_supersede_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_restart_reorg_supersede_test COMMAND bch_restart_reorg_supersede_test)

    # block_connector_test exercises the full-block -> mempool reconciliation
    # path, so it constructs MutableTransaction objects whose ctors are out-of-line
    # in coin/transaction.cpp. Add that single TU to this test only; the link set
    # and header-only-over-coin/*.hpp isolation posture are otherwise identical
    # (still no impl_bch coin lib -> per-coin isolation stays clean).
    add_executable(bch_block_connector_test
        block_connector_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_block_connector_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_block_connector_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_block_connector_test COMMAND bch_block_connector_test)

    # block_ordering_test: BIP130 ordering edge cases (slice 2) over the same
    # connector seam; same link set + transaction.cpp TU as block_connector_test.
    add_executable(bch_block_ordering_test
        block_ordering_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_block_ordering_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_block_ordering_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_block_ordering_test COMMAND bch_block_ordering_test)

    # coinbase_kat_bytevector_test: DGB<->BCH coinbase pairing slice 2 -- the
    # byte-vector half. Serializes a full BCH coinbase via coin/transaction.hpp
    # and pins it against p2poolBCH util/pack ground-truth, so it constructs a
    # MutableTransaction (out-of-line ctor) -> add that one TU, same link set as
    # block_connector_test. (Slice 1 = coinbase_kat_segwit_predicate_test, pure.)
    add_executable(bch_coinbase_kat_bytevector_test
        coinbase_kat_bytevector_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_coinbase_kat_bytevector_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_coinbase_kat_bytevector_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_coinbase_kat_bytevector_test COMMAND bch_coinbase_kat_bytevector_test)

    # cashtokens_transparency_test: M5 conform pass -- pins the CHIP-2022-02
    # CashTokens "transparent carry" invariant (M1 s4). Builds a token-prefixed
    # (0xef) TxOut, proves the SHA256d serializer treats the prefix as opaque
    # locking bytecode: lossless serialize/deserialize round-trip, verbatim byte
    # survival, and binding into the tx_id pre-image. Same MutableTransaction TU
    # + link set as the byte-vector KAT.
    add_executable(bch_cashtokens_transparency_test
        cashtokens_transparency_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_cashtokens_transparency_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_cashtokens_transparency_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_cashtokens_transparency_test COMMAND bch_cashtokens_transparency_test)

    # utxo_connect_test: M5 (a) -- the now-live UTXO-connect leg. connect_block()
    # applies a best-chain block to a wired UTXO view, then revalidate_inputs()
    # (Phase 4) sweeps mempool txs whose inputs the connect left unspendable
    # (double-spend rejection). Same link set + transaction.cpp TU as the other
    # connector tests; still no impl_bch coin lib -> per-coin isolation holds.
    add_executable(bch_utxo_connect_test
        utxo_connect_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_utxo_connect_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_utxo_connect_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_utxo_connect_test COMMAND bch_utxo_connect_test)

    # reorg_connect_test: M5 reorg/disconnect leg -- retained BlockUndo + a
    # best-chain branch switch. Disconnects the orphaned branch (restore spent
    # inputs, remove created outputs, return its txs to the mempool) and re-applies
    # the new branch from the remembered-block ring. Same link set as the other
    # connector tests; no impl_bch coin lib -> per-coin isolation holds.
    add_executable(bch_reorg_connect_test
        reorg_connect_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_reorg_connect_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_reorg_connect_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_reorg_connect_test COMMAND bch_reorg_connect_test)

    # reorg_rerequest_test: M5 reorg recovery leg -- the COMPLEMENT of
    # reorg_connect_test. When the new branch's intermediate blocks are NOT
    # in the remembered ring (headers-first race, or a reorg deeper than the
    # ring retains), the connector hands the missing new-branch hashes to a
    # set_block_requester() sink (wired to BlockDownloadWindow::enqueue) so
    # they are re-getdata'd and the reorg completes on re-delivery, instead
    # of stranding the UTXO at the fork. Same link set + transaction.cpp TU;
    # no impl_bch coin lib -> per-coin isolation holds.
    add_executable(bch_reorg_rerequest_test
        reorg_rerequest_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_reorg_rerequest_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_reorg_rerequest_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_reorg_rerequest_test COMMAND bch_reorg_rerequest_test)

    # compact_block_connector_test: M5 (b) -- BIP152 compact-block depth on the
    # connector seam. on_compact_block reconstructs from prefilled + mempool; a
    # missing tx drives a getblocktxn round that on_block_txn closes out before
    # the normal block-connect/mempool reconciliation. Uses btclibs for SipHash;
    # same link set + transaction.cpp TU; no impl_bch coin lib -> isolation holds.
    add_executable(bch_compact_block_connector_test
        compact_block_connector_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_compact_block_connector_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_compact_block_connector_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_compact_block_connector_test COMMAND bch_compact_block_connector_test)

    # embedded_daemon_assembly_test: network-free assembly of the full
    # EmbeddedDaemon graph (Node + EmbeddedCoinNode + AblaRuntime + CoinNode
    # seam) plus the operator-approved cold-start anchor LIVE PIN (floor-
    # equivalent). Same link set + transaction.cpp TU as the connector tests.
    add_executable(bch_embedded_daemon_assembly_test
        embedded_daemon_assembly_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/coin_node.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/p2p_connection.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/p2p_node.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/rpc.cpp)
    target_include_directories(bch_embedded_daemon_assembly_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(bch_embedded_daemon_assembly_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        btclibs)
    add_test(NAME bch_embedded_daemon_assembly_test COMMAND bch_embedded_daemon_assembly_test)

    # Cold-start KATs ride this allowlisted target
    # (no new executable, no build.yml change): the pool-mode header origin at
    # the BCHN anchor, the tip-follow / backfill body policy, and the restart
    # reload of headers + ABLA cursor; main() calls run_cold_start_*_checks().
    target_sources(bch_embedded_daemon_assembly_test PRIVATE
        cold_start_origin_kat_test.cpp
        cold_start_restart_kat_test.cpp)

    # M5 embedded-daemon body tests (#156): EmbeddedDaemon / EmbeddedCoinNode /
    # CoinNode-seam coverage that was authored alongside the body but never wired
    # into CMake -> it built locally yet never ran in CI (authored-but-unrun =
    # false-green). Same TU + link set as bch_embedded_daemon_assembly_test (each
    # constructs the real Node/EmbeddedCoinNode/CoinNode graph, so it needs the
    # out-of-line coin_node/p2p/rpc/transaction TUs). No impl_bch coin lib ->
    # per-coin isolation holds.
    set(BCH_EMBEDDED_BODY_TESTS
        embedded_getwork_test          # EmbeddedCoinNode::getwork() contract: sync gate + GBT + ABLA at-tip/stale floor
        embedded_seam_workview_test    # EmbeddedDaemon real-seam + network-free assemble() split
        embedded_block_broadcast_test  # dual-path won-block broadcaster (gate A submitblock-RPC + B BIP152 P2P)
        coin_node_seam_test            # CoinNode seam: embedded-primary / external-RPC-fallback invariants
    )
    foreach(t IN LISTS BCH_EMBEDDED_BODY_TESTS)
        add_executable(bch_${t}
            ${t}.cpp
            ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp
            ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/coin_node.cpp
            ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/p2p_connection.cpp
            ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/p2p_node.cpp
            ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/rpc.cpp
            # M5 pool-node body TUs (mirror the shipping c2pool-bch target in
            # src/c2pool/CMakeLists.txt): NodeImpl out-of-line methods + the two
            # p2pool p2p protocol dispatchers + the stratum work source, so an
            # embedded body test can construct the real pool-node graph and reach
            # the Node/protocol/BCHWorkSource symbols -- enabler for the #911
            # is_wire_advertisable guard test-coverage gap. Additive, src/impl/bch
            # only -> per-coin isolation holds.
            ${CMAKE_SOURCE_DIR}/src/impl/bch/node.cpp
            ${CMAKE_SOURCE_DIR}/src/impl/bch/protocol_actual.cpp
            ${CMAKE_SOURCE_DIR}/src/impl/bch/protocol_legacy.cpp
            ${CMAKE_SOURCE_DIR}/src/impl/bch/stratum/work_source.cpp)
        target_include_directories(bch_${t} PRIVATE ${CMAKE_SOURCE_DIR}/src)
        target_link_libraries(bch_${t} PRIVATE
            core pool sharechain
            c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
            btclibs)
        add_test(NAME bch_${t} COMMAND bch_${t})
    endforeach()

    # g2_block_assembly_roundtrip_test: the won-block assembly + pre-broadcast
    # self-check gate that closes the G2 zero-blocks failure (155-byte body,
    # zero-output generation transaction, bad-txnmrklroot on ~774k solutions).
    # Needs coin/transaction.cpp for the MutableTransaction ctors, same as
    # block_connector_test; link set and header-only-over-coin/*.hpp posture are
    # otherwise identical, so per-coin isolation stays clean.
    #
    # #887 fold-in: the same file now also drives BCHWorkSource::mining_submit
    # to pin that a WON BLOCK is written to the sharechain as well (block
    # dispatch first, share write strictly after). That needs bch_stratum
    # (work_source.cpp) and its bch_coin dependency. FOLDED into this EXISTING
    # allowlisted target rather than a new add_executable -- a new one would
    # silently report "Not Run" (see merged PR #868). Still bch-only, so the
    # per-coin isolation invariant holds.
    # F2/F3 share-broadcast gate KATs ride bch_embedded_block_broadcast_test (an
    # already-allowlisted --target). The bch test tree has no GTest harness and a
    # standalone target would need a build.yml entry this repo's CI token cannot
    # add, which CTest would then report as a silently-passing NOT_BUILT sentinel.
    target_sources(bch_embedded_block_broadcast_test PRIVATE broadcast_gate_test.cpp)
    # #1716 Legacy addrme self-probe KAT (legacy_addrme_self_probe_test.cpp) rides
    # the same EXISTING allowlisted target: it drives the real bch::Legacy /
    # bch::Actual addrme handlers, which this target already compiles
    # (node.cpp + protocol_legacy.cpp + protocol_actual.cpp). Invoked from main()
    # via run_legacy_addrme_self_probe_checks(); no new executable, no build.yml
    # change, no "Not Run" (#769) or NOT_BUILT (#143) trap.
    target_sources(bch_embedded_block_broadcast_test PRIVATE legacy_addrme_self_probe_test.cpp)
    # #1716 part B self-connection ban KAT (self_connection_ban_test.cpp) rides the
    # same EXISTING allowlisted target. It drives the real bch::NodeImpl
    # handle_version, which this target already compiles (node.cpp). Invoked
    # from main() via run_self_connection_ban_checks(); no new executable.
    target_sources(bch_embedded_block_broadcast_test PRIVATE self_connection_ban_test.cpp)
    # run_think's IO phase reads the verified chain only through counts taken
    # under the tracker lock (io_phase_verified_counts_test.cpp, port of the
    # LTC rule): real NodeImpl cycles on the test's io_context, plus a source
    # pin on node.cpp (BCH_NODE_SRC). main() calls
    # run_io_phase_verified_counts_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE io_phase_verified_counts_test.cpp)
    # #925 part (b) addrme listen-port guard KAT (listen_port_guard_test.cpp)
    # rides the same EXISTING allowlisted target. It builds a real bch::Node and
    # drives the real NodeImpl::handle_version after a failed core::Server
    # listen(); it needs the two config TUs the dialer KAT already adds below.
    # Invoked from main() via run_listen_port_guard_checks(); no new executable.
    target_sources(bch_embedded_block_broadcast_test PRIVATE listen_port_guard_test.cpp)
    # One link per peer node (one_link_per_peer_test.cpp) rides the same EXISTING
    # allowlisted target: it drives the real bch::Node (node.cpp +
    # protocol_legacy.cpp, already compiled here). Invoked from main() via
    # run_one_link_per_peer_checks(); no new executable.
    target_sources(bch_embedded_block_broadcast_test PRIVATE one_link_per_peer_test.cpp)
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_NODE_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../node.cpp")
    # Share-download tracker reads under a shared try-lock
    # (download_stops_lock_test.cpp, port of the LTC stops-build rule): real
    # NodeImpl against a thread holding the tracker lock, plus source pins on
    # node.cpp (BCH_NODE_SRC, defined just above). main() calls
    # run_download_stops_lock_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE download_stops_lock_test.cpp)
    # v35 CashAddr gentx fix KATs ride the same EXISTING allowlisted target (no
    # new executable, no build.yml change):
    #   v35_address_kat_test.cpp  address -> script vectors from the python rule,
    #                             run with no CashAddr decoder registered; the
    #                             address our own v35 shares carry
    #   v35_gentx_kat_test.cpp    the real public share 0000...24caa7c3 with its
    #                             4,319-share window (gentx == public gentx.raw),
    #                             one script under three strings, own-share verify
    target_sources(bch_embedded_block_broadcast_test PRIVATE
        v35_address_kat_test.cpp
        v35_gentx_kat_test.cpp)
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_V35_KAT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/v35_real_share")
    # Sharechain dialer KAT (pool_dialer_redial_test.cpp): connect_failed() and
    # pinned --sharechain-addnode redial with back-off, rig-free and over a real
    # refused dial. It builds a real bch::Config, hence the two config TUs.
    target_sources(bch_embedded_block_broadcast_test PRIVATE
        pool_dialer_redial_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/config_coin.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/config_pool.cpp)
    # Its teardown source-order guard reads the entrypoint and main_bch.cpp.
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_POOL_ENTRYPOINT_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/pool_entrypoint.hpp"
        BCH_MAIN_BCH_SRC="${CMAKE_SOURCE_DIR}/src/c2pool/main_bch.cpp"
        BCH_FOUND_BLOCK_LEDGER_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/found_block_ledger.hpp")
    # Stratum latency refresh KAT (stratum_worker_rtt_test.cpp, BCH half of the
    # DASH fix in #2033) rides the same EXISTING allowlisted target: it drives
    # the real BCHWorkSource worker registry, which this target already compiles
    # (stratum/work_source.cpp). Invoked from main() via
    # run_stratum_worker_rtt_checks(); no new executable, no build.yml change.
    target_sources(bch_embedded_block_broadcast_test PRIVATE stratum_worker_rtt_test.cpp)
    # Dashboard feeds KAT: pool_hash_rate from the
    # share chain, embedded_peers = a completed handshake, /api/coin_peers
    # fallback to the connected peer; main() calls run_dashboard_feeds_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE dashboard_feeds_kat_test.cpp)
    # Coin P2P driver: one dial in flight; a dropped driver never dials again
    # (loopback sockets; main() calls run_coin_dial_in_flight_checks()).
    target_sources(bch_embedded_block_broadcast_test PRIVATE coin_dial_in_flight_test.cpp)
    # Per-peer remembered-tx cap KAT (remembered_txs_cap_test.cpp) rides the same
    # target: real bch::Legacy / bch::Actual handlers over a loopback peer.
    target_sources(bch_embedded_block_broadcast_test PRIVATE remembered_txs_cap_test.cpp)
    # Coin peer pool: fill / refill, pins first, body re-ask, header failover,
    # won block to every peer and the parallel submitblock leg (fake pooled
    # peers; main() calls run_coin_peer_pool_checks()).
    target_sources(bch_embedded_block_broadcast_test PRIVATE coin_peer_pool_kat_test.cpp)
    # Relayed transactions (relay_admission_kat_test.cpp): BCHN's admission
    # rules, the fee floor, the refusal cache, the relay quorum, the admission
    # queue, and the txid announcement trait (reads the BTC and DGB pool coin
    # headers); main() calls run_relay_admission_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE relay_admission_kat_test.cpp)
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_RELAY_SRC_DIR="${CMAKE_SOURCE_DIR}/src")
    # The coin P2P driver as a pooled peer, over 127.0.0.1 (handshake signal,
    # fetch filter, notfound, relay result; main() calls
    # run_coin_pool_driver_checks()).
    target_sources(bch_embedded_block_broadcast_test PRIVATE coin_pool_driver_kat_test.cpp)
    # Found-block ledger KAT (found_block_ledger_kat_test.cpp): found_blocks_db
    # across a restart, the --import-found-blocks argv pass, the import against
    # the anchored BCH header chain, and the main_bch / pool_entrypoint wiring
    # (reads the two sources named above); main() calls
    # run_found_block_ledger_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE found_block_ledger_kat_test.cpp)
    # A pool block found by any node gets its /recent_blocks row
    # (peer_found_block_test.cpp): row_from_share, the real NodeImpl hook and
    # its teardown, pins on node.hpp and pool_entrypoint.hpp (BCH_NODE_HPP_SRC,
    # BCH_POOL_ENTRYPOINT_SRC). main() calls run_peer_found_block_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE peer_found_block_test.cpp)
    # /api/explorer KAT (explorer_api_kat_test.cpp): explorer.py C2PoolClient
    # method parity over loopback HTTP, off = 404, getblock round trip on a
    # fixture block (real v35 gentx) and the body-store bounds. Same target;
    # main() calls run_explorer_api_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE explorer_api_kat_test.cpp)
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_EXPLORER_PY_SRC="${CMAKE_SOURCE_DIR}/explorer/explorer.py")
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_NODE_HPP_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/node.hpp")
    # Best-share change -> clean stratum work beside the dashboard refresh
    # (best_share_new_work_test.cpp): bch::BestShareHooks, the real node slot
    # and its teardown, node.cpp and pool_entrypoint.hpp pins. Same target;
    # main() calls run_best_share_new_work_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE best_share_new_work_test.cpp)
    # Its think_gate.hpp pin (the release order) reads the header.
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_THINK_GATE_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/think_gate.hpp")
    # Think/clean best-change KAT (think_best_change_notify_test.cpp, port of the
    # LTC share_test file of that name; think_pipeline_settle.hpp beside it): a
    # real bch::NodeImpl with its compute thread and a test io_context. A best
    # elected by clean Step 1 fires the slot once and is re-advertised; a
    # run_think() skipped while a cycle holds the slot is served by one re-post;
    # a share minted between lock release and the epilogue is elected; a
    # throwing handler releases both flags. The think watchdog is log-only (a
    # wedged cycle keeps its slot), a clean that loses the slot to a think runs
    # once from that think's epilogue, and a dispatch that throws gives the
    # slot back (port of LTC #2659). Same target; main() calls
    # run_think_best_change_notify_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE think_best_change_notify_test.cpp)
    # #2250 stale_info report KAT (stale_report_kat_test.cpp): the oracle table,
    # the DOA rule, the ledger over a parent map and a real bch::ShareTracker,
    # the pick's fallback to none, and the pool_entrypoint / work_source /
    # stale_report wiring. Same target; main() calls run_stale_report_checks().
    # v35_gentx_kat_test.cpp holds the verify-side commitment case
    # (LocalShareCommitsItsStaleInfo) and the path from a BCHWorkSource job to
    # the minted share (JobStaleInfoReachesTheMintedShare).
    target_sources(bch_embedded_block_broadcast_test PRIVATE stale_report_kat_test.cpp)
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_WORK_SOURCE_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/stratum/work_source.cpp"
        BCH_STALE_REPORT_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/stale_report.hpp")
    # best_share_hash() reader discipline (best_share_hash_lock_test.cpp, port
    # of LTC #2150): real NodeImpl election against a thread holding the
    # tracker lock, plus source pins on node.cpp, node.hpp and the entrypoint
    # (BCH_NODE_SRC, BCH_NODE_HPP_SRC, BCH_POOL_ENTRYPOINT_SRC above). main()
    # calls run_best_share_hash_lock_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE best_share_hash_lock_test.cpp)
    # A minted share is in the store when it is made (own_share_store_test.cpp):
    # the process that made it is killed and the store opened again. Same
    # target; main() calls run_own_share_store_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE own_share_store_test.cpp)
    # m_known_txs across threads (known_txs_reconstruct_race_test.cpp): the real
    # remember_tx handlers race reconstruct_won_block (build with
    # -fsanitize=thread for the race report) + source pins that every write and
    # the compute-thread lookup take m_known_txs_mutex. Same target; main()
    # calls run_known_txs_reconstruct_race_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE known_txs_reconstruct_race_test.cpp)
    # Raw share bytes follow chain membership and verification
    # (raw_share_bytes_kat_test.cpp): a real default-constructed NodeImpl runs
    # phase 2, removal and verify_share refusals; source pins on node.cpp,
    # node.hpp and share_tracker.hpp. Same target; main() calls
    # run_raw_share_bytes_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE raw_share_bytes_kat_test.cpp)
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_SHARE_TRACKER_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/share_tracker.hpp")
    # The share gate (share_gate_test.cpp): the shared lane KATs
    # (src/pool/test/share_gate_kat.hpp) through the real bch::NodeImpl and
    # BCHWorkSource, and the pool_entrypoint.hpp wiring
    # (BCH_POOL_ENTRYPOINT_SRC above). Same target; main() calls
    # run_share_gate_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE share_gate_test.cpp)
    # Inbound share ownership (ingest_ownership_kat_test.cpp, port of the LTC
    # rule): a real default-constructed NodeImpl runs phase 2, the pending_adds
    # cap and drain, and a sharereply for a gone request; the oracle is
    # bch::orphan_share_destroy_counter(). Same target; main() calls
    # run_ingest_ownership_checks().
    target_sources(bch_embedded_block_broadcast_test PRIVATE ingest_ownership_kat_test.cpp)
    target_compile_definitions(bch_embedded_block_broadcast_test PRIVATE
        BCH_PROTOCOL_ACTUAL_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/protocol_actual.cpp"
        BCH_PROTOCOL_LEGACY_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/protocol_legacy.cpp")

    # #1437 topology KAT (child-without-parent + intra-template double-spend)
    # rides this EXISTING allowlisted target (bch tree is plain main()/CHECK,
    # no GTest); run_template_topology_spend_checks() is invoked from the
    # roundtrip test's main (no new executable / no #143 NOT_BUILT trap).
    # work_source_authorize_refusal_test.cpp (v35 login refusal) rides the same
    # target; it needs the BCHWorkSource this target already links.
    # stratum_merkle_branch_test.cpp (stratum branch fold == block merkle root,
    # N = 0..9 and 33, through BCHWorkSource and a won block) rides it too, as
    # does ctor_real_block_kat_test.cpp (TemplateBuilder CTOR order and the
    # fold vs real mainnet block 957699).
    add_executable(bch_g2_block_assembly_roundtrip_test
        g2_block_assembly_roundtrip_test.cpp
        ctor_real_block_kat_test.cpp
        stratum_merkle_branch_test.cpp
        template_topology_spend_test.cpp
        work_source_authorize_refusal_test.cpp
        stratum_ibd_gate_test.cpp
        share_payout_kat_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp)
    target_include_directories(bch_g2_block_assembly_roundtrip_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    # stratum_ibd_gate_test.cpp (no jobs during header IBD) checks that the
    # pool entrypoint turns the hold on.
    target_compile_definitions(bch_g2_block_assembly_roundtrip_test PRIVATE
        BCH_POOL_ENTRYPOINT_SRC="${CMAKE_SOURCE_DIR}/src/impl/bch/pool_entrypoint.hpp")
    target_link_libraries(bch_g2_block_assembly_roundtrip_test PRIVATE
        core pool sharechain
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
        bch_stratum bch_coin
        btclibs)
    add_test(NAME bch_g2_block_assembly_roundtrip_test COMMAND bch_g2_block_assembly_roundtrip_test)
endif()
