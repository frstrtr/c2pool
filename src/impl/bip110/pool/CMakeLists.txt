# BIP-110 (Bitcoin Knots BLAKE2b hard fork) — M3 v36 SHARECHAIN lane, PR-A.
#
# The v36 (decayed-PPLNS + P2SH donation + MergedMiningShare-family) sharechain
# lane. PR-A ships the FOUNDATION — the wire types, the ONE consensus delta
# (Bip110SmallBlockHeaderType + BLAKE2b share-hash identity), the fresh-identity
# constants + BTC-verbatim diff, the p2p message set, peer state, and the pure
# donation validators — as a header lane, plus the KILLER identity KAT. PR-B
# wires create_share_fn + pool::SharechainNode into main_bip110; the large
# mechanical namespace-copies (share_check / share_tracker / node / protocol)
# land in PR-A-continuation (see the PR's remaining-work map). Header-only lane:
# nothing to compile into a library yet (matches the coin lane's blake2b note),
# so the KAT is the compile+correctness gate.

# INTERFACE target so PR-B can `target_link_libraries(... bip110_pool)` to pick up
# the include surface + the shared/coin/sharechain deps the pool lane rides on.
add_library(bip110_pool INTERFACE)
target_include_directories(bip110_pool INTERFACE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(bip110_pool INTERFACE core sharechain pool bip110_coin btclibs)

# bip110_pool_identity_kat: proves the pool-lane header set COMPILES (forces the
# v36 share templates to instantiate) AND that the share-hash == block-identity
# path reproduces REAL BIP-110 block 961640's canonical hash byte-for-byte.
# Lean, isolated link set (blake2b.c compiled directly, like the M2 KATs).
# Lean, isolated link set (like the M2 bip110_blake2b_kat): compile only the
# minimal core sources the identity path needs (uint256 + the lane BLAKE2b
# primitive) rather than linking the full `core` OBJECT lib, which would drag in
# web_server/stratum and the whole pool/payout/merged runtime. The pool-lane
# headers (share_types/share_identity/share/config_pool) + coin/block.hpp are
# header-only template code, so no library link is required to prove they compile.
add_executable(bip110_pool_identity_kat
    test/bip110_pool_identity_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
    ${CMAKE_SOURCE_DIR}/src/core/uint256.cpp
)
target_compile_definitions(bip110_pool_identity_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_pool_identity_kat
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_pool_identity_kat COMMAND bip110_pool_identity_kat)

# bip110_download_retry_kat: the parent-share download CONTINUATION KAT. Proves
# the empty / timed-out SHAREREQ reply re-drives the walk (p2pool node.py:108-141
# `timeout→continue`, `empty→sleep(1); continue` parity) instead of stranding it
# until the next periodic tick — the root cause of the bip110 cold-attach 30-min
# gap. Drives the header-only SSOT download_retry.hpp; lean link set (uint256
# only), like the identity KAT — no NodeImpl/ReplyMatcher/peer standup needed.
add_executable(bip110_download_retry_kat
    test/bip110_download_retry_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/core/uint256.cpp
)
target_compile_definitions(bip110_download_retry_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_download_retry_kat
    btclibs
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_download_retry_kat COMMAND bip110_download_retry_kat)

# bip110_pool_sharechain_compile: the COMPILE + INSTANTIATION gate for the M3
# PR-A-continuation sharechain lane (share_check.hpp / share_tracker.hpp /
# share_messages.hpp + the tracker-coupled donation build_expected_payouts). It
# #includes share_tracker.hpp (which transitively pulls the whole verify surface)
# and ODR-uses verify_share<MergedMiningShare, ShareTracker> so every verify-path
# template — including the BLAKE2b header-hash consensus delta (compute_share_hash
# / check_header_fail_closed) and the v36 decayed-PPLNS walk — is fully compiled
# and linked. Unlike the identity KAT (deliberately lean), this target rides the
# same heavy shared/core/pool/sharechain link closure as c2pool-bip110, because
# the verify path uses core LOG / target_utils / address_utils, sharechain, the
# coin block/transaction types, and (via share_identity.hpp -> pow.hpp) BLAKE2b.
add_executable(bip110_pool_sharechain_compile
    test/bip110_pool_sharechain_compile.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_pool_sharechain_compile PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_pool_sharechain_compile
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_pool_sharechain_compile COMMAND bip110_pool_sharechain_compile)

# bip110_pool_node_compile: the COMPILE + INSTANTIATION + LINK gate for the M3
# PR-A-cont2 sharechain NODE layer + MINT path. It builds node.cpp +
# protocol_actual.cpp (the namespace-copied sharechain node, the v36-genesis
# single-protocol bridge, and the c2pool protocol handler) AS SOURCES, and the
# test TU ODR-uses bip110::pool::Node / Actual::handle_message, constructs the
# config-seam adapter (bip110::pool::Config), and instantiates the MINT template
# create_local_share<ShareTracker> (from_full split + fail-closed + abswork %2^64
# + BLAKE2b compute_share_hash header-identity). Same heavy shared/core/pool/
# sharechain/storage link closure as bip110_pool_sharechain_compile because the
# node reaches SharechainStorage, ReplyMatcher, the tx-advertiser, the coin seed
# bootstrapper / template_other_txs, and (via share_identity.hpp -> pow.hpp)
# BLAKE2b. NO protocol_legacy.cpp and NO config_*.cpp — the v36-genesis lane has a
# single protocol and a header-only config adapter (no Fileconfig).
add_executable(bip110_pool_node_compile
    test/bip110_pool_node_compile.cpp
    node.cpp
    protocol_actual.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_pool_node_compile PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_pool_node_compile
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_pool_node_compile COMMAND bip110_pool_node_compile)

# bip110_pool_mint_kat: the END-TO-END MINT known-answer test (PR-B). Unlike the
# node_compile KAT (which only takes create_local_share's address), this RUNS the
# mint against a ShareTracker, pulls the minted share back out, and asserts field
# round-trip (donation=66, abswork %2^64 wrap, segwit none-sentinel 2^256-1,
# coinbase last_txout_nonce) AND mint/verify BLAKE2b hash symmetry
# (compute_share_hash on the minted small-header reproduces the stored share hash).
# Same heavy shared/core/pool/sharechain/storage link closure as
# bip110_pool_sharechain_compile (the mint reaches the whole verify surface +
# BLAKE2b via share_identity.hpp -> pow.hpp). blake2b.c compiled directly.
add_executable(bip110_pool_mint_kat
    test/bip110_pool_mint_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_pool_mint_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_pool_mint_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_pool_mint_kat COMMAND bip110_pool_mint_kat)

# bip110_extend_mint_kat: the F2 EXTEND-OFF-REAL-TIP + PEER ref/coinbase-consistency
# KAT (M3 PR-C). Where the genesis mint_kat proves mint/verify SYMMETRY with a fake
# coinbase, THIS KAT seeds a real tip, mints a share EXTENDING it (has_frozen=TRUE,
# absheight==2), and proves the coinbase carries a REAL ref commitment that a PEER
# recomputes off the STORED share fields byte-for-byte (compute_ref_hash_for_work)
# and then reconstructs the exact share hash via the share_check verify path
# (check_hash_link -> check_merkle_link -> compute_share_hash) — i.e. peers ACCEPT
# the minted share (the F1 wire failure is closed). Same heavy link closure as the
# mint_kat (create_local_share + assemble_gentx_coinbase + the verify surface +
# BLAKE2b via share_identity.hpp -> pow.hpp). blake2b.c compiled directly.
add_executable(bip110_extend_mint_kat
    test/bip110_extend_mint_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_extend_mint_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_extend_mint_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_extend_mint_kat COMMAND bip110_extend_mint_kat)

# bip110_pool_hashrate_kat: F1 REPORTED-POOL-HASHRATE known-answer test. The dashboard
# "Pool Hashrate" summary (CURRENT/AVERAGE/PEAK), the "Good" graph series and the
# effective-CI footer's "reported" value all read TrackerSnapshot.pool_hashrate, which
# publish_snapshot() (node.hpp) fills from ShareTracker::get_pool_attempts_per_second
# folded to a double. The live defect was the wiring (set_pool_hashrate_fn never
# installed on the bip110 web MI -> every sample read 0.0 -> "0 H/s" while minting);
# main_bip110 now installs it against this exact snapshot field. THIS KAT proves the
# underlying computation is sound: mints a REAL share stream (genesis + extends, easy
# override target) and asserts the reported hashrate is 0 with no window, NON-ZERO over
# a multi-share window, EQUALS an independent sum(target_to_average_attempts(bits))/dt
# hand computation (no get_delta), folds to a finite H/s double via the exact
# publish_snapshot code, and survives a large trailing gap (smoothed, not spiky-zero).
# Same heavy link closure as the extend_mint_kat (create_local_share + assemble_gentx_
# coinbase + target_utils + the verify surface + BLAKE2b). blake2b.c compiled directly.
add_executable(bip110_pool_hashrate_kat
    test/bip110_pool_hashrate_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_pool_hashrate_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_pool_hashrate_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_pool_hashrate_kat COMMAND bip110_pool_hashrate_kat)

# bip110_multiminer_pplns_kat: the F1b PPLNS-DISTRIBUTED-COINBASE KAT (M3 PR-C).
# Where the extend_mint_kat proved the ref/hash_link half of peer acceptance with a
# SINGLE-MINER coinbase (and its create_local_share log SHOWS the remaining gap:
# "Cross-check FAILED! mined_gentx=<single-miner> verify_gentx=<PPLNS>"), THIS KAT
# seeds a real 2-share window (miner A <- miner B), builds the FLAG-ON coinbase the
# way build_connection_coinbase now does (get_expected_payouts -> sorted/capped
# outputs + P2POOL witness commitment + donation second-to-last + OP_RETURN ref),
# mints the extend share, and asserts generate_share_transaction == that coinbase
# byte-for-byte — i.e. the Cross-check now PASSES and peers ACCEPT the share. Same
# heavy link closure as the extend_mint_kat. blake2b.c compiled directly.
# [KK]: this runner also drives the real Bip110WorkSource::mining_submit on a
# regtest HeaderChain (a known-key payout mints no share on the share arm or the
# won-block arm); it compiles stratum/work_source.cpp in, as c2pool-bip110 does.
add_executable(bip110_multiminer_pplns_kat
    test/bip110_multiminer_pplns_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/stratum/work_source.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_multiminer_pplns_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_multiminer_pplns_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_multiminer_pplns_kat COMMAND bip110_multiminer_pplns_kat)

# bip110_current_payouts_kat: the /current_payouts DASHBOARD-SEAM KAT (M3). The live
# "Current Payouts" card showed 0.0000/empty on a live node despite 196+ shares because
# rest_current_payouts() (web_server.cpp:2408) had all three of its sources dead on
# this lane. main_bip110 now wires the #939 direct seam via current_payouts_report,
# which walks the SAME ShareTracker::get_expected_payouts SSOT the coinbase is minted
# from. THIS KAT drives that EXACT reporting transform: seeds a real 2-share window,
# asserts >= 3 rows (2 miners + donation) whose coins sum EXACTLY to the payable
# coinbase, and {} on an empty/null-best chain. Same heavy link closure as the
# multiminer KAT. blake2b.c compiled directly.
add_executable(bip110_current_payouts_kat
    test/bip110_current_payouts_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_current_payouts_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_current_payouts_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_current_payouts_kat COMMAND bip110_current_payouts_kat)

# bip110_sharechain_window_kat: the /sharechain/window DASHBOARD-SEAM KAT (M3). The
# sharechain-transparency EXPLORER was empty and the "Current Payouts" card's V36?
# column blank on a live node despite a live 197+ share chain because
# MiningInterface::m_sharechain_window_fn was UNWIRED on this lane (rest_sharechain_
# window served the {shares:[]} stub). main_bip110 now wires it via
# sharechain_window_report, which walks the SAME tallest-chain PPLNS window the
# coinbase + /current_payouts use. THIS KAT drives that EXACT transform: seeds a real
# 2-share window, asserts shares.size()==2 with V==36 and address-form s.m that MATCH
# the /current_payouts keys (the client-side V36? join), and shares==[] on an
# empty/null-best chain. Same heavy link closure as the current_payouts KAT.
add_executable(bip110_sharechain_window_kat
    test/bip110_sharechain_window_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_sharechain_window_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_sharechain_window_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_sharechain_window_kat COMMAND bip110_sharechain_window_kat)

# bip110_share_detail_kat: the GET /web/share/<hash> DETAIL-DOCUMENT KAT (M3, DASH
# parity). The individual share page (share.html) hung on "Loading" on a live node
# because the /web/share handler served a REDUCED 12-key flat object with NO
# parent/far_parent/type_name/children; renderShare reads share.parent.substr(-8)
# -> TypeError on undefined -> abort -> stuck. main_bip110 now builds the RICH
# document via bip110::pool::build_share_detail (share_detail_report.hpp, DASH
# dashboard_views.hpp parity). THIS KAT drives that EXACT builder: seeds a real
# 2-share window, asserts parent/far_parent are 64-hex strings (the field whose
# absence hung the page), type_name=="V36", children[], the full share_data key
# set + local/block/v36_metadata, the 12 back-compat flat keys (no regression),
# pplns keys that MATCH the /current_payouts SSOT, an honest {"error"} miss, and a
# genesis share whose null parent renders as the null-hash string (never undefined)
# while omitting pplns honestly. Same heavy link closure as the window KAT.
add_executable(bip110_share_detail_kat
    test/bip110_share_detail_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_share_detail_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_share_detail_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_share_detail_kat COMMAND bip110_share_detail_kat)

# bip110_serve_xcheck_kat: the SERVE-PATH pre-serve reward-safety XCHECK KAT (M3).
# The other bip110 KATs exercise the MINT / consensus math; NONE exercised the live
# SERVE template + the [BIP110-WS] pre-serve reward-safety XCHECK that build_
# connection_coinbase runs before serving a job. That gap hid a flag-ON regression
# caught on a live node (every notify: "XCHECK FAILED — refusing to serve populated
# template ... job suppressed" => NO work served with --bip110-sharechain ON). Root
# cause: XCHECK sub-check (e) recomputed the coinbase witness commitment with a
# HARDCODED 32-zero reserved value, so it rejected the flag-ON coinbase whose
# commitment is over the P2Pool reserved value '[P2Pool]'*4 (a valid, consensus-
# required construction). THIS KAT drives the production SSOT bip110::stratum::
# xcheck_witness_commitment (serve_xcheck.hpp) against the production mint-side
# compute_p2pool_witness_commitment (share_check.hpp) and asserts the flag-ON serve
# template PASSES, the OFF/M2 path is unchanged, and the check is NOT weakened
# (wrong-reserved / tampered commitments still fail). Same link set as the pplns KAT.
add_executable(bip110_serve_xcheck_kat
    test/bip110_serve_xcheck_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_serve_xcheck_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_serve_xcheck_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_serve_xcheck_kat COMMAND bip110_serve_xcheck_kat)

# bip110_local_mint_verify_kat: FINDING A / #941 red->green. Mints a share against
# a ShareTracker and asserts the pre-fix bug (create_local_share alone leaves
# verified_size==0 and never fires the persist callback) then the fix
# (mark_own_share_verified marks it verified + fires persist, idempotently). Same
# lean ShareTracker link closure as bip110_pool_mint_kat (no node.cpp needed).
add_executable(bip110_local_mint_verify_kat
    test/bip110_local_mint_verify_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_local_mint_verify_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_local_mint_verify_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_local_mint_verify_kat COMMAND bip110_local_mint_verify_kat)

# bip110_merged_payout_hash_memo_kat: ShareTracker::compute_merged_payout_hash is
# memoized by (prev share hash, chain_len, network flag); randomised forests, the
# chain_len cap and reader threads compare the memo with the direct computation
# (the LTC/BTC/DGB gtest scenarios, sharechain/test/merged_payout_hash_memo_harness.hpp).
# Same lean ShareTracker link closure as bip110_local_mint_verify_kat.
add_executable(bip110_merged_payout_hash_memo_kat
    test/bip110_merged_payout_hash_memo_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_merged_payout_hash_memo_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_merged_payout_hash_memo_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_merged_payout_hash_memo_kat COMMAND bip110_merged_payout_hash_memo_kat)

# bip110_persistence_roundtrip_kat: FINDING C round-trip. Drives a REAL NodeImpl
# over an isolated LevelDB dir: mint N (<50) shares -> verify_and_persist each ->
# shutdown() -> destroy -> reopen -> load_persisted_shares must reload them
# (chain_size>0). Same heavy node.cpp + protocol_actual.cpp + storage link
# closure as bip110_pool_node_compile.
add_executable(bip110_persistence_roundtrip_kat
    test/bip110_persistence_roundtrip_kat.cpp
    node.cpp
    protocol_actual.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_persistence_roundtrip_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_persistence_roundtrip_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_persistence_roundtrip_kat COMMAND bip110_persistence_roundtrip_kat)

# bip110_peer_info_snapshot_kat: the 'c2pool Nodes' card / /peer_list FEED KAT.
# The dashboard peer panel + /peer_list read MiningInterface::m_peer_info_fn,
# which main_bip110 now wires to NodeImpl::get_peer_info_json() (the lock-free
# snapshot built by publish_peer_info_snapshot() on the IO thread). The LIVE bug
# was the wiring gap (set_peer_info_fn never installed on the bip110 web MI ->
# /peer_list returned [] while the sharechain had ESTABLISHED :9337 peers). THIS
# KAT proves the PRODUCER is sound: it drives a REAL Node, injects display-only
# peers over real loopback sockets (distinct addrs; outbound vs inbound via
# m_outbound_addrs membership) and asserts the feed returns the connected peers
# with the exact frontend shape (address/version/incoming/uptime/downtime/
# web_port) and is empty ONLY when there are genuinely none. Same heavy node.cpp
# + protocol_actual.cpp + storage link closure as bip110_persistence_roundtrip_kat.
add_executable(bip110_peer_info_snapshot_kat
    test/bip110_peer_info_snapshot_kat.cpp
    test/bip110_raw_share_bytes_kat.cpp     # received share bytes follow the chain
    test/bip110_ingest_ownership_kat.cpp    # every loaded share ends with one owner
    test/bip110_share_late_end_kat.cpp      # a share's contents end where the share ends
    test/bip110_remembered_txs_cap_kat.cpp
    test/bip110_listen_port_guard_kat.cpp
    test/bip110_one_link_per_peer_kat.cpp   # one link per peer node (shared KAT)
    test/bip110_known_txs_cap_kat.cpp       # the m_known_txs cap on the live clean pass
    test/bip110_download_stops_lock_kat.cpp # the downloader reads the tracker under its lock
    test/bip110_version_gate_kat.cpp        # share-version transition (core rule)
    test/bip110_best_share_lock_kat.cpp     # best_share_hash reader discipline
    test/bip110_think_slot_kat.cpp          # think slot: released only by its cycle
    test/bip110_send_shares_lock_kat.cpp    # send_shares under the caller's lock
    test/bip110_share_gate_kat.cpp          # no miners while shares are downloading (shared KAT)
    test/bip110_stop_for_teardown_kat.cpp   # the stop: compute joined before the store closes
    test/bip110_won_block_hold_kat.cpp      # the stop's drain runs a relay the found-block hook posted
    node.cpp
    protocol_actual.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/stratum/work_source.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
target_compile_definitions(bip110_peer_info_snapshot_kat PRIVATE __C2POOL_COIN_BIP110__=1
    BIP110_POOL_NODE_SRC="${CMAKE_CURRENT_SOURCE_DIR}/node.cpp"
    BIP110_MAIN_SRC="${CMAKE_SOURCE_DIR}/src/c2pool/main_bip110.cpp"
    BIP110_SHARECHAIN_WIRING_SRC="${CMAKE_SOURCE_DIR}/src/impl/bip110/stratum/sharechain_wiring.hpp")
target_link_libraries(bip110_peer_info_snapshot_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    ltc
    ltc_coin
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_peer_info_snapshot_kat COMMAND bip110_peer_info_snapshot_kat)

# bip110_dial_lifetime_guard_kat: CORE dial/accept-teardown UAF guard mechanism
# (successor to the e527abfe esft-primitive KAT that passed while the fix
# no-opped). Drives REAL core::Factory-derived nodes in BOTH shapes that broke
# esft — single inheritance (coin NodeP2P) and a virtual-inheritance diamond
# (pool Node) — and asserts set_lifetime ARMS the explicit strong-ref guard,
# that the pre-fix skip is reproducible, and that a redial-freed node stays alive
# for make_socket's dynamic_cast. Links against core for factory/socket/INetwork.
add_executable(bip110_dial_lifetime_guard_kat
    test/bip110_dial_lifetime_guard_kat.cpp
)
target_compile_definitions(bip110_dial_lifetime_guard_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_dial_lifetime_guard_kat
    core
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME bip110_dial_lifetime_guard_kat COMMAND bip110_dial_lifetime_guard_kat)
