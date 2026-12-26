# Enhanced C2Pool Components

# Hashrate Tracker Library
add_library(c2pool_hashrate OBJECT
    hashrate/tracker.cpp
)
target_include_directories(c2pool_hashrate PUBLIC .)
target_link_libraries(c2pool_hashrate
    yaml-cpp::yaml-cpp
    btclibs
    nlohmann_json::nlohmann_json
    # lib does not link core (SCC break); carry Boost.Log explicitly so ld64 resolves
    # it on AppleClang arm64 (same carry pattern as c2pool_storage/c2pool_payout, #22/#39).
    Boost::log
    Boost::log_setup
)
target_include_directories(c2pool_hashrate PRIVATE ${CMAKE_SOURCE_DIR}/src)

# Difficulty Adjustment Engine Library  
add_library(c2pool_difficulty
    difficulty/adjustment_engine.cpp
)
target_include_directories(c2pool_difficulty PUBLIC .)
target_link_libraries(c2pool_difficulty
    yaml-cpp::yaml-cpp
    btclibs
    nlohmann_json::nlohmann_json
    # lib does not link core (SCC break); carry Boost.Log explicitly so ld64 resolves
    # it on AppleClang arm64 (same carry pattern as c2pool_storage/c2pool_payout, #22/#39).
    Boost::log
    Boost::log_setup
)
# Stays STATIC (one-way into core, outside the SCC); drop the core link edge so its
# archive does not absorb core OBJECT files (would duplicate at the final link).
target_include_directories(c2pool_difficulty PRIVATE ${CMAKE_SOURCE_DIR}/src)

# Storage Manager Library
add_library(c2pool_storage OBJECT
    storage/sharechain_storage.cpp
)
target_include_directories(c2pool_storage PUBLIC .)
target_link_libraries(c2pool_storage
    yaml-cpp::yaml-cpp
    btclibs
    # storage/sharechain_storage.cpp pulls core/leveldb_store.hpp -> <leveldb/db.h>.
    # This OBJECT lib deliberately does not link core (SCC break), so it must carry
    # the leveldb usage requirement itself. On Conan/MSVC the include dir propagates
    # only via the leveldb::leveldb imported target; without this, Windows fails
    # C1083 leveldb/db.h (Linux happens to find it on the default system path).
    ${LEVELDB_LIBRARIES}
    # sharechain_storage.cpp uses <core/log.hpp> (LOG_* -> Boost.Log trivial). OBJECT
    # lib does not link core (SCC break); carry Boost.Log explicitly so ld64 resolves
    # it on AppleClang arm64 (same carry pattern as c2pool_payout/c2pool_merged_mining,
    # #22/#39).
    Boost::log
    Boost::log_setup
)
target_include_directories(c2pool_storage PRIVATE ${CMAKE_SOURCE_DIR}/src)

# Merged Mining Manager Library (integrated mm-adapter)
add_library(c2pool_merged_mining OBJECT
    merged/merged_mining.cpp
)
target_include_directories(c2pool_merged_mining PUBLIC .)
target_link_libraries(c2pool_merged_mining
    yaml-cpp::yaml-cpp
    btclibs
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    # merged_mining.cpp uses <core/log.hpp> (LOG_* -> Boost.Log trivial). OBJECT lib
    # does not link core (SCC break); carry Boost.Log explicitly so ld64 resolves it
    # on AppleClang arm64 (same fix class as c2pool_storage/leveldb, #22/#39).
    Boost::log
    Boost::log_setup
)
target_include_directories(c2pool_merged_mining PRIVATE ${CMAKE_SOURCE_DIR}/src)

# Enhanced Node Library (header-only template after M6 decoupling).
# Coin-agnostic; callers that use the LTC alias (enhanced_node.hpp) must link
# `ltc` themselves. Dash callers include impl/dash/enhanced_node.hpp.
add_library(c2pool_node_enhanced INTERFACE)
target_include_directories(c2pool_node_enhanced INTERFACE .)
target_link_libraries(c2pool_node_enhanced INTERFACE
    core
    c2pool_hashrate
    c2pool_difficulty
    c2pool_storage
    nlohmann_json::nlohmann_json
)

# Inject version from git at BUILD time (was configure time). --dirty so a
# tag-exact but locally-modified rebuild does not share a version string with
# the clean tag build (the embedded oracle-shadow ledger keys its clean streak
# on this — a dirty dev build must not inherit a tag-exact binary's graduation
# streak).
#
# The old execute_process() ran `git describe` only when CMake reconfigured, so
# an incremental rebuild in a build dir configured at an older commit baked that
# stale hash into the binary (deployed dgb/bch reported de025c6f while built
# from ff3707c0 sources). Instead an always-out-of-date custom target regenerates
# a header on every build; copy_if_different keeps its mtime stable when the
# version is unchanged, so a no-op rebuild does not relink. Each c2pool-* target
# depends on this target and gets the generated header on its include path; the
# coin mains + bch/pool_entrypoint.hpp include it under an __has_include guard,
# so their existing `#ifdef C2POOL_VERSION` blocks work unchanged.
set(C2POOL_VERSION_HEADER_DIR ${CMAKE_CURRENT_BINARY_DIR}/generated)
add_custom_target(c2pool_version_header
    COMMAND ${CMAKE_COMMAND}
            -DSRC_DIR=${CMAKE_SOURCE_DIR}
            -DOUT_FILE=${C2POOL_VERSION_HEADER_DIR}/c2pool_build_version.h
            -P ${CMAKE_SOURCE_DIR}/cmake/GenerateVersionHeader.cmake
    BYPRODUCTS ${C2POOL_VERSION_HEADER_DIR}/c2pool_build_version.h
    COMMENT "Generating c2pool_build_version.h (git describe, build-time)"
    VERBATIM
)
# Helper: wire a c2pool-* executable to the build-time version header.
function(c2pool_wire_version _tgt)
    add_dependencies(${_tgt} c2pool_version_header)
    target_include_directories(${_tgt} PRIVATE ${C2POOL_VERSION_HEADER_DIR})
endfunction()
# V37_XMR_DROPS_DEFAULT: a test-only knob. The XMR node and its KATs carry
# V37_XMR_DROPS_DEFAULT=1 when ON; only v37_xmr_drops_default_kat (DD1) reads
# the macro, so the option has no product effect. Default OFF: raindrops are not
# armed, and no XMR target defines V37_ACTIVATE_CONSENSUS_V1.
option(V37_XMR_DROPS_DEFAULT "test-only: V37_XMR_DROPS_DEFAULT defined on the XMR targets (read by DD1 only)" OFF)
function(c2pool_xmr_drops_default _tgt)
    if (V37_XMR_DROPS_DEFAULT)
        target_compile_definitions(${_tgt} PRIVATE V37_XMR_DROPS_DEFAULT=1)
    endif()
endfunction()

# Main C2Pool Enhanced Application (refactored with mining_shares/p2p_shares separation)
add_executable(c2pool main_ltc.cpp)
c2pool_wire_version(c2pool)
target_link_libraries(c2pool
    c2pool_node_enhanced
    c2pool_payout
    c2pool_merged_mining
    core
    ltc
    # OBJECT sets reachable only transitively via ltc (itself OBJECT) do not
    # propagate their objects into the exe link; name them directly (#22/#39).
    c2pool_storage
    ltc_coin
    nmc_coin   # NMC coin-layer: out-of-line Transaction/MutableTransaction ctors for embedded merged-mining (2b-ii)
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
target_link_libraries(c2pool c2pool_hashrate pool)  # OBJECT-lib SCC direct-naming (#22/#39)
target_link_libraries(c2pool core_utxo)  # --utxo-stats (Dogecoin Core 1.14.9 gettxoutsetinfo)
# Script verification (core_script_verify -> btclibs_script, the vendored
# Bitcoin Core interpreter) is linked into no binary yet. Build it with this
# target anyway: the Windows and macOS CI jobs build only `c2pool`, and this is
# how they compile the interpreter against their own libsecp256k1. Build order
# only; the c2pool binary is unchanged.
add_dependencies(c2pool core_script_verify)

# Enhanced version with explicit name (for backward compatibility)
add_executable(c2pool_enhanced main_ltc.cpp)
target_link_libraries(c2pool_enhanced
    c2pool_node_enhanced
    c2pool_payout
    c2pool_merged_mining
    core
    ltc
    c2pool_storage
    ltc_coin
    nmc_coin   # NMC coin-layer: out-of-line Transaction/MutableTransaction ctors for embedded merged-mining (2b-ii)
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
target_link_libraries(c2pool_enhanced c2pool_hashrate pool)  # OBJECT-lib SCC direct-naming (#22/#39)
target_link_libraries(c2pool_enhanced core_utxo)  # --utxo-stats (Dogecoin Core 1.14.9 gettxoutsetinfo)

# c2pool-ltc: LTC (+ embedded DOGE aux merged-mining) reference entrypoint.
# The coin-matrix / release presence gate keys on src/c2pool/main_ltc.cpp
# (see PR #66); this target packages the LTC binary as c2pool-ltc. LTC is the
# reference coin, so this mirrors the c2pool_enhanced link set exactly (c2pool
# and c2pool_enhanced already build the same LTC-native main). DOGE aux rides
# via c2pool_merged_mining -- always compiled in, NO -DAUX_DOGE flag.
add_executable(c2pool-ltc main_ltc.cpp)
c2pool_wire_version(c2pool-ltc)
target_link_libraries(c2pool-ltc
    c2pool_node_enhanced
    c2pool_payout
    c2pool_merged_mining
    core
    ltc
    c2pool_storage
    ltc_coin
    nmc_coin   # NMC coin-layer: out-of-line Transaction/MutableTransaction ctors for embedded merged-mining (2b-ii)
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
target_link_libraries(c2pool-ltc c2pool_hashrate pool)  # OBJECT-lib SCC direct-naming (#22/#39)
target_link_libraries(c2pool-ltc core_utxo)  # --utxo-stats (Dogecoin Core 1.14.9 gettxoutsetinfo)
# core_script_verify: the LTC and DOGE pools check the scripts of the txs
# they admit (Mempool::set_script_flags with core::coin::verify_tx_scripts).
target_link_libraries(c2pool-ltc core_script_verify)
# c2pool and c2pool_enhanced build main_ltc.cpp too.
target_link_libraries(c2pool core_script_verify)
target_link_libraries(c2pool_enhanced core_script_verify)

# c2pool-btc: BTC SPV embedded p2pool — Phase B0 scaffold (stub entry).
# Library `btc` is a clone of `ltc` with namespace renamed and CMake targets
# adjusted; real entry-point port is in later B-phases.
# Links `ltc` transitively because core/web_server.cpp references LTC symbols
# (see comment at the bottom of this file). Untangling that is out of B0 scope.
add_executable(c2pool-btc main_btc.cpp)
c2pool_wire_version(c2pool-btc)
target_link_libraries(c2pool-btc
    c2pool_node_enhanced
    c2pool_payout
    c2pool_merged_mining
    core
    ltc
    ltc_coin  # ltc OBJECT lib pulls in protocol handlers needing ltc::coin::{Mutable,}Transaction ctors
    btc
    btc_stratum
    nmc_coin   # NMC coin-layer: embedded merged-mining (2b-ii) — supplies nmc::coin Transaction/MutableTransaction ctors for the aux commitment path wired into main_btc
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)

# c2pool-dgb: DigiByte Scrypt-only (V36) — slice #4 minimal COMPILING SKELETON.
# Mirrors the c2pool-btc add_executable shape, pruned to a stub entry. The body
# (embedded daemon + pool pillars) is M3/Phase B; this target only proves the
# binary builds + links off master. It compiles impl/dgb/node.cpp directly
# rather than linking a dgb / dgb_coin / impl_dgb lib on purpose: the top-level
# OBJECT-lib registration of src/impl/dgb is ci-steward's convention PR and is
# intentionally NOT raced here. The skeleton reads only header constexpr
# constants from impl/dgb/config_{coin,pool}.hpp; those headers #include
# core/netaddress.hpp, which #includes <yaml-cpp/yaml.h>. So the target needs
# yaml-cpp's INCLUDE DIR to compile — but NOT core's symbols: it never
# instantiates the Fileconfig-derived configs nor calls any core function.
# Linking the `core` library instead would drag in core/web_server.o +
# stratum_server.o, which reference merged/payout/hashrate/ltc symbols (the
# self-link tangle that forces c2pool-btc to drag in ltc/payout/merged) and
# would pull Phase B forward. We therefore add ONLY yaml-cpp (header path).
# EXE-WIRE slice: main_dgb.cpp drives the LIVE header-only chain-score path
# (dgb::ShareTracker::score, #132/#134) + make_coin_params; it never constructs
# the abstract dgb::NodeImpl, so node.cpp (the run-loop TU that references core
# web_server/stratum -> payout/merged/hashrate/ltc, i.e. the Phase B self-link
# tangle AND merged-mining = DOGE aux, which is NOT in the V36 default DGB
# build) is intentionally NOT compiled in. core is an OBJECT lib (links ALL its
# objects unconditionally, incl. web_server/stratum), so linking it forces that
# whole tangle; we therefore do NOT link core. We compile ONLY core/uint256.cpp
# directly (base_uint symbols the header-only ScoreT/hashrate-hex path needs) -
# additive, no other target touched - and link nothing beyond yaml-cpp(header)/
# json/Boost. Per-coin isolation held. The embedded run-loop (NodeBridge over
# digibyted P2P + Stratum) and its pool-runtime link land in a later Phase B
# slice.
# RUN-LOOP slice (#82): main_dgb.cpp --run now constructs dgb::Config + the
# dgb::Node sharechain peer (pool::NodeBridge<NodeImpl,...>) and binds its P2P
# listener, so the exe must link the real dgb pool runtime — not just the
# header-only score path. We link the `dgb` OBJECT lib (node.cpp + protocol
# handlers) and the shared core/pool/sharechain/storage base it sits on,
# mirroring the c2pool-btc link set. c2pool_merged_mining is pulled for SYMBOL
# RESOLUTION of the core web_server/stratum tangle ONLY (same reason c2pool-btc
# links it) — it does NOT enable -DAUX_DOGE; DGB default build stays standalone
# (no DOGE aux). core provides core/uint256.cpp, so the explicit source is
# dropped to avoid a duplicate-symbol link. Per-coin isolation holds: only the
# c2pool-dgb target stanza changes.
add_executable(c2pool-dgb main_dgb.cpp)
c2pool_wire_version(c2pool-dgb)
# ── SLICE 2: arm --merged DOGE (DGB-as-DOGE-parent embedded merged mining) ──────
# AUX_DOGE ON for THIS TARGET ONLY (target_compile_definitions, not the global
# option() which would leak the macro across every coin lane and break per-coin
# isolation). It compiles in main_dgb.cpp's #ifdef AUX_DOGE arm — the embedded
# DOGE aux backend standup (mm_manager + doge::coin::AuxChainEmbedded PRIMARY +
# CoinBroadcaster header sync) that feeds the #1413 DGBWorkSource coinbase-commit
# seams. The dgb OBJECT libs stay compiled without the macro (main_dgb never
# ODR-uses node.hpp::bind_aux_doge_parsers), so only this TU changes. ltc_coin is
# added because the shared src/impl/doge aux module (header-only) is templated on
# ltc::coin types (Mempool/Transaction/BlockHeaderType/parse_doge_*) whose
# out-of-line defs live there; CoinBroadcaster/MergedMiningManager/AuxChainRPC
# already resolve via c2pool_merged_mining (linked above). No shared-base edit;
# only the c2pool-dgb stanza changes.
target_compile_definitions(c2pool-dgb PRIVATE AUX_DOGE)
target_link_libraries(c2pool-dgb
    c2pool_payout
    c2pool_merged_mining  # MergedMiningManager / CoinBroadcaster / AuxChainRPC (+ core web_server tangle)
    c2pool_hashrate
    core
    dgb        # DGB pool-layer OBJECT lib: node.cpp NodeImpl + protocol handlers
    dgb_coin   # DGB coin-layer: embedded P2P + mempool + transaction ctors
    dgb_stratum  # DGB miner-facing IWorkSource (DGBWorkSource) — #82 stratum standup
    ltc_coin   # SLICE 2: DOGE aux backend reuses ltc::coin Mempool/Transaction/parse (embedded DOGE-on-DGB)
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
# c2pool-bch: Bitcoin Cash (SHA256d standalone parent, V36) — EXE-WIRE slice.
# Closes the "no runnable c2pool-bch entrypoint" gap (integrator 2026-06-18):
# the M5 lane was pure state-machine + ctest with no main_bch.cpp. Mirrors the
# c2pool-dgb add_executable shape but is even leaner: main_bch.cpp drives the
# LIVE header-only ABLA template-budget path (impl/bch/coin/abla.hpp, 1:1 BCHN
# consensus/abla.cpp port). abla.hpp is std-only (no core/yaml/uint256/leveldb),
# so this target links NOTHING beyond the standard runtime — it never drags in
# the core OBJECT-lib web_server/stratum tangle that forces c2pool-btc to pull
# ltc/payout/merged. The global src/ include path resolves <impl/bch/...>. The
# P2P IBD run-loop (coin/p2p_node.cpp read-only sync vs VM300 .110:8333) and its
# live numbers are the NEXT --ibd slice; kept separate so this lands additive.
# Per-coin isolation held: src/impl/bch only, no shared-base/core edits.
add_executable(c2pool-bch
    main_bch.cpp
    # BCH coin impl TUs (M3 deferred impl_bch reg, now forced by --ibd harness
    # needing to LINK bch:: symbols). Compiled directly into the target, exactly
    # as the bch tests add coin/transaction.cpp; per-coin isolation holds.
    ${CMAKE_SOURCE_DIR}/src/impl/bch/config_coin.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/config_pool.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/transaction.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/p2p_connection.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/p2p_node.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/coin_node.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/coin/rpc.cpp
    # M5 pool-node body TUs: NodeImpl out-of-line methods (node.cpp) + the two
    # p2pool p2p protocol dispatchers (Legacy/Actual handle_message_* family) +
    # the stratum work source. These define the previously-undefined NodeImpl::
    # and protocol symbols so the --pool path LINKS. Per-coin isolation holds
    # (src/impl/bch only); compiled directly into the target like the coin TUs.
    ${CMAKE_SOURCE_DIR}/src/impl/bch/node.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/protocol_actual.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/protocol_legacy.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bch/stratum/work_source.cpp
)
c2pool_wire_version(c2pool-bch)
# --ibd RUN-LOOP slice (integrator 2026-06-18): the read-only headers-first IBD
# harness stands up EmbeddedDaemon over its P2P front-end (NodeP2P/HeaderChain/
# Timer), which pulls the core OBJECT-lib + Boost.Asio. Adding ONLY these link
# deps (core + btclibs + yaml-cpp + json + Boost), matching the c2pool-dgb tier,
# is SAFE-ADDITIVE on this target (integrator explicitly cleared it): no shared-
# base/core SOURCE edit, src/impl/bch headers only, per-coin isolation held. The
# --selftest path remains the std-only ABLA budget driver. core is an OBJECT lib
# so it links all its objects (incl. web_server/stratum) — those symbols already
# resolve in the full c2pool target; we depend on the same set here.
target_link_libraries(c2pool-bch
    # OBJECT-lib SCC direct-naming (#22/#39): core is monolithic; its stratum_server/
    # web_server objects reference the whole pool/payout/merged/hashrate/storage/
    # difficulty SCC, so every core consumer names the full set. Identical to the
    # bch test link set; merged is the shared core SCC (BCH never invokes it), NOT
    # BCH-specific merged-mining logic -> per-coin isolation holds.
    core pool sharechain
    c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)

# c2pool-dash: DASH (X11 standalone parent, older-than-v35 -> V36) — EXE-WIRE
# slice 2 (integrator 2026-06-23, stacked on launcher slice 1 #387). Closes the
# "DASH is impl-files-only, not runnable" gap: slice 1 registered DASH in the
# unified dispatch; this gives DASH its own executable driving the REAL header-
# only consensus path (make_coin_params + X11 PoW + subsidy). Mirrors the
# c2pool-bch --selftest tier: main_dash.cpp + the dash_x11 sph lib; params/
# subsidy/utxo_adapter are header-only. Block submission (won-block dual-path
# broadcaster: dashd-RPC submitblock + embedded P2P relay) is DEFERRED to the
# next stacked slice and is an explicit, labelled --run stub (NOT silent). The
# core OBJECT-lib link set matches c2pool-bch/the dash tests (core monolith SCC
# direct-naming, #22/#39); per-coin isolation held: src/impl/dash only, no
# shared-base/core SOURCE edit, dashd RPC fallback untouched.
add_executable(c2pool-dash main_dash.cpp)
c2pool_wire_version(c2pool-dash)
target_link_libraries(c2pool-dash
    core pool sharechain
    c2pool_node_enhanced  # dash-dashboard: header-only EnhancedC2PoolNodeT (impl/dash/enhanced_node.hpp)
                          # -> the core::IMiningNode core::WebServer takes. INTERFACE lib; its deps
                          # (core / c2pool_hashrate / c2pool_difficulty / c2pool_storage) are already listed.
    dash       # S8-p2p: sharechain pool-node OBJECT lib (NodeImpl + Legacy/Actual dispatch, node.cpp)
    c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
    dash_x11   # DASH X11 PoW sph reference (BLAKE->...->ECHO), additive static lib
    dash_rpc   # launcher slice-3: external-dashd-RPC client (submitblock fallback)
    dash_stratum  # S8: DASHWorkSource IWorkSource bodies (stratum accept-loop caller)
    dash_block_replay  # E1: coin/vendor/blockencodings.cpp — the coin-network P2P Handler
                       # (cmpctblock codec) the opt-in CoinClient instantiates ODR-uses
                       # CBlockHeaderAndShortTxIDs::FillShortTxIDSelector()
    dash_bls_verify    # E1 Phase-L: real type-6 quorum-commitment BLS verify
                       # (make_commitment_bls_verifier -> set_bls_verify_fn seam).
                       # R3: also verify_govvote_operator_sig (governance-vote BLS
                       # operator-key verify, daemonless superblock serving).
                       # Carries the C2POOL_DASH_BLS define + dashbls libs PUBLIC
                       # when the backend was found; fail-closed stub otherwise.
    dash_scriptcheck   # PR-C4: consensus-exact CheckInputScripts over the C1 fold
                       # view (dashcore interpreter vendored as a hidden-visibility
                       # .so exporting only the c2pool_dash_* C API). The check
                       # is ON by default once an --embedded-utxo view or the fold
                       # is live; --embedded-fold-checkscripts=false turns it off
                       # (resolve_checkscripts_arm, impl/dash/coin/checkscripts_policy.hpp).
    core_utxo          # S2: dumptxoutset pin / import / open of the full UTXO set
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
# A BLS-dark c2pool-dash must not finish its build silently (#1671): the
# configure-time STATUS line in the root CMakeLists scrolls away long before
# the link, so repeat it as the last line of the c2pool-dash build.
if(NOT C2POOL_DASH_BLS_AVAILABLE AND NOT C2POOL_DASH_ALLOW_NO_BLS)
    # The target itself fails (other targets build): a bls=stub c2pool-dash
    # refuses a daemonless --run, so building one by accident only produces a
    # node that will not start. Opt out explicitly for a dashd-attached node or
    # CI's stub-honesty gate.
    add_custom_target(c2pool_dash_requires_bls
        COMMAND ${CMAKE_COMMAND} -E echo
            "ERROR: c2pool-dash needs dashbls. Build it once with scripts/build_dashbls.sh $HOME/.c2pool-deps/dashbls (picked up automatically on a fresh configure) or configure with -DC2POOL_DASH_BLS=ON -DDASHBLS_ROOT=<prefix>; see README: Dash: build with BLS. Only for a dashd-attached node or CI: -DC2POOL_DASH_ALLOW_NO_BLS=ON."
        COMMAND ${CMAKE_COMMAND} -E false
        VERBATIM)
    add_dependencies(c2pool-dash c2pool_dash_requires_bls)
    message(STATUS "c2pool-dash: dashbls not linked (C2POOL_DASH_BLS=${C2POOL_DASH_BLS}) and C2POOL_DASH_ALLOW_NO_BLS=OFF -- building the c2pool-dash target will FAIL (other targets are unaffected)")
endif()
if(NOT C2POOL_DASH_BLS_AVAILABLE)
    add_custom_command(TARGET c2pool-dash POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E echo
                "WARNING: c2pool-dash was built WITHOUT dashbls (bls=stub). A daemonless c2pool-dash --run refuses to start on this binary. Rebuild with -DC2POOL_DASH_BLS=ON -DDASHBLS_ROOT=<prefix> (scripts/build_dashbls.sh; README: Dash: build with BLS)."
        VERBATIM)
endif()

# c2pool-bip110: Bitcoin Knots BLAKE2b hard fork (BIP-110) — M1 EMBEDDED lane.
# BIP-110 swaps Bitcoin's SHA256d PoW for the BLAKE2b commitment pipeline
# (src/impl/bip110/pow.hpp) at Blake2bHeight=961640 and caps block weight (RDTS).
# M1 is the daemonless SPV header-follower: main_bip110.cpp --run --coin-p2p-
# discover dials NODE_BLAKE2B (bit 28) peers, downloads v2 headers, and follows
# the BLAKE2b fork chain past 961640 (NO Knots/bitcoind daemon), like the
# embedded BTC lane. --selftest keeps the live BLAKE2b KAT arm.
# It links the bip110_coin SPV lane (cloned from btc/coin) on top of the shared
# core/pool/sharechain base — the same core OBJECT-lib web_server/stratum symbol
# tangle that forces c2pool-btc to pull ltc/payout/merged is resolved by
# mirroring that link set (documented risk; isolation is held by the per-binary
# __C2POOL_COIN_BIP110__ define, NOT the link closure). blake2b.c is compiled
# into the exe (pow.hpp inline callers resolve bip110_blake2b at final link);
# core provides uint256.cpp so it is NOT compiled a second time here. No shared-
# base/core SOURCE edit; no other lane touched; per-coin isolation holds. Mining
# (164-byte template assembly / Knots-GBT backend) is M2+, untouched here.
add_executable(c2pool-bip110
    main_bip110.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/stratum/work_source.cpp
    # M3 sharechain MINT lane (behind --bip110-sharechain; default OFF): the
    # namespace-copied sharechain node + single-protocol v36-genesis bridge +
    # c2pool protocol handler. main_bip110 references bip110::pool::Node (ctor,
    # listen, broadcast_share, notify_local_share, register_template_txs,
    # start_outbound_connections) which are DEFINED in these TUs — same set the
    # bip110_pool_node_compile KAT links. Dormant unless the flag is passed.
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/pool/node.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/pool/protocol_actual.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
)
c2pool_wire_version(c2pool-bip110)
target_compile_definitions(c2pool-bip110 PRIVATE
    __C2POOL_COIN_BIP110__=1
)
target_link_libraries(c2pool-bip110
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

# Linux release packages (release.yml, linux job): each of these six binaries
# ships at the root of its tarball with its shared-library closure in lib/, so
# the loader must look in $ORIGIN/lib (cmake/LinuxPackageRunpath.cmake).
foreach (_pkg_exe c2pool-ltc c2pool-btc c2pool-dgb c2pool-bch c2pool-dash c2pool-bip110)
    c2pool_linux_package_runpath(${_pkg_exe} "$ORIGIN/lib")
endforeach()

# Dashboard assets: the shared coin-generic WebServer serves the web-static/
# frontend from a CWD-relative "web-static" dir (core::WebServer::set_dashboard_dir,
# same convention btc/dgb/dash use — no lane compiles it into the binary). On the
# fleet the DEPLOY pairs a web-static copied from this commit next to the binary;
# for LOCAL runs / curl verification, mirror the repo's web-static next to the
# built c2pool-bip110 so "/" resolves to the HTML dashboard from the build dir.
# c2pool-bip110-scoped, additive, build-only — touches no other lane.
add_custom_command(TARGET c2pool-bip110 POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_SOURCE_DIR}/web-static
        $<TARGET_FILE_DIR:c2pool-bip110>/web-static
    COMMENT "c2pool-bip110: staging web-static dashboard assets next to the binary"
)

# bip110_blake2b_kat: the KILLER known-answer test for the BIP-110 lane.
#   (A) BLAKE2b primitive vs the RFC 7693 vector; (B) the full BIP-110 block-
#   hash pipeline reproduces the CANONICAL block hash of two REAL BIP-110 chain
#   blocks (961640, 963396) byte-for-byte and 961640 satisfies its nBits.
# Same lean, isolated link set as c2pool-bip110.
add_executable(bip110_blake2b_kat
    bip110_blake2b_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
    ${CMAKE_SOURCE_DIR}/src/core/uint256.cpp
)
target_compile_definitions(bip110_blake2b_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_blake2b_kat
    btclibs
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
add_test(NAME bip110_blake2b_kat COMMAND bip110_blake2b_kat)

# bip110_m2_workshape_kat: the KILLER KAT for BIP-110 M2 mining.
#   (A) the Stratum-v1 BLAKE2b work-shape (pseudoheader.hpp SSOT) reproduces the
#       CANONICAL block hash of live fork block 961640 via the 80-byte profile-0
#       buffer (wire coinb1 h2 + extranonce); (B) a coinbase-only job is built,
#       CPU-ground to a trivial local target, submitted, and the reassembled
#       164-byte v2 header || varint || coinbase re-hashes to the SAME PoW ==
#       byte-exact serialization (the submit-roundtrip proof; R2 nonce split +
#       R10 zero-flags pinned). Same lean, isolated link set as the M1 KAT.
add_executable(bip110_m2_workshape_kat
    bip110_m2_workshape_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
    ${CMAKE_SOURCE_DIR}/src/core/uint256.cpp
)
target_compile_definitions(bip110_m2_workshape_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_m2_workshape_kat
    btclibs
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
add_test(NAME bip110_m2_workshape_kat COMMAND bip110_m2_workshape_kat)

# bip110_m3_serving_kat: the KILLER KAT for BIP-110 M3 daemonless mempool
# tx-serving. Network-free reward-safety proof over block_assembler.hpp +
# template_builder.hpp: CPFP package selection with topological parent-before-
# child ordering, fail-closed exclusion of an unpriced-parent child and an
# over-weight tx, coinbasevalue == subsidy + Σ(fees) to the satoshi, and the
# txid-merkle / witness-commitment SSOT. A failure is a money-path defect.
# Also (7) the stratum latency refresh on Bip110WorkSource's worker registry,
# which needs the work source TU (and blake2b.c for its pow.hpp callers). FOLDED
# into this EXISTING allowlisted target rather than a new add_executable -- a new
# one would silently report "Not Run" (see merged PR #868).
# Also (17) the work a miner gets on an EMPTY share chain with mempool serving
# on: a real core::StratumServer on 127.0.0.1, an empty ShareTracker behind the
# PPLNS producer; with a priced tx the sharechain job is mineable and
# coinbase-only. (18) a stratum submit mints the genesis share through the
# production seams (mint_submitted_share / job_ref_hash) on a real Node.
# Also (19): with the share chain on, a job waits for the miner's login, an
# empty login is refused, and a share on either arm carries the payout its
# job's coinbase ref committed; the won-block arm reports the share minted on
# the block after the submit fn and the mint, and a report that throws leaves
# the submit accepted.
# Also (18r) and (22): the round segments of found blocks (#1830) -- the seams
# of sharechain_wiring.hpp on the real Node, the sharechain walk against a fake
# lookup, and the recorder against a fake chain and a LevelDB; (23): the
# ordered round-record queue over a test node and a LevelDB recorder.
# Also (22, bip110_stale_info_kat.cpp): the node's own orphan/DOA report
# (stale_info): the ledger, and a real Node whose job after an orphan commits
# 253 and whose share carries it.
# Also (24, bip110_found_block_kat.cpp): a block solved by a share of the pool:
# the finder's block and a peer's, relayed once and recorded once, on real Nodes.
add_executable(bip110_m3_serving_kat
    bip110_m3_serving_kat.cpp
    bip110_relay_template_kat.cpp
    bip110_template_finality_kat.cpp
    bip110_round_split_kat.cpp
    bip110_stale_info_kat.cpp
    bip110_found_block_kat.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/stratum/work_source.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/crypto/blake2b.c
    # (18) a real bip110::pool::Node behind the production sharechain seams.
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/pool/node.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/bip110/pool/protocol_actual.cpp
)
# C2POOL_BIP110_TEST_SEAMS: PoolConfig::override_max_target exists (an easier
# share floor for (18)). Test targets only; main_bip110.cpp refuses to compile
# with it. Every TU of this target sees the same max_target().
target_compile_definitions(bip110_m3_serving_kat PRIVATE __C2POOL_COIN_BIP110__=1 C2POOL_BIP110_TEST_SEAMS=1
    BIP110_STALE_KAT_SRC="${CMAKE_SOURCE_DIR}/src")
target_link_libraries(bip110_m3_serving_kat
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
    Threads::Threads
)
add_test(NAME bip110_m3_serving_kat COMMAND bip110_m3_serving_kat)


# bip110_broadcaster_kat: M3 PR-C2 addrman-backed FOUND-BLOCK fan-out. Network-
# free red/green over coin/broadcaster.hpp + broadcaster_full.hpp: discover
# dedupe/cap/primary-exclude, prune_dead + backoff, submit_block_raw_all fans to
# every live slot, and the dual-arm on_block_found verdict (ARM A embedded fan-
# out + ARM B primary relay; reached_network iff >=1 arm placed the block). The
# money property: a won block reaches the whole reachable NODE_BLAKE2B set, not a
# single submit, and never silently drops when both arms fail.
add_executable(bip110_broadcaster_kat
    bip110_broadcaster_kat.cpp
    bip110_host_port_args_kat.cpp   # #965 --peer/--http/--sharechain-addnode split pins
)
target_compile_definitions(bip110_broadcaster_kat PRIVATE __C2POOL_COIN_BIP110__=1)
target_link_libraries(bip110_broadcaster_kat
    bip110_coin
    c2pool_payout
    c2pool_merged_mining
    c2pool_hashrate
    core
    pool
    sharechain
    c2pool_storage
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
add_test(NAME bip110_broadcaster_kat COMMAND bip110_broadcaster_kat)

# KAT: pre-anchor header-backfill PARALLEL GETHEADERS WINDOW (extends #1263 /
# task #151; base PR #1278). Drives the real BulkFetchLane header lane against a
# scripted peer set: RED (window=1, no disconnect) serializes/wedges on a silent
# peer; GREEN (window=N + event refill + disconnect-and-redial) completes. Links
# the same DASH library set as c2pool-dash (header lane pulls block_producer /
# header_chain / x11 / block-replay; BLS carried for the shared object graph).
add_executable(dash_hdr_backfill_window_kat dash_hdr_backfill_window_kat.cpp)
target_link_libraries(dash_hdr_backfill_window_kat
    core pool sharechain
    c2pool_node_enhanced
    dash
    c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
    dash_x11
    dash_rpc
    dash_stratum
    dash_block_replay
    dash_bls_verify
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
add_test(NAME dash_hdr_backfill_window_kat COMMAND dash_hdr_backfill_window_kat)

# #154 daemonless bulk-fetch dashd-parity KAT (LEVER 1 protected-local primary
# stays bulk-eligible; LEVER 2 throughput-weighted per-peer inflight) is NOT a
# standalone target here: it was folded into the already-allowlisted
# test/test_dash_p2p_node gtest target as test_dash_bulk_local_primary_kat.cpp
# so CI's "Build tests" --target list actually compiles+runs it. A standalone
# executable was never in the allowlist and became a NOT_BUILT/"Not Run" CTest
# sentinel that red the suite (the #769 unregistered-KAT class).
# KAT: DASHD-FREE self-validated own-set tx serving (successor to #1318). Pure
# red/green over two header-only units with NO node and NO daemon: the
# mempool-validity classifier (Window-1 dashd-ahead propagation -> demoted to
# measurement, does not reset the clean run) and the serve-time internal-
# consistency referee (own-state self-validation: coinbase fee-exact, no
# intra-set double-spend, fee_fold_proven) that decides own-set serving with
# ZERO dashd calls. Links the same DASH library set as c2pool-dash.
add_executable(dash_tx_serve_self_validation_kat dash_tx_serve_self_validation_kat.cpp)
target_link_libraries(dash_tx_serve_self_validation_kat
    core pool sharechain
    c2pool_node_enhanced
    dash
    c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
    dash_x11
    dash_rpc
    dash_stratum
    dash_block_replay
    dash_bls_verify
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
add_test(NAME dash_tx_serve_self_validation_kat COMMAND dash_tx_serve_self_validation_kat)

# dial_lifetime_guard_kat: CORE dial/accept-teardown UAF guard mechanism
# (coin-agnostic; the shared mechanism every coin now relies on after the all-coin
# set_lifetime migration). Drives REAL core::Factory<Client> and
# Factory<Server,Client> shapes and asserts set_lifetime ARMS the explicit
# strong-ref guard, that the pre-fix skip is reproducible, and that a redial-freed
# node stays alive for make_socket's dynamic_cast. Links only core (+ the shared
# object graph). KAT is necessary NOT sufficient — the real gate is each coin's
# runtime lifetime_armed() assert on the REAL node + the live soak.
add_executable(dial_lifetime_guard_kat dial_lifetime_guard_kat.cpp)
target_link_libraries(dial_lifetime_guard_kat
    core
    c2pool_payout c2pool_merged_mining c2pool_hashrate
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
    ${SECP256K1_LIBRARIES}
    Threads::Threads
)
add_test(NAME dial_lifetime_guard_kat COMMAND dial_lifetime_guard_kat)

# dash_explorer_json_kat — KAT for the read-only /api/explorer getblock body
# decode (dash::coin::block_to_explorer_json): DIP4 CbTx type/extraPayload +
# masternode-payee X-address + txid. Decode-only, no node/network.
add_executable(dash_explorer_json_kat dash_explorer_json_kat.cpp)
target_link_libraries(dash_explorer_json_kat
    core pool sharechain
    c2pool_node_enhanced
    dash
    c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage c2pool_difficulty
    dash_x11
    dash_rpc
    dash_stratum
    dash_block_replay
    dash_bls_verify
    btclibs
    yaml-cpp::yaml-cpp
    nlohmann_json::nlohmann_json
    ${Boost_LIBRARIES}
)
add_test(NAME dash_explorer_json_kat COMMAND dash_explorer_json_kat)

# ---- Control-plane M0: money-gate KAT (Qt-free sibling of test_reward_safe_launch)
# The settings-file loader + param catalog are self-contained (stdlib only), so
# this test compiles them directly rather than dragging the full core object lib
# (and its boost/zmq/leveldb deps) into a config-only unit test.
add_executable(test_reward_safe_file
    test_reward_safe_file.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/settings_file.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/param_catalog.cpp)
target_include_directories(test_reward_safe_file PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core)
add_test(NAME test_reward_safe_file COMMAND test_reward_safe_file)

# ---- Control-plane M0b: catalog-driven CLI scanner unit test. Same config-only
# link shape as test_reward_safe_file (core settings TUs compiled directly, no
# boost/zmq/leveldb). Kills the tracker-under-mark precedence risk mechanically:
# iterates every catalog alias of every binary and asserts scan_cli marks it.
add_executable(test_settings_cli_scan
    test_settings_cli_scan.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/settings_cli.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/settings_file.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/param_catalog.cpp)
target_include_directories(test_settings_cli_scan PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/..)
add_test(NAME test_settings_cli_scan COMMAND test_settings_cli_scan)

# ---- Control-plane M1 (SAFE half): config-endpoint KAT. Same config-only link
# shape (settings + catalog + config_endpoint TUs compiled directly, plus the
# address-validator and logger TUs the live money gate reaches into).
# Exercises resolved_config_json,
# catalog_schema_json, and the DORMANT validate_apply_batch oracle, plus the
# cross-check that the core referee invariant agrees with the DASH
# resolve_good_citizen_tx_serve resolver (pure/inline header -> no impl link).
add_executable(test_config_endpoint
    test_config_endpoint.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/config_endpoint.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/settings_file.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/param_catalog.cpp
    # The money gate in validate_apply_batch constructs a real
    # c2pool::address::BlockchainAddressValidator and calls
    # validate_address_multi(), so the validator TU (and the logger TU its
    # LOG_DEBUG_* category gate reads) must be part of THIS link, not just of
    # the `core` object library the coin binaries use.
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/address_validator.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/log.cpp)
target_include_directories(test_config_endpoint PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/.. ${CMAKE_CURRENT_SOURCE_DIR}/../core)
# btclibs: DecodeBase58Check/hash for the base58check address paths.
# Boost log/log_setup/thread/filesystem: the logger TU above.
target_link_libraries(test_config_endpoint PRIVATE nlohmann_json::nlohmann_json
    btclibs Boost::log Boost::log_setup Boost::thread Boost::filesystem)
add_test(NAME test_config_endpoint COMMAND test_config_endpoint)

# ---- Control-plane M0b: GOLDEN no-file==today resolved-config gate + the
# unknown-flag and money-gate end-to-end negatives, run against the built
# coin binaries.
#
# The gate is meaningful ONLY where the 5 coin binaries are actually built. The
# sanitizer lane builds the test suite but NOT the coin binaries, so it would
# fail-close here ("no coin binaries -- instrument-validity floor"). Gate the
# ctest REGISTRATION on a build-configuration option instead of on a runtime
# "if file missing then skip": the sanitizer lane configures with
# -DC2POOL_GOLDEN_RESOLVED_CONFIG_GATE=OFF, so the test is cleanly ABSENT there
# (not a fail-close, not a fake pass). Everywhere else it defaults ON, is
# PRESENT, and -- because ci/golden_resolved_config.sh requires ALL 5 coin
# binaries in verify mode -- FAILS if any coin binary is missing or a vector
# diverges. This encodes the leg distinction on target/build presence, never on
# a per-file skip that could vacuously green the release leg.
option(C2POOL_GOLDEN_RESOLVED_CONFIG_GATE
       "Register the golden resolved-config ctest (requires the 5 coin binaries to be built)" ON)
if(UNIX AND C2POOL_GOLDEN_RESOLVED_CONFIG_GATE)
    add_test(NAME golden_resolved_config
             COMMAND ${CMAKE_COMMAND} -E env bash
                     ${CMAKE_SOURCE_DIR}/ci/golden_resolved_config.sh
                     $<TARGET_FILE_DIR:c2pool-dash>)
endif()

# ---- Control-plane M0: catalog-completeness tripwire (anti-drift, runs offline)
# Also wired as a GitHub Actions step so it runs on every PR without a build.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
    add_test(NAME param_catalog_completeness
             COMMAND ${Python3_EXECUTABLE}
                     ${CMAKE_SOURCE_DIR}/ci/check_param_catalog.py)
endif()

# Windows: Boost.Asio requires Winsock libraries; /bigobj for large translation units
if(WIN32)
    target_link_libraries(c2pool ws2_32 mswsock bcrypt dbghelp)
    target_link_libraries(c2pool_enhanced ws2_32 mswsock bcrypt dbghelp)
    target_link_libraries(c2pool-ltc ws2_32 mswsock bcrypt dbghelp)
endif()
if(MSVC)
    target_compile_options(c2pool PRIVATE /bigobj)
    target_compile_options(c2pool_enhanced PRIVATE /bigobj)
    target_compile_options(c2pool-ltc PRIVATE /bigobj)
    # Match Linux 8MB stack (MSVC default is 1MB — deep share validation can overflow)
    target_link_options(c2pool PRIVATE /STACK:8388608)
    target_link_options(c2pool_enhanced PRIVATE /STACK:8388608)
    target_link_options(c2pool-ltc PRIVATE /STACK:8388608)
endif()

# Test applications
add_executable(test_ltc_node test_ltc_node.cpp)
target_link_libraries(test_ltc_node core ltc)
target_link_libraries(test_ltc_node c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)  # OBJECT-lib SCC direct-naming (#22/#39)
target_link_libraries(test_ltc_node nlohmann_json::nlohmann_json)

# ── KAT: emergency fallback re-arm (docs/coin-peer-manager-rearm.md) ──
add_executable(coin_peer_rearm_kat coin_peer_rearm_kat.cpp)
target_link_libraries(coin_peer_rearm_kat core ltc)
target_link_libraries(coin_peer_rearm_kat c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)
target_link_libraries(coin_peer_rearm_kat nlohmann_json::nlohmann_json)
add_test(NAME coin_peer_rearm_kat COMMAND coin_peer_rearm_kat)

# ── KAT: DNS seed rounds never block the io_context (field freeze, 2026-11-15) ──
# A getaddrinfo() interposer serves slow, NXDOMAIN and hung fake seeds; a 100 ms
# timer must keep its cadence while every coin's peer manager resolves them from
# start() in an io handler, from the emergency re-arm (60 s floor), and before
# the loop runs; a round in flight at stop() or destruction is never delivered
# (mode stop; its destroy legs need ASan to show a failure). Linux only: the
# interposer needs ELF symbol preemption and dlsym(RTLD_NEXT).
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(coin_peer_dns_offthread_kat coin_peer_dns_offthread_kat.cpp)
    target_link_libraries(coin_peer_dns_offthread_kat core ltc)
    target_link_libraries(coin_peer_dns_offthread_kat c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)
    target_link_libraries(coin_peer_dns_offthread_kat nlohmann_json::nlohmann_json ${CMAKE_DL_LIBS})
    foreach(mode start emergency preloop stop)
        add_test(NAME coin_peer_dns_offthread_${mode} COMMAND coin_peer_dns_offthread_kat ${mode})
        set_tests_properties(coin_peer_dns_offthread_${mode} PROPERTIES TIMEOUT 600)
    endforeach()
endif()

# ── KAT: LTC/DOGE coin-daemon net identity incl. --regtest (G3a node-in-the-loop) ──
# ltc_doge_chain_net.hpp is pure policy (standard library only) -> links nothing.
add_executable(ltc_doge_regtest_net_kat ltc_doge_regtest_net_kat.cpp)
target_include_directories(ltc_doge_regtest_net_kat PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_compile_definitions(ltc_doge_regtest_net_kat PRIVATE MAIN_LTC_CPP="${CMAKE_SOURCE_DIR}/src/c2pool/main_ltc.cpp")
add_test(NAME ltc_doge_regtest_net_kat COMMAND ltc_doge_regtest_net_kat)
# Behaviour: c2pool-ltc --regtest --help exits 0 (the real argument loop).
if(UNIX)
  add_test(NAME ltc_regtest_flag_parses
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/ltc_regtest_flag_parses.sh $<TARGET_FILE:c2pool-ltc>)
  set_tests_properties(ltc_regtest_flag_parses PROPERTIES SKIP_RETURN_CODE 77)
endif()

# Behaviour: c2pool-bch --pool stopped by SIGTERM or SIGINT exits 0 through the
# shutdown flush in bch::standup_pool_run (the stat log is written). Regtest,
# loopback only; the coin peer is a closed port.
if(UNIX)
  add_test(NAME bch_stop_signal_flush
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/bch_stop_signal_flush.sh $<TARGET_FILE:c2pool-bch>)
  set_tests_properties(bch_stop_signal_flush PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 240)
endif()

# ── c2pool-ltc explorer on by default; off by config or --no-explorer ──
# The resolution and the main_ltc.cpp pins are in share_test
# (src/impl/ltc/test/ltc_explorer_setting_test.cpp).
# Behaviour: the binary takes both flags; start.sh's ltc arm follows the setting.
if(UNIX)
  add_test(NAME ltc_explorer_flag_parses
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/ltc_explorer_flag_parses.sh $<TARGET_FILE:c2pool-ltc>)
  add_test(NAME ltc_start_sh_explorer
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/ltc_start_sh_explorer.sh ${CMAKE_SOURCE_DIR}/start.sh)
  set_tests_properties(ltc_explorer_flag_parses ltc_start_sh_explorer PROPERTIES SKIP_RETURN_CODE 77)
endif()

# ── KAT: PR-0 ARRIVAL INSTRUMENTATION schema (dashd-cut coin-P2P foundation) ──
# Locks the OffEmbeddedWindow arrival/fold split invariant
# (arrival_ms + fold_ms == window_ms) and the per-peer per-datum-class
# DeliveryLatencyEwma update. arrival_timing.hpp is pure policy (header-only, no
# node, no daemon, standard library only), so this target links NOTHING and
# still exercises the schema the stacked coin-P2P PRs consume. Built under
# -DC2POOL_DASH_BLS=ON like the rest of the dash suite; it carries no BLS symbols.
add_executable(dash_arrival_instrumentation_kat dash_arrival_instrumentation_kat.cpp)
add_test(NAME dash_arrival_instrumentation_kat COMMAND dash_arrival_instrumentation_kat)

# -- KAT: PR-1 LATENCY-AWARE PEER SCORING (dashd-cut coin-P2P stack) --
# Exercises the REAL dash::coin::DashPeerInfo::compute_score(): flag OFF is
# byte-identical to master (latency term == 0), flag ON adds a bounded/clamped
# tie-breaker so the faster deliverer ranks up. coin_peer_manager.hpp is a
# header-only dash coin leaf; it needs the core lib for NetService + the JSON
# header it includes. Built under -DC2POOL_DASH_BLS=ON; carries no BLS symbols.
add_executable(dash_latency_scoring_kat dash_latency_scoring_kat.cpp)
target_link_libraries(dash_latency_scoring_kat core ltc c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)
target_link_libraries(dash_latency_scoring_kat nlohmann_json::nlohmann_json)
add_test(NAME dash_latency_scoring_kat COMMAND dash_latency_scoring_kat)
# ── KAT: PR-2 RACE THE FRESHEST DATUM (dashd-cut coin-P2P stack) ──
# Locks (1) select_race_targets() naming the K fastest-scored CanServeBlocks
# peers in DISTINCT netgroups (width<=1 == single carrier == today), and
# (2) FreshDatumRaceInflight first-VALID-wins + single-flight dedup: the fold
# self-check is licensed EXACTLY ONCE, duplicate racer copies are dropped, an
# invalid copy with a sibling outstanding keeps racing, and the last racer
# failing is fail-closed. fresh_datum_race.hpp is pure policy (header-only, no
# node, no daemon, standard library only), so this target links NOTHING and
# still exercises the reward-safety contract the wiring depends on. Built under
# -DC2POOL_DASH_BLS=ON like the rest of the dash suite; carries no BLS symbols.
add_executable(dash_fresh_datum_race_kat dash_fresh_datum_race_kat.cpp)
add_test(NAME dash_fresh_datum_race_kat COMMAND dash_fresh_datum_race_kat)
# ── KAT: PR-3 PROACTIVE PEER ROTATION policy (dashd-cut coin-P2P foundation) ──
# Locks the proactive-rotation decision invariants — primary/protected-local
# NEVER retired (#147), retirement picks the SLOWEST measured CanServeBlocks
# server (#148), and the cadence is bounded (default-OFF => never). Runs over the
# pure header proactive_rotation_policy.hpp (header-only, no node, no daemon,
# standard library only), the EXACT logic the shipped maybe_proactive_rotate
# calls, so this target links NOTHING and still exercises the real path. Built
# under -DC2POOL_DASH_BLS=ON like the rest of the dash suite; no BLS symbols.
add_executable(dash_proactive_rotation_kat dash_proactive_rotation_kat.cpp)
add_test(NAME dash_proactive_rotation_kat COMMAND dash_proactive_rotation_kat)
# ── KAT: PR-4 ASN / GEO DIVERSITY (dashd-cut coin-P2P racing tier) ──
# Locks the bundled ASN-prefix group assignment (peer_asn/peer_asn_group) and
# the race-set diversity objective (enforce_asn_diversity: top-N span >= 2 ASNs).
# asn_diversity.hpp is pure policy (header-only, no node, no daemon, boost::asio
# address parsing only), so this target links NOTHING and still exercises the
# schema --embedded-asn-diversity consumes. Built under -DC2POOL_DASH_BLS=ON like
# the rest of the dash suite; it carries no BLS symbols.
add_executable(dash_asn_diversity_kat dash_asn_diversity_kat.cpp)
add_test(NAME dash_asn_diversity_kat COMMAND dash_asn_diversity_kat)

# ── KAT: EMBEDDED getmnlistd SLOT TRACKER (dashd-cut coin-P2P stack, #154) ──
# Locks the five gates the wiring depends on: (1) the <=K in-flight invariant
# across a simulated rotation with fixed 10s per-slot timers (no backoff), (2)
# late/duplicate reply => first content-addressed match wins, rest dropped, NO
# strike, (3) expiry at 100s (10x) => ESCALATE not repeat, applied folds
# untouched, (4) capability filter => an incapable old-proto peer never gets a
# slot, (5) OFF-equivalence => flag default-OFF, tracker never consulted.
# getmnlistd_tracker.hpp is pure policy (header-only, no node, no daemon,
# standard library only), so this target links NOTHING and still exercises the
# reward-safety contract the wiring depends on. Built under -DC2POOL_DASH_BLS=ON
# like the rest of the dash suite; carries no BLS symbols.
add_executable(dash_getmnlistd_tracker_kat dash_getmnlistd_tracker_kat.cpp)
add_test(NAME dash_getmnlistd_tracker_kat COMMAND dash_getmnlistd_tracker_kat)

# ── Track A2 / W0: the v37 node scaffold ─────────────────────────────────────
# c2pool-v37: the node shell the v37 executor (PR #1467, the O1 single-writer
# lane executor) plugs into. W0 stands an >= 8-process single-host loopback
# simnet that meshes and idles EXCHANGING NOTHING (the receipt wire schema is
# W2/W3). MINIMAL link graph by design (the W0 spec §5.1) and by necessity
# (memory-pressured CI host): the v37 consensus module is header-only and
# self-contained, and the W0 loopback mesh uses plain POSIX sockets, so this
# target links only Threads — NOT core/pool/Boost/coin/payout/storage. The
# donor coin mains (main_btc.cpp / main_dash.cpp) are left untouched.
add_executable(c2pool-v37 v37/main_v37.cpp)
c2pool_wire_version(c2pool-v37)
target_include_directories(c2pool-v37 PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(c2pool-v37 Threads::Threads)
target_compile_definitions(c2pool-v37 PRIVATE C2POOL_V37_OWED_RETIRED)   # the owed fence (assertion below)

# ── c2pool-v37-w6-leveldb-compile-check: kept by name, owed path removed ─────
# This OBJECT target used to recompile v37/main_v37.cpp with W6_ENABLE_LEVELDB,
# the W0 scaffold's LevelDB settle-store lifecycle (store open ->
# RecoveryDriver::recover -> close, through v37/w6_persistence.hpp into the
# owed ledger). The owed payout is retired and Path B is the only v37 mode, so
# that path is built nowhere: the target no longer defines W6_ENABLE_LEVELDB and
# carries the owed fence like every v37 product target. It now compiles the
# same main_v37.cpp TU as c2pool-v37, against core's usage requirements. It
# stays because build.yml lists it by name on both legs. COMPILE-ONLY: an
# OBJECT library, nothing links it, it registers no CTest.
add_library(c2pool-v37-w6-leveldb-compile-check OBJECT v37/main_v37.cpp)
target_compile_features(c2pool-v37-w6-leveldb-compile-check PRIVATE cxx_std_20)
target_compile_definitions(c2pool-v37-w6-leveldb-compile-check PRIVATE C2POOL_V37_OWED_RETIRED)   # the owed fence (assertion below)
target_include_directories(c2pool-v37-w6-leveldb-compile-check PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(c2pool-v37-w6-leveldb-compile-check PRIVATE core Threads::Threads)
# ── Track A2 / Milestone A: the live stagenet Monero/RandomX daemon ──────────
# c2pool-v37-xmr: the single-node, stagenet-capable Family-B daemon (XmrNode).
# It wires the MERGED lane (V37Engine / OwedLedger / X2 MonerodAdapter / X6
# coinbase) against a live monerod; it defines NO consensus digest. Links the
# X2 adapter library (xmr_node: RPC/ZMQ decoders) + the coin crypto (xmr_coin:
# vendored ed25519 ge_* + keccak) + the P-1 / ed25519 point-check registrar
# (v37_descriptor_xmr_point_check_ref10.cpp, guarded by V37_XMR_HAVE_MONERO_
# CRYPTO — so the descriptor validator is LIVE and the daemon is not fail-closed).
# X9 O-2 (serve side): the X5 stratum front-end bodies (impl/xmr/stratum/
# xmr_stratum.cpp — login/job/submit over the ITemplateSource / IPowVerifier /
# IShareSink seams) are compiled INTO the daemon; the POSIX listener, the
# monerod-template source, the live submit and the finalize-connect glue are
# header-only under v37/xmr/. RandomX: linked ONLY when -DXMR_BUILD_RANDOMX=ON
# (the non-sanitizer CI leg) — then V37_XMR_O2_WITH_RANDOMX puts the production
# light verifier (impl/xmr/pow/randomx_verify.hpp) on the live submit path and
# --randomx enables it. Without it the verifier is compiled out and the daemon
# stays FAIL-CLOSED: every stratum submit is answered "Couldn't check PoW" and
# no block is ever promoted/submitted. No libzmq / async-HTTP: the live
# transport is the dependency-free raw-socket RPC client with an RPC-poll ZMQ
# fallback (see xmr/xmr_live_transport.hpp).
# EXPERIMENTAL — prototype / stagenet / regtest only (see the file banner).
# Built on demand (like c2pool-v37); the non-san CI leg lists it for a compile
# gate. The V37Engine/OwedLedger consensus stays header-only + untouched.
# The Path B coinbase and block assembly are header-only (src/impl/xmr/pathb/,
# src/impl/xmr/template/xmr_block_assembly.hpp).
add_executable(c2pool-v37-xmr
    v37/main_v37_xmr.cpp
    ${CMAKE_SOURCE_DIR}/src/impl/xmr/stratum/xmr_stratum.cpp
    ${CMAKE_SOURCE_DIR}/src/sharechain/v37/v37_descriptor_xmr_point_check_ref10.cpp)
c2pool_wire_version(c2pool-v37-xmr)
target_include_directories(c2pool-v37-xmr PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/impl/xmr/coin/vendor
    ${CMAKE_SOURCE_DIR}/src/impl/xmr/coin/compat)
target_compile_definitions(c2pool-v37-xmr PRIVATE V37_XMR_HAVE_MONERO_CRYPTO)
target_compile_definitions(c2pool-v37-xmr PRIVATE C2POOL_V37_OWED_RETIRED)   # the owed fence (assertion below)
c2pool_xmr_drops_default(c2pool-v37-xmr)   # V37_XMR_DROPS_DEFAULT (default OFF; see the helper)
target_compile_features(c2pool-v37-xmr PRIVATE cxx_std_20)
# xmr_template carries the clean-room block template + the authored primitive
# seam bodies (xmr_coin_primitives.cpp). Link it EXACTLY ONCE.
# M2 (--xmr-template-source native): the embedded native-minimal Monero node.
# xmr_native_txpool is the ONE compiled part of src/impl/xmr/native/ (the C3
# pool and its Bulletproof+ verifier); everything else the node assembles --
# the levin transport, the chain index, the C4 arms, the C6 oracle -- is
# header-only and arrives through main_v37_xmr's include of the backend. Boost
# is header-only asio at the pinned 1.90, so this adds a link edge and an
# include path, not a new runtime dependency.
target_link_libraries(c2pool-v37-xmr PRIVATE xmr_template xmr_node xmr_coin
                                             xmr_native_txpool Threads::Threads)
# XMR-WEB (--web-port, OFF by default): the read-only provider behind the shared
# core::WebServer dashboard (the same web server + web-static UI every coin
# binary serves). A STATIC archive that links core PRIVATE, so the daemon TU
# never sees core's include paths (src/btclibs/compat/cpuid.h would shadow the
# toolchain <cpuid.h> xmr_msr_boost.hpp needs) and only the core objects the
# web layer references are pulled in. The OBJECT-lib SCC is named directly, the
# exact set core_test links for the web_server_* KATs (#22/#39).
add_library(xmr_web_dashboard STATIC v37/xmr/xmr_web_dashboard.cpp)
target_compile_features(xmr_web_dashboard PRIVATE cxx_std_20)
target_include_directories(xmr_web_dashboard PRIVATE ${CMAKE_SOURCE_DIR}/src)
# The release daemon stays static apart from glibc. web_server.cpp references
# secp256k1 (the transition-message signature check, ltc/share_messages.hpp),
# and core carries the SHARED ${SECP256K1_LIBRARIES}. Name the static archive
# that sits next to it FIRST, so those references resolve from libsecp256k1.a
# and the linker's --as-needed drops the .so (no libsecp256k1.so DT_NEEDED).
# No sibling archive (or a non-.so secp256k1, e.g. a Conan target) = unchanged.
set(XMR_WEB_SECP256K1_STATIC "")
if (SECP256K1_LIBRARIES MATCHES "\\.so(\\.[0-9]+)*$")
    get_filename_component(_xmr_web_secp_dir "${SECP256K1_LIBRARIES}" DIRECTORY)
    find_library(XMR_WEB_SECP256K1_ARCHIVE NAMES libsecp256k1.a
                 HINTS "${_xmr_web_secp_dir}" NO_DEFAULT_PATH)
    if (XMR_WEB_SECP256K1_ARCHIVE)
        set(XMR_WEB_SECP256K1_STATIC "${XMR_WEB_SECP256K1_ARCHIVE}")
        message(STATUS "c2pool-v37-xmr web layer: static secp256k1 ${XMR_WEB_SECP256K1_ARCHIVE}")
    endif()
endif()
target_link_libraries(xmr_web_dashboard PRIVATE ${XMR_WEB_SECP256K1_STATIC}
                                                core c2pool_merged_mining c2pool_payout
                                                c2pool_hashrate ltc_coin)
target_link_libraries(c2pool-v37-xmr PRIVATE xmr_web_dashboard)
# RELAY-DISCOVERY: the relay's persistent peer book on core::AddrStore
# (v37/xmr/relay/xmr_relay_peerstore.hpp). Same pattern as xmr_web_dashboard:
# a STATIC archive linking core PRIVATE, behind a core-free header, so the
# daemon TU never sees core's include paths.
add_library(xmr_relay_peerstore STATIC v37/xmr/relay/xmr_relay_peerstore.cpp)
target_compile_features(xmr_relay_peerstore PRIVATE cxx_std_20)
target_include_directories(xmr_relay_peerstore PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(xmr_relay_peerstore PRIVATE core)
target_link_libraries(c2pool-v37-xmr PRIVATE xmr_relay_peerstore)
# PATHB-STORE: the Path B store archive (v37/xmr/pathb/xmr_pathb_store.hpp),
# a STATIC archive linking core PRIVATE behind a core-free header, as above.
# Linked into the daemon (which never defines W6_ENABLE_LEVELDB) and by its KAT.
add_library(xmr_pathb_store STATIC v37/xmr/pathb/xmr_pathb_store.cpp)
target_compile_features(xmr_pathb_store PRIVATE cxx_std_20)
target_include_directories(xmr_pathb_store PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(xmr_pathb_store PRIVATE core)
target_link_libraries(c2pool-v37-xmr PRIVATE xmr_pathb_store)
# Reproducible release (docs/xmr-lane/REPRODUCIBLE-BUILD.md): the daemon links
# only static archives, Boost headers and system libs, so the build RUNPATH CMake
# derives from the Conan link dirs (<CONAN_HOME>/p/boost.../p/lib, which holds no
# shared object) is never used to resolve anything -- but it bakes the builder's
# $CONAN_HOME into .dynamic. Do not emit it.
set_target_properties(c2pool-v37-xmr PROPERTIES SKIP_BUILD_RPATH ON)
if (TARGET Boost::headers)
    target_link_libraries(c2pool-v37-xmr PRIVATE Boost::headers)
elseif (TARGET Boost::boost)
    target_link_libraries(c2pool-v37-xmr PRIVATE Boost::boost)
elseif (DEFINED Boost_INCLUDE_DIRS)
    target_include_directories(c2pool-v37-xmr PRIVATE ${Boost_INCLUDE_DIRS})
endif()
if (XMR_BUILD_RANDOMX AND TARGET randomx)
    target_link_libraries(c2pool-v37-xmr PRIVATE randomx)
    target_include_directories(c2pool-v37-xmr PRIVATE
        ${CMAKE_SOURCE_DIR}/src/impl/xmr/third_party/randomx)
    # V37_XMR_O2_WITH_RANDOMX: the O-2 submit gate. XMR_NATIVE_NODE_HAVE_RANDOMX:
    # the embedded node's own PoW gate -- without it the index connects blocks it
    # never verified and says so, which is a legitimate build leg (the sanitizer
    # one has no RandomX) and an illegitimate accident.
    target_compile_definitions(c2pool-v37-xmr PRIVATE
        V37_XMR_O2_WITH_RANDOMX XMR_NATIVE_NODE_HAVE_RANDOMX=1)
endif()
# ── c2pool-v37-btc / c2pool-v37-btc-dash: RETIRED with the owed payout ──────
# The owed payout is retired and Path B is the only v37 mode. Both BTC-family
# v37 binaries start nothing: main() calls the pure refusal
# (v37/v37_owed_retired.hpp) first and refuses every start (exit 11) except
# --help given alone. Neither includes or constructs an owed-ledger,
# settle-store, finalize-driver or payout object. The targets stay because CI
# builds them by name (build.yml --target lists); v37_owed_retired_binary_kat
# runs both. The lifecycle headers under v37/btc/ and their own test targets
# (v37_btc_node_smoke, v37_btc_digest_drift_kat, f1_finalize_kat_btc, ...)
# still build until that code is deleted; they are tests, not products.
add_executable(c2pool-v37-btc v37/main_v37_btc.cpp)
c2pool_wire_version(c2pool-v37-btc)
target_include_directories(c2pool-v37-btc PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(c2pool-v37-btc Threads::Threads)
target_compile_definitions(c2pool-v37-btc PRIVATE C2POOL_V37_OWED_RETIRED)   # the owed fence (assertion below)

# c2pool-v37-btc-dash: the same refusal-only entrypoint. Its former link set
# (core, pool, sharechain, c2pool_node_enhanced, dash, c2pool_payout,
# c2pool_merged_mining, c2pool_hashrate, c2pool_storage, c2pool_difficulty,
# dash_x11, dash_rpc, dash_stratum, dash_block_replay, dash_bls_verify, btclibs,
# yaml-cpp, nlohmann_json, Boost) is dropped: nothing the entrypoint reaches
# needs it. It links like c2pool-v37-btc (Threads, kept for parity), so it is
# light enough for the ASan+UBSan leg, where v37_owed_retired_binary_kat builds
# it as a dependency.
add_executable(c2pool-v37-btc-dash v37/main_v37_btc_dash.cpp)
c2pool_wire_version(c2pool-v37-btc-dash)
target_compile_features(c2pool-v37-btc-dash PRIVATE cxx_std_20)
target_include_directories(c2pool-v37-btc-dash PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(c2pool-v37-btc-dash Threads::Threads)
target_compile_definitions(c2pool-v37-btc-dash PRIVATE C2POOL_V37_OWED_RETIRED)   # the owed fence (assertion below)

# ── OWED RETIRED: the fence on every v37 product target ──────────────────────
# The owed payout is retired and Path B is the only v37 mode. Every v37 product
# target carries C2POOL_V37_OWED_RETIRED, and each owed-ledger header
# (v37/w4_settlement.hpp, v37/w4_owed_incremental.hpp, v37/owed_event_log.hpp,
# v37/settle_finalize_driver.hpp, v37/w5_coinbase.hpp with the owed payout
# floor, v37/btc/btc_settle_store.hpp, v37/btc/btc_finalize_driver.hpp) stops
# the compile with #error under it: no product can include owed code. Test
# targets of that code do not carry it while the code still exists
# (v37_owed_retired_fence_kat* prove the fence fires). This configure-time
# assertion fails unless every listed product target, and every c2pool-v37*
# executable defined in src/c2pool/CMakeLists.txt, carries the definition.
set(C2POOL_V37_PRODUCT_TARGETS c2pool-v37 c2pool-v37-w6-leveldb-compile-check c2pool-v37-xmr
                               c2pool-v37-btc c2pool-v37-btc-dash)
set(_c2pool_v37_fence_targets ${C2POOL_V37_PRODUCT_TARGETS})
get_property(_c2pool_dir_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_t IN LISTS _c2pool_dir_targets)
    get_target_property(_tt ${_t} TYPE)
    if (_t MATCHES "^c2pool-v37" AND _tt STREQUAL "EXECUTABLE")
        list(APPEND _c2pool_v37_fence_targets ${_t})
    endif()
endforeach()
list(REMOVE_DUPLICATES _c2pool_v37_fence_targets)
foreach(_t IN LISTS _c2pool_v37_fence_targets)
    if (NOT TARGET ${_t})
        message(FATAL_ERROR "v37 product target ${_t} is listed but not defined")
    endif()
    get_target_property(_defs ${_t} COMPILE_DEFINITIONS)
    if (NOT _defs OR NOT "C2POOL_V37_OWED_RETIRED" IN_LIST _defs)
        message(FATAL_ERROR "v37 product target ${_t} does not carry C2POOL_V37_OWED_RETIRED: "
                            "the owed payout is retired and no v37 product may build owed code")
    endif()
endforeach()

# W0 HAND-WIRES its consumer-side test dir explicitly. Test wiring in this repo
# is hand-listed add_subdirectory/add_test — there is no file(GLOB) over
# */test — and the test-floor-guard only floors lanes already present in
# test-floors.json, so a test dir that is never added is a silent hollow-green.
# add_subdirectory(v37/test) is NECESSARY but is NOT itself the hollow-green
# mitigation: a CTest registered here yet absent from build.yml's `cmake --build
# --target` list is NOT_BUILT under CI and its ctest run silently passes (the DGB
# #137 / #769 unregistered-KAT class; identical to PR #1467's executor test). The
# actual mitigation is that v37_scaffold_test is now listed in the build.yml
# --target lists (BOTH the Linux x86_64 and the ASan+UBSan legs) so CI compiles +
# runs it, PLUS the drift-guard glob in tools/ci/check_test_target_allowlist.py
# now covers src/c2pool/**/test/ so any future unlisted add_test here fails the
# guard at PR time rather than hollow-greening. The linux-lane floor raise for the
# new v37 scaffold test is deferred to A1's CI-lane PR (a floor is raised only
# AFTER capturing a green-baseline junit).
add_subdirectory(v37/test)

# Legacy applications have been archived to ../../archive/
# - c2pool_legacy.cpp (original c2pool.cpp)
# - c2pool_node_legacy.cpp (original c2pool_node.cpp)
# - c2pool_temp_legacy.cpp (original c2pool_temp.cpp)

add_subdirectory(ltc)
add_subdirectory(payout)

# core/web_server.cpp references symbols from c2pool_payout, c2pool_hashrate and
# c2pool_merged_mining. With OBJECT libraries every consumer pools ALL of core's
# objects (including web_server.o), so those symbols must reach every core consumer.
# Propagate them as INTERFACE deps (consumers pool their objects) with NO back-edge
# into core: the payout/hashrate/merged OBJECT libs no longer link core (header-only
# access via the global src/ include path), keeping the target graph ACYCLIC so CMake
# accepts the non-STATIC SCC. secp256k1 (external) likewise propagated via INTERFACE.
# Source-level dissolution of these core->c2pool deps is deferred to V37.
target_link_libraries(core INTERFACE c2pool_payout c2pool_hashrate c2pool_merged_mining ${SECP256K1_LIBRARIES})