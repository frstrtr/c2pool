cmake_minimum_required(VERSION 3.22)
project(c2pool C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Reproducible builds: remap source/build/Conan-cache absolute paths in compiled
# output (docs/xmr-lane/REPRODUCIBLE-BUILD.md). Before any add_subdirectory().
include(${CMAKE_SOURCE_DIR}/cmake/ReproducibleBuild.cmake)
# c2pool_linux_package_runpath(): $ORIGIN-relative RUNPATH for the binaries and
# shared objects the Linux release tarball ships (see the module header).
include(${CMAKE_SOURCE_DIR}/cmake/LinuxPackageRunpath.cmake)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release)
endif()

if(MSVC)
    # Suppress common MSVC warnings for POSIX names and unsafe CRT functions
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS _WINSOCK_DEPRECATED_NO_WARNINGS)
    # Enable C++ unwind semantics (/EHsc). Boost headers (asio, log, signals2)
    # reference the inline boost::throw_exception, which links as an unresolved
    # external (LNK2019) unless exceptions are enabled. The pinned Conan MSVC
    # toolchain does not guarantee CMake's default /EHsc, so set it explicitly
    # for every MSVC target — the coin binaries and the CI boost_sentinel alike.
    add_compile_options(/EHsc)
    # /bigobj: main_dash.cpp -- and other coin main_*.cpp as template
    # instantiation grows -- exceeds MSVC's 65,279-section object limit
    # and fails C1128. /bigobj raises the cap; it is link-compatible and
    # has no runtime cost, so apply it to every MSVC target.
    add_compile_options(/bigobj)
endif()

# Handle CMake 3.30+ policy for FindBoost removal
if(POLICY CMP0167)
    cmake_policy(SET CMP0167 NEW)
endif()

# Find optional GTest for testing
find_package(GTest QUIET)

# Try modern BoostConfig first, fallback to FindBoost for older systems
# system is header-only since Boost 1.69; only request it if the config provides it
find_package(Boost REQUIRED COMPONENTS log log_setup thread filesystem exception)
find_package(Boost QUIET OPTIONAL_COMPONENTS system)

find_package(nlohmann_json REQUIRED)
find_package(yaml-cpp REQUIRED)  # hoisted to root so yaml-cpp::yaml-cpp is visible to src/c2pool OBJECT libs (sibling of src/core)

# Optional dashd ZMQ `hashblock` INSTANT tip-notify (DASH fallback-arm hardening
# on top of the #770 3 s poll). libzmq is an OPTIONAL dependency: when present
# the c2pool-dash --coin-zmq-hashblock path is compiled (C2POOL_ZMQ define);
# when absent c2pool-dash builds + runs exactly as the poll-only path. The conan
# recipe (zeromq/4.3.5) exposes the CMake target `libzmq` via package `ZeroMQ`.
option(C2POOL_WITH_ZMQ "Build dashd ZMQ hashblock instant tip-notify (optional; needs libzmq)" ON)
set(C2POOL_ZMQ_AVAILABLE OFF)
set(C2POOL_ZMQ_TARGET "")
if(C2POOL_WITH_ZMQ)
    find_package(ZeroMQ QUIET)
    if(TARGET libzmq)
        set(C2POOL_ZMQ_AVAILABLE ON)
        set(C2POOL_ZMQ_TARGET libzmq)
    elseif(TARGET libzmq-static)
        set(C2POOL_ZMQ_AVAILABLE ON)
        set(C2POOL_ZMQ_TARGET libzmq-static)
    elseif(TARGET zmq)
        set(C2POOL_ZMQ_AVAILABLE ON)
        set(C2POOL_ZMQ_TARGET zmq)
    endif()
    if(C2POOL_ZMQ_AVAILABLE)
        message(STATUS "dashd ZMQ hashblock tip-notify: ENABLED (libzmq via ${C2POOL_ZMQ_TARGET})")
    else()
        message(STATUS "dashd ZMQ hashblock tip-notify: DISABLED (libzmq not found; c2pool-dash builds poll-only)")
    endif()
else()
    message(STATUS "dashd ZMQ hashblock tip-notify: DISABLED (C2POOL_WITH_ZMQ=OFF)")
endif()

# Optional TLS stratum listener (--stratum-tls, stratum+ssl://;
# src/core/stratum_tls.hpp), linked against OpenSSL >= 1.1.1 found with
# find_package(OpenSSL) (system libssl-dev; OPENSSL_ROOT_DIR elsewhere).
# C2POOL_STRATUM_TLS_STATIC_OPENSSL (default ON) links the static libssl.a /
# libcrypto.a, so no binary gains a shared-library dependency (the Linux
# packages and the static c2pool-v37-xmr daemon keep their library set).
# AUTO-DETECT: a configure that does not set C2POOL_STRATUM_TLS turns it ON on
# Linux when that OpenSSL is found, and leaves it OFF on macOS and Windows,
# whose release packages provide no OpenSSL yet. ON with OpenSSL missing is a
# configure error. OFF: no OpenSSL dependency; the binaries refuse the
# --stratum-tls flags with a message saying this build has no TLS.
option(C2POOL_STRATUM_TLS_STATIC_OPENSSL "Link OpenSSL statically for the TLS stratum listener" ON)
macro(c2pool_find_stratum_openssl)
    if(C2POOL_STRATUM_TLS_STATIC_OPENSSL)
        set(OPENSSL_USE_STATIC_LIBS TRUE)
    endif()
    find_package(OpenSSL 1.1.1 QUIET)
endmacro()
# A static libcrypto names extra libraries in its pkg-config Libs.private
# (Ubuntu 26.04, OpenSSL 3.5: -l:libjitterentropy.a -lz -lzstd -ldl, from
# libjitterentropy3-dev, zlib1g-dev and libzstd-dev). A missing one only fails
# at link time, so look for each here and list the missing ones in <out_var>
# (empty: none missing). -l:<file> needs that exact file; -l<name> needs a
# lib<name>.a or lib<name>.so the linker can find. libcrypto/libssl themselves
# and the C runtime libraries are not probed.
function(c2pool_stratum_openssl_missing_static_deps out_var)
    set(_missing "")
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        execute_process(
            COMMAND ${PKG_CONFIG_EXECUTABLE} --static --libs-only-l libcrypto
            OUTPUT_VARIABLE _libs OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET RESULT_VARIABLE _rc)
        if(_rc EQUAL 0)
            separate_arguments(_flags UNIX_COMMAND "${_libs}")
            foreach(_flag IN LISTS _flags)
                if(_flag MATCHES "^-l:(.+)$")
                    set(_name "${CMAKE_MATCH_1}")
                elseif(_flag MATCHES "^-l(.+)$")
                    set(_name "${CMAKE_MATCH_1}")
                    if(_name MATCHES "^(crypto|ssl|dl|pthread|m|rt|c)$")
                        continue()
                    endif()
                else()
                    continue()
                endif()
                unset(_c2p_static_dep CACHE)
                find_library(_c2p_static_dep NAMES "${_name}")
                if(NOT _c2p_static_dep)
                    list(APPEND _missing "${_name}")
                endif()
                unset(_c2p_static_dep CACHE)
            endforeach()
        endif()
    endif()
    set(${out_var} "${_missing}" PARENT_SCOPE)
endfunction()
if(NOT DEFINED CACHE{C2POOL_STRATUM_TLS})
    set(_c2p_stratum_tls_default OFF)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        c2pool_find_stratum_openssl()
        if(OPENSSL_FOUND)
            set(_c2p_static_missing "")
            if(C2POOL_STRATUM_TLS_STATIC_OPENSSL)
                c2pool_stratum_openssl_missing_static_deps(_c2p_static_missing)
            endif()
            if(_c2p_static_missing)
                message(STATUS "stratum TLS listener: auto-detect leaves it OFF: the static OpenSSL"
                    " also needs ${_c2p_static_missing}, which was not found"
                    " (Ubuntu: libjitterentropy3-dev for libjitterentropy.a, libzstd-dev for zstd, zlib1g-dev for z)")
            else()
                set(_c2p_stratum_tls_default ON)
            endif()
        endif()
    endif()
    set(C2POOL_STRATUM_TLS ${_c2p_stratum_tls_default} CACHE BOOL
        "Build the TLS stratum listener (--stratum-tls); needs OpenSSL >= 1.1.1")
endif()
option(C2POOL_STRATUM_TLS "Build the TLS stratum listener (--stratum-tls); needs OpenSSL >= 1.1.1" OFF)
set(C2POOL_STRATUM_TLS_AVAILABLE OFF)
if(C2POOL_STRATUM_TLS)
    c2pool_find_stratum_openssl()
    if(NOT OPENSSL_FOUND OR NOT TARGET OpenSSL::SSL OR NOT TARGET OpenSSL::Crypto)
        message(FATAL_ERROR
            "C2POOL_STRATUM_TLS=ON but OpenSSL >= 1.1.1 was not found"
            " (static libraries: C2POOL_STRATUM_TLS_STATIC_OPENSSL=${C2POOL_STRATUM_TLS_STATIC_OPENSSL})."
            " Install it (libssl-dev on Debian/Ubuntu) or point OPENSSL_ROOT_DIR at it,"
            " set -DC2POOL_STRATUM_TLS_STATIC_OPENSSL=OFF to link the shared libraries,"
            " or configure with -DC2POOL_STRATUM_TLS=OFF (the binaries then refuse --stratum-tls).")
    endif()
    if(C2POOL_STRATUM_TLS_STATIC_OPENSSL)
        c2pool_stratum_openssl_missing_static_deps(_c2p_static_missing)
        if(_c2p_static_missing)
            message(FATAL_ERROR
                "C2POOL_STRATUM_TLS=ON with a static OpenSSL, but its libcrypto also needs"
                " ${_c2p_static_missing}, which was not found (Ubuntu: libjitterentropy3-dev,"
                " libzstd-dev or zlib1g-dev provide them). Install them,"
                " set -DC2POOL_STRATUM_TLS_STATIC_OPENSSL=OFF to link the shared libraries,"
                " or configure with -DC2POOL_STRATUM_TLS=OFF.")
        endif()
    endif()
    set(C2POOL_STRATUM_TLS_AVAILABLE ON)
    message(STATUS "stratum TLS listener: ENABLED (OpenSSL ${OPENSSL_VERSION}: ${OPENSSL_SSL_LIBRARY} ${OPENSSL_CRYPTO_LIBRARY})")
else()
    message(STATUS "stratum TLS listener: DISABLED (C2POOL_STRATUM_TLS=OFF; --stratum-tls is refused)")
endif()

# Threading (needed by LevelDB on some platforms)
find_package(Threads REQUIRED)

# Find LevelDB for persistent storage
# Try system shared lib first. If only static .a is found (Conan cross-compile),
# use find_package which properly links transitive deps (snappy, crc32c).
find_library(LEVELDB_LIB_PATH NAMES leveldb)
find_path(LEVELDB_INC_PATH leveldb/db.h)
if(LEVELDB_LIB_PATH AND LEVELDB_INC_PATH AND LEVELDB_LIB_PATH MATCHES "\\.(so|dylib)")
    set(LEVELDB_LIBRARIES ${LEVELDB_LIB_PATH})
    set(LEVELDB_INCLUDE_DIRS ${LEVELDB_INC_PATH})
    message(STATUS "LevelDB found (shared): ${LEVELDB_LIBRARIES}")
else()
    find_package(leveldb QUIET)
    if(TARGET leveldb::leveldb)
        message(STATUS "LevelDB found via find_package (Conan/vcpkg)")
        set(LEVELDB_LIBRARIES leveldb::leveldb)
        set(LEVELDB_INCLUDE_DIRS "")
    elseif(LEVELDB_LIB_PATH AND LEVELDB_INC_PATH)
        # Shared lib on non-standard path (Homebrew)
        set(LEVELDB_LIBRARIES ${LEVELDB_LIB_PATH})
        set(LEVELDB_INCLUDE_DIRS ${LEVELDB_INC_PATH})
        message(STATUS "LevelDB found: ${LEVELDB_LIBRARIES}")
    else()
        message(FATAL_ERROR "LevelDB not found. Install leveldb-dev or add to Conan.")
    endif()
endif()

# Find libsecp256k1 for ECDSA signature verification
# Try system library first (Linux), then Conan/vcpkg package (Windows)
find_library(SECP256K1_LIBRARIES secp256k1)
find_path(SECP256K1_INCLUDE_DIRS secp256k1.h)
if(SECP256K1_LIBRARIES AND SECP256K1_INCLUDE_DIRS)
    message(STATUS "secp256k1 found: ${SECP256K1_LIBRARIES}")
    message(STATUS "secp256k1 includes: ${SECP256K1_INCLUDE_DIRS}")
else()
    find_package(secp256k1 REQUIRED)
    message(STATUS "secp256k1 found via find_package (Conan/vcpkg)")
    set(SECP256K1_LIBRARIES secp256k1::secp256k1)
    set(SECP256K1_INCLUDE_DIRS "")
endif()

# Script verification (btclibs_script: Bitcoin Core v27.2 pubkey.cpp, see
# src/btclibs/VENDOR.md) needs libsecp256k1 >= 0.2.0 -- secp256k1_selftest and
# secp256k1_context_static first shipped there -- built with the schnorrsig and
# extrakeys modules (BIP340 signatures, BIP341 output-key tweaks). Ubuntu 24.04's
# libsecp256k1-dev (0.2.0) and 26.04's (0.7.0) have both modules; the macOS and
# Windows builds compile bitcoin-core/secp256k1 from source
# (scripts/ci/build_macos_deps.sh, the Windows CI and release jobs), whose build
# enables both by default. A library without them is a configure error, never a
# build that silently cannot check Taproot spends.
#
# The DASH node (c2pool-dash and the test_dash_* executables, part of every
# configuration) also needs the recovery module: it recovers the public key of a
# spork signature (secp256k1_ecdsa_recoverable_signature_parse_compact,
# secp256k1_ecdsa_recover). Upstream secp256k1 leaves that module OFF, so a
# library built with its default flags lacks both the header and the symbols.
# Ubuntu 24.04's libsecp256k1-dev and every CI and release build
# (scripts/ci/build_linux_secp256k1.sh, scripts/ci/build_macos_deps.sh, the
# Windows jobs) have it. Without it the build would stop at link time; the check
# below stops it at configure instead.
include(CheckSymbolExists)
set(CMAKE_REQUIRED_LIBRARIES ${SECP256K1_LIBRARIES})
set(CMAKE_REQUIRED_INCLUDES ${SECP256K1_INCLUDE_DIRS})
check_symbol_exists(secp256k1_selftest "secp256k1.h" C2POOL_SECP256K1_HAS_SELFTEST)
check_symbol_exists(secp256k1_schnorrsig_verify "secp256k1.h;secp256k1_schnorrsig.h" C2POOL_SECP256K1_HAS_SCHNORRSIG)
check_symbol_exists(secp256k1_xonly_pubkey_tweak_add_check "secp256k1.h;secp256k1_extrakeys.h" C2POOL_SECP256K1_HAS_EXTRAKEYS)
check_symbol_exists(secp256k1_ecdsa_recover "secp256k1.h;secp256k1_recovery.h" C2POOL_SECP256K1_HAS_RECOVERY)
unset(CMAKE_REQUIRED_LIBRARIES)
unset(CMAKE_REQUIRED_INCLUDES)
if(NOT C2POOL_SECP256K1_HAS_SELFTEST)
    message(FATAL_ERROR "libsecp256k1 >= 0.2.0 is required (secp256k1_selftest not found in ${SECP256K1_LIBRARIES})")
endif()
if(NOT C2POOL_SECP256K1_HAS_SCHNORRSIG OR NOT C2POOL_SECP256K1_HAS_EXTRAKEYS)
    message(FATAL_ERROR "libsecp256k1 must be built with the schnorrsig and extrakeys modules "
                        "(-DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON, "
                        "or --enable-module-schnorrsig --enable-module-extrakeys)")
endif()
if(NOT C2POOL_SECP256K1_HAS_RECOVERY)
    message(FATAL_ERROR "libsecp256k1 must be built with the recovery module, which upstream leaves off "
                        "(-DSECP256K1_ENABLE_MODULE_RECOVERY=ON, or --enable-module-recovery): "
                        "secp256k1_ecdsa_recover or secp256k1_recovery.h not found for ${SECP256K1_LIBRARIES}. "
                        "See doc/build-unix.md, \"build libsecp256k1 from source\".")
endif()

# ── E1 Phase-L: optional dashbls (BLS12-381) backend for type-6 quorum-
# commitment verification ────────────────────────────────────────────────────
# dashpay/bls-signatures ("dashbls", relic-backed, Apache-2.0) — the SAME
# library dashd wraps in src/bls/bls.h. OPT-IN and DASH-ONLY: only the DASH impl
# (dash_bls_verify) + its KAT consume it, never the shared core the Windows
# main_ltc launcher builds ([[reference_windows_ci_conan_flake]]: Windows CI
# builds only the LTC launcher, so DASH-only BLS code cannot break it). When the
# option is OFF (the default), dash_bls_verify compiles a fail-closed stub and
# the DKG-window serve path keeps the pre-Phase-L null-commitment posture
# exactly — no dashbls dependency enters any build. Turning the option ON and
# NOT finding the library is an error, not a fallback (see below).
#
# Build the library once for the CI factory with scripts/build_dashbls.sh (builds
# dash's OWN src/dashbls subtree at the v23.1.7 tag — byte-identical to dashd);
# point cmake at it with -DDASHBLS_ROOT=<prefix>.
#
# ASKING FOR BLS IS A HARD REQUIREMENT. -DC2POOL_DASH_BLS=ON with the library
# missing used to WARN and fall back to the stub, so the build stayed green and
# shipped a BLS-dark binary that is indistinguishable from a real-BLS one until
# it silently null-serves a DKG-window height in production. That failure mode is
# now a configure-time FATAL_ERROR: OFF (the default) is the supported way to
# build without BLS, and ON means the caller has asserted the backend must be
# linked. Set -DC2POOL_DASH_BLS_OPTIONAL=ON to restore the old warn-and-degrade
# behaviour for a local probe build (never in CI or release).
# AUTO-DETECT (operator 2026-11-16): a configure that does not mention
# C2POOL_DASH_BLS turns it ON when dashbls is installed where
# scripts/build_dashbls.sh and the README put it, so a plain source build of
# c2pool-dash gets the real verifier without extra flags. An explicit
# -DC2POOL_DASH_BLS=OFF (or a cache that already holds the option) is never
# overridden. Not on MSVC, which has its own DLL flow below. Not under CI (the
# CI environment variable, set by GitHub Actions): CI configures BLS
# explicitly per job, and a self-hosted runner that has dashbls installed for
# the real-BLS job must not silently turn every other job's stub build into a
# BLS build (that registers BLS tests those jobs never build).
if(NOT MSVC AND NOT DEFINED CACHE{C2POOL_DASH_BLS} AND NOT DEFINED ENV{CI})
    foreach(_c2p_bls_prefix IN ITEMS "${DASHBLS_ROOT}" "$ENV{DASHBLS_ROOT}"
                                     "$ENV{HOME}/.c2pool-deps/dashbls" "/usr/local" "/opt/dashbls")
        if(_c2p_bls_prefix AND EXISTS "${_c2p_bls_prefix}/include/dashbls/bls.hpp"
           AND (EXISTS "${_c2p_bls_prefix}/lib/libdashbls.a" OR EXISTS "${_c2p_bls_prefix}/lib/libbls-dash.a"))
            set(C2POOL_DASH_BLS ON CACHE BOOL
                "Link dashbls (BLS12-381) for E1 Phase-L real quorum-commitment verify")
            if(NOT DASHBLS_ROOT)
                set(DASHBLS_ROOT "${_c2p_bls_prefix}" CACHE PATH "dashbls install prefix")
            endif()
            message(STATUS "dashbls auto-detected at ${_c2p_bls_prefix}: C2POOL_DASH_BLS=ON")
            break()
        endif()
    endforeach()
endif()
option(C2POOL_DASH_BLS "Link dashbls (BLS12-381) for E1 Phase-L real quorum-commitment verify" OFF)
# A c2pool-dash WITHOUT BLS is a build error (the target fails; every other
# target builds). It exists only for a node attached to its own dashd and for
# CI's stub-honesty gate (#1671); both opt in with this flag.
option(C2POOL_DASH_ALLOW_NO_BLS "Allow building c2pool-dash without dashbls (bls=stub; dashd-attached nodes and CI only)" OFF)
option(C2POOL_DASH_BLS_OPTIONAL "Downgrade a missing dashbls under C2POOL_DASH_BLS=ON from FATAL_ERROR to a warning (local probe builds only)" OFF)
set(C2POOL_DASH_BLS_AVAILABLE OFF)
if(C2POOL_DASH_BLS AND MSVC)
    # Windows/MSVC. dashd builds src/dashbls with autotools + mingw-w64 GCC;
    # that C++ library cannot be linked by MSVC, and an MSVC build of the
    # subtree would not be dashd's configuration (relic's 64-bit word needs
    # __int128, MULTI=PTHREAD needs pthreads). scripts/build_dashbls_win64.sh
    # therefore builds it exactly like dashd (MSYS2 MINGW64, same tag,
    # ARITH=GMP) into c2pool_dashbls.dll, which exports only the C ABI in
    # src/impl/dash/coin/vendor/dashbls_abi/c2pool_dashbls_abi.h. Here we turn
    # the DLL's export list into an MSVC import library and point the dashbls
    # includes at the facade headers that wrap that ABI in the dashbls class
    # names, so bls_verify.{hpp,cpp} compile unchanged. The DLL must ship next
    # to c2pool-dash.exe (release.yml bundles it).
    find_file(DASHBLS_ABI_DLL NAMES c2pool_dashbls.dll
        HINTS ${DASHBLS_ROOT} ENV DASHBLS_ROOT PATH_SUFFIXES bin NO_DEFAULT_PATH)
    find_file(DASHBLS_ABI_DEF NAMES c2pool_dashbls.def
        HINTS ${DASHBLS_ROOT} ENV DASHBLS_ROOT PATH_SUFFIXES lib NO_DEFAULT_PATH)
    set(_dashbls_implib "${CMAKE_BINARY_DIR}/dashbls_abi/c2pool_dashbls.lib")
    if(DASHBLS_ABI_DLL AND DASHBLS_ABI_DEF AND CMAKE_SIZEOF_VOID_P EQUAL 8)
        file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/dashbls_abi")
        # lib.exe (CMAKE_AR on MSVC); `link /LIB` is the same tool.
        if(CMAKE_AR AND EXISTS "${CMAKE_AR}")
            set(_dashbls_libtool "${CMAKE_AR}")
        else()
            set(_dashbls_libtool "${CMAKE_LINKER}" /LIB)
        endif()
        execute_process(
            COMMAND ${_dashbls_libtool} /NOLOGO /MACHINE:X64
                    "/DEF:${DASHBLS_ABI_DEF}" /NAME:c2pool_dashbls.dll
                    "/OUT:${_dashbls_implib}"
            RESULT_VARIABLE _dashbls_implib_rc
            OUTPUT_VARIABLE _dashbls_implib_out
            ERROR_VARIABLE _dashbls_implib_out)
        if(_dashbls_implib_rc EQUAL 0 AND EXISTS "${_dashbls_implib}")
            add_library(c2pool_dashbls SHARED IMPORTED GLOBAL)
            set_target_properties(c2pool_dashbls PROPERTIES
                IMPORTED_IMPLIB "${_dashbls_implib}"
                IMPORTED_LOCATION "${DASHBLS_ABI_DLL}")
            set(C2POOL_DASH_BLS_AVAILABLE ON)
            set(DASHBLS_LIBRARIES c2pool_dashbls)
            set(DASHBLS_INCLUDE_DIRS
                "${CMAKE_SOURCE_DIR}/src/impl/dash/coin/vendor/dashbls_abi/facade")
            message(STATUS "dashbls found (E1 Phase-L BLS verify ENABLED): ${DASHBLS_ABI_DLL} (C ABI, import library ${_dashbls_implib})")
        else()
            message(STATUS "dashbls: building the import library failed (${_dashbls_implib_rc}): ${_dashbls_implib_out}")
        endif()
    endif()
    if(NOT C2POOL_DASH_BLS_AVAILABLE)
        set(_dashbls_miss
            "C2POOL_DASH_BLS=ON but the Windows dashbls backend was NOT found, so "
            "dash_bls_verify would compile the fail-closed stub and the binary "
            "would ship BLS-dark while the build stayed green.\n"
            "  c2pool_dashbls.dll : ${DASHBLS_ABI_DLL}\n"
            "  c2pool_dashbls.def : ${DASHBLS_ABI_DEF}\n"
            "  64-bit target      : ${CMAKE_SIZEOF_VOID_P}\n"
            "Build it with scripts/build_dashbls_win64.sh <prefix> in an MSYS2 "
            "MINGW64 shell (or .github/actions/provision-dashbls-win64) and "
            "re-configure with -DDASHBLS_ROOT=<prefix>, or build with "
            "C2POOL_DASH_BLS=OFF (the default).")
    endif()
elseif(C2POOL_DASH_BLS)
    # Honour a DASHBLS_ROOT hint (the build-factory install prefix), else search
    # the system paths. dashbls installs: include/dashbls/*.hpp,
    # lib/libdashbls.a, lib/librelic_s.a, lib/mimalloc-2.0/libmimalloc-secure.a.
    find_path(DASHBLS_INCLUDE_DIR dashbls/bls.hpp
        HINTS ${DASHBLS_ROOT} ENV DASHBLS_ROOT PATH_SUFFIXES include)
    find_library(DASHBLS_LIB       NAMES dashbls bls-dash
        HINTS ${DASHBLS_ROOT} ENV DASHBLS_ROOT PATH_SUFFIXES lib)
    find_library(DASHBLS_RELIC_LIB NAMES relic_s relic
        HINTS ${DASHBLS_ROOT} ENV DASHBLS_ROOT PATH_SUFFIXES lib)
    find_library(DASHBLS_MIMALLOC_LIB NAMES mimalloc-secure mimalloc
        HINTS ${DASHBLS_ROOT} ENV DASHBLS_ROOT PATH_SUFFIXES lib lib/mimalloc-2.0 lib/mimalloc-2.1)
    find_library(DASHBLS_GMP_LIB NAMES gmp)
    # NOTE: the autotools install (scripts/build_dashbls.sh, the only build
    # path dash's v23.1.7 src/dashbls subtree supports) folds relic + mimalloc
    # INTO libdashbls.a — so the separate relic/mimalloc libs are OPTIONAL and
    # only linked when present (the legacy standalone-CMake layout).
    if(DASHBLS_INCLUDE_DIR AND DASHBLS_LIB AND DASHBLS_GMP_LIB)
        set(C2POOL_DASH_BLS_AVAILABLE ON)
        set(DASHBLS_LIBRARIES ${DASHBLS_LIB})
        if(DASHBLS_RELIC_LIB)
            list(APPEND DASHBLS_LIBRARIES ${DASHBLS_RELIC_LIB})
        endif()
        if(DASHBLS_MIMALLOC_LIB)
            list(APPEND DASHBLS_LIBRARIES ${DASHBLS_MIMALLOC_LIB})
        endif()
        list(APPEND DASHBLS_LIBRARIES ${DASHBLS_GMP_LIB})
        set(DASHBLS_INCLUDE_DIRS ${DASHBLS_INCLUDE_DIR})
        # relic's headers #include <gmp.h> (ARITH=GMP). Linux has it on the
        # default include path; Homebrew's /opt/homebrew on Apple Silicon is not.
        if(APPLE)
            find_path(DASHBLS_GMP_INCLUDE_DIR gmp.h)
            if(DASHBLS_GMP_INCLUDE_DIR)
                list(APPEND DASHBLS_INCLUDE_DIRS ${DASHBLS_GMP_INCLUDE_DIR})
            endif()
        endif()
        message(STATUS "dashbls found (E1 Phase-L BLS verify ENABLED): ${DASHBLS_LIB}")
        message(STATUS "dashbls includes: ${DASHBLS_INCLUDE_DIRS}")
    else()
        set(_dashbls_miss
            "C2POOL_DASH_BLS=ON but the dashbls backend was NOT found, so "
            "dash_bls_verify would compile the fail-closed stub and the binary "
            "would ship BLS-dark while the build stayed green.\n"
            "  dashbls/bls.hpp : ${DASHBLS_INCLUDE_DIR}\n"
            "  libdashbls      : ${DASHBLS_LIB}\n"
            "  libgmp          : ${DASHBLS_GMP_LIB}\n"
            "Build the library with scripts/build_dashbls.sh <prefix> (needs "
            "autoconf/automake/libtool/libgmp-dev) and re-configure with "
            "-DDASHBLS_ROOT=<prefix>, or build with C2POOL_DASH_BLS=OFF (the "
            "default) to keep the documented null-serve posture.")
    endif()
endif()
if(C2POOL_DASH_BLS AND NOT C2POOL_DASH_BLS_AVAILABLE)
    if(C2POOL_DASH_BLS_OPTIONAL)
        message(WARNING ${_dashbls_miss})
    else()
        message(FATAL_ERROR ${_dashbls_miss})
    endif()
endif()
# Say it at configure time, not only at runtime (#1671): without dashbls the
# c2pool-dash target still builds, as bls=stub, and that binary refuses the
# daemonless posture (a bare `c2pool-dash --run`). The release packages ship
# bls=dashbls. Other coins are unaffected. src/c2pool/CMakeLists.txt repeats
# this after c2pool-dash links, so it is the last thing such a build prints.
if(NOT C2POOL_DASH_BLS_AVAILABLE)
    message(STATUS "c2pool-dash: dashbls NOT linked -> bls=stub (daemonless start "
                   "refused). For a production DASH node configure with "
                   "-DC2POOL_DASH_BLS=ON -DDASHBLS_ROOT=<prefix> "
                   "(scripts/build_dashbls.sh; README \"Dash: build with BLS\").")
endif()

# Enable testing only if GTest is found
if(GTest_FOUND OR GTEST_FOUND)
    enable_testing()
    include(CTest)
    message(STATUS "GTest found - testing enabled")
else()
    message(STATUS "GTest not found - testing disabled")
endif()
include_directories(include)
include_directories(src)

# Boost.Asio build compat (build-only, no behaviour change): force-include the
# handler_invoke_helpers shim ahead of every C++ TU so a legacy system Boost
# leaking boost/asio/impl/system_executor.hpp cannot break the conan-pinned
# build on any coin, regardless of ccache eviction. See core/boost_asio_compat.hpp.
# MSVC/Windows carries no legacy *system* Boost under /usr/include, so it has
# nothing to leak and does not need (or resolve) this force-include. Gating to
# non-MSVC avoids C1083 on the MSVC path while keeping the Linux/macOS fix.
#
# The shim starts with #include <boost/version.hpp>, so every TU that gets it
# needs a Boost include dir -- including targets that link no Boost at all
# (vendored randomx, xmr_node's monero_rpc.cpp, the POSIX-only KATs). Without
# one, those TUs resolved <boost/version.hpp> from whatever *system* Boost the
# host had (/usr/include, e.g. apt 1.83 next to conan's pinned 1.90: a silently
# mixed Boost), or failed outright on a host with no system Boost. Pair the
# force-include with the SAME Boost headers every Boost-linked target uses
# (Boost::headers from conan), as a SYSTEM dir so it is searched ahead of
# /usr/include: every C++ TU now sees the pinned Boost, never the host's.
if(NOT MSVC)
  if(TARGET Boost::headers)
    include_directories(SYSTEM "$<$<COMPILE_LANGUAGE:CXX>:$<TARGET_PROPERTY:Boost::headers,INTERFACE_INCLUDE_DIRECTORIES>>")
  elseif(Boost_INCLUDE_DIRS)
    include_directories(SYSTEM "$<$<COMPILE_LANGUAGE:CXX>:${Boost_INCLUDE_DIRS}>")
  endif()
  add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:-include;core/boost_asio_compat.hpp>")
endif()

# Make secp256k1 headers available globally (needed by btclibs, impl/)
if(SECP256K1_INCLUDE_DIRS)
    include_directories(${SECP256K1_INCLUDE_DIRS})
endif()

add_subdirectory(src)
add_subdirectory(test)
# Boost header-integrity + version sentinel (CI compile-gate; testing-only).
if(GTest_FOUND OR GTEST_FOUND)
    add_subdirectory(ci/sentinel)
endif()
# add_subdirectory(benchmark)
# add_subdirectory(temp)