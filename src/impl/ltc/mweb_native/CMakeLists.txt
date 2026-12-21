# SPDX-License-Identifier: AGPL-3.0-or-later
# ltc_mweb_native: the vendored libmw (../third_party/litecoin, Litecoin
# v0.21.5.8, unmodified) behind the functions of mweb_native.hpp.
#
# c2pool defines classes and functions with the same names as the Litecoin
# code libmw uses (uint256, HexStr, ParseHex, memory_cleanse, Logger...),
# with other bodies. A plain static link would merge them by name, and one
# side would run the other's code. So libmw is built as ONE relocatable
# object whose only global symbols are the functions of mweb_native.hpp,
# mweb_state.hpp and mweb_tx.hpp:
#   1. ltc_mweb_native_units: every source compiled with hidden visibility
#      and -fno-gnu-unique, against the vendored headers, the stubs, fmt
#      and the zkp headers only, with c2pool_zkp_prefix.h forced in;
#   2. ld -r --force-group-allocation: one object; COMDAT groups become
#      plain sections, so nothing in it is deduplicated against c2pool;
#   3. objcopy --localize-hidden --keep-global-symbols=facade.symbols:
#      every defined symbol except the facade becomes local;
#   4. check_symbols.cmake: the object is written only if G1, G2 and G4
#      hold (see that file);
#   5. ltc_mweb_native: a static library holding that object.
# GNU ld and objcopy on ELF: Linux only. EXCLUDE_FROM_ALL: only a target
# that links it builds it (the KAT ltc_mweb_zkp_kat, src/impl/ltc/test).
#
# Litecoin builds libmw as C++14 (configure.ac:77-82, no GNU extensions)
# and links the fmt library; here fmt is header-only (FMT_HEADER_ONLY),
# which compiles the same fmt sources inline.

set(LTC_MWEB_NATIVE_SUPPORTED OFF)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT MSVC
        AND CMAKE_LINKER AND CMAKE_OBJCOPY AND CMAKE_NM)
    set(LTC_MWEB_NATIVE_SUPPORTED ON)
endif()
set(LTC_MWEB_NATIVE_SUPPORTED ${LTC_MWEB_NATIVE_SUPPORTED} PARENT_SCOPE)
if(NOT LTC_MWEB_NATIVE_SUPPORTED)
    message(STATUS "mweb_native: needs Linux with GNU ld, objcopy and nm; not built")
    return()
endif()

set(LTC_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/litecoin/src)
set(LTC_FMT ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/fmt/include)
set(LTC_ZKP ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/secp256k1-zkp)

# Build-time check: every vendored file still has the sha256 MANIFEST records.
set(MWN_MANIFEST_STAMP ${CMAKE_CURRENT_BINARY_DIR}/litecoin_manifest.stamp)
file(GLOB_RECURSE MWN_VENDORED LIST_DIRECTORIES false CONFIGURE_DEPENDS ${LTC_SRC}/*)
add_custom_command(
    OUTPUT ${MWN_MANIFEST_STAMP}
    COMMAND ${CMAKE_COMMAND}
            -DNAME=litecoin
            -DMANIFEST=${CMAKE_CURRENT_SOURCE_DIR}/../third_party/litecoin/MANIFEST
            -DVENDORED=${LTC_SRC}
            -DSTAMP=${MWN_MANIFEST_STAMP}
            -P ${LTC_ZKP}/verify_manifest.cmake
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/litecoin/MANIFEST
            ${LTC_ZKP}/verify_manifest.cmake
            ${MWN_VENDORED}
    COMMENT "mweb_native: checking vendored Litecoin files against MANIFEST"
    VERBATIM)
add_custom_target(ltc_mweb_native_manifest DEPENDS ${MWN_MANIFEST_STAMP})

# libmw/src minus the wallet (not vendored), and the three Core sources
# libmw calls into. blake3's C files are #included by crypto/Hasher.cpp.
file(GLOB_RECURSE MWN_LIBMW_SOURCES CONFIGURE_DEPENDS ${LTC_SRC}/libmw/src/*.cpp)
# Litecoin Core's connect and disconnect of one MWEB block and the formats
# it reads, for mweb_state.cpp (the MWEB state).
set(MWN_CORE_BLOCK_SOURCES
    ${LTC_SRC}/arith_uint256.cpp
    ${LTC_SRC}/chain.cpp
    ${LTC_SRC}/coins.cpp
    ${LTC_SRC}/crypto/sha256.cpp
    ${LTC_SRC}/crypto/siphash.cpp
    ${LTC_SRC}/mweb/mweb_node.cpp
    ${LTC_SRC}/primitives/block.cpp
    ${LTC_SRC}/primitives/transaction.cpp
    ${LTC_SRC}/script/script.cpp)
# Its relay checks and its script interpreter, for mweb_tx.cpp.
set(MWN_CORE_TX_SOURCES
    ${LTC_SRC}/consensus/tx_check.cpp
    ${LTC_SRC}/consensus/tx_verify.cpp
    ${LTC_SRC}/crypto/hmac_sha512.cpp
    ${LTC_SRC}/crypto/ripemd160.cpp
    ${LTC_SRC}/crypto/sha1.cpp
    ${LTC_SRC}/crypto/sha512.cpp
    ${LTC_SRC}/hash.cpp
    ${LTC_SRC}/mweb/mweb_policy.cpp
    ${LTC_SRC}/policy/feerate.cpp
    ${LTC_SRC}/policy/policy.cpp
    ${LTC_SRC}/pubkey.cpp
    ${LTC_SRC}/script/interpreter.cpp
    ${LTC_SRC}/script/script_error.cpp
    ${LTC_SRC}/script/standard.cpp
    ${LTC_SRC}/util/moneystr.cpp)
add_library(ltc_mweb_native_units OBJECT EXCLUDE_FROM_ALL
    ${MWN_LIBMW_SOURCES}
    ${LTC_SRC}/support/cleanse.cpp
    ${LTC_SRC}/uint256.cpp
    ${LTC_SRC}/util/strencodings.cpp
    ${MWN_CORE_BLOCK_SOURCES}
    ${MWN_CORE_TX_SOURCES}
    stubs/core_stubs.cpp
    stubs/core_node_stubs.cpp
    mweb_native.cpp
    mweb_state.cpp
    mweb_tx.cpp)
add_dependencies(ltc_mweb_native_units ltc_mweb_native_manifest)
set_target_properties(ltc_mweb_native_units PROPERTIES
    CXX_STANDARD 14
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)

# Nothing from c2pool's include directories: a Litecoin header must never
# resolve to a c2pool header of the same name (uint256.h, serialize.h...).
set_property(TARGET ltc_mweb_native_units PROPERTY INCLUDE_DIRECTORIES
    ${CMAKE_CURRENT_SOURCE_DIR}/stubs
    ${LTC_SRC}
    ${LTC_SRC}/libmw/include
    ${LTC_SRC}/libmw/deps/caches/include
    ${LTC_SRC}/libmw/deps/ghc/include
    ${LTC_SRC}/libmw/deps/mio/include
    ${LTC_FMT}
    ${LTC_ZKP}/upstream/include)
# Boost headers: the ones the c2pool targets use.
if(TARGET Boost::headers)
    target_link_libraries(ltc_mweb_native_units PRIVATE Boost::headers)
elseif(Boost_INCLUDE_DIRS)
    target_include_directories(ltc_mweb_native_units SYSTEM PRIVATE ${Boost_INCLUDE_DIRS})
else()
    message(FATAL_ERROR "mweb_native: no Boost headers")
endif()

# The top-level CMakeLists.txt forces core/boost_asio_compat.hpp into every
# C++ unit; it is c2pool code and stays out of this object.
get_target_property(_mwn_opts ltc_mweb_native_units COMPILE_OPTIONS)
if(_mwn_opts)
    string(REPLACE "$<$<COMPILE_LANGUAGE:CXX>:-include;core/boost_asio_compat.hpp>" ""
        _mwn_opts "${_mwn_opts}")
    list(REMOVE_ITEM _mwn_opts "")
    if(_mwn_opts MATCHES "boost_asio_compat")
        message(FATAL_ERROR "mweb_native: could not remove the boost_asio_compat.hpp -include")
    endif()
    set_property(TARGET ltc_mweb_native_units PROPERTY COMPILE_OPTIONS "${_mwn_opts}")
endif()

target_compile_definitions(ltc_mweb_native_units PRIVATE
    HAVE_CONFIG_H
    FMT_HEADER_ONLY)
# Upstream code, built as upstream builds it: its warnings are not c2pool's,
# and its asserts stay on in every build type (Litecoin refuses NDEBUG,
# compat/assumptions.h:17).
# -fno-sanitize=bool, for sanitizer builds: moving a file map that was never
# mapped copies a bool nobody has set (mio/mmap.hpp:1012). It is read after
# a map() only, which sets it (:1060, :1099, :1161).
target_compile_options(ltc_mweb_native_units PRIVATE
    -w
    -UNDEBUG
    -fno-sanitize=bool
    -fno-gnu-unique
    -include ${LTC_ZKP}/c2pool_zkp_prefix.h)

set(MWN_MERGED ${CMAKE_CURRENT_BINARY_DIR}/ltc_mweb_native_merged.o)
set(MWN_LOCAL ${CMAKE_CURRENT_BINARY_DIR}/ltc_mweb_native_local.o)
set(MWN_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/ltc_mweb_native.o)
add_custom_command(
    OUTPUT ${MWN_OBJECT}
    COMMAND ${CMAKE_LINKER} -r --force-group-allocation -o ${MWN_MERGED}
            $<TARGET_OBJECTS:ltc_mweb_native_units>
    COMMAND ${CMAKE_OBJCOPY} --localize-hidden
            --keep-global-symbols=${CMAKE_CURRENT_SOURCE_DIR}/facade.symbols
            ${MWN_MERGED} ${MWN_LOCAL}
    COMMAND ${CMAKE_COMMAND}
            -DNM=${CMAKE_NM}
            -DMERGED=${MWN_MERGED}
            -DOBJ=${MWN_LOCAL}
            -DFACADE=${CMAKE_CURRENT_SOURCE_DIR}/facade.symbols
            -DUNDEFINED_ALLOW=${CMAKE_CURRENT_SOURCE_DIR}/undefined.allow
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_symbols.cmake
    COMMAND ${CMAKE_COMMAND} -E copy ${MWN_LOCAL} ${MWN_OBJECT}
    DEPENDS ltc_mweb_native_units
            $<TARGET_OBJECTS:ltc_mweb_native_units>
            ${CMAKE_CURRENT_SOURCE_DIR}/facade.symbols
            ${CMAKE_CURRENT_SOURCE_DIR}/undefined.allow
            ${CMAKE_CURRENT_SOURCE_DIR}/check_symbols.cmake
    COMMENT "mweb_native: one object, facade symbols only (G1, G2, G4)"
    COMMAND_EXPAND_LISTS
    VERBATIM)
set_source_files_properties(${MWN_OBJECT} PROPERTIES
    EXTERNAL_OBJECT TRUE
    GENERATED TRUE)

add_library(ltc_mweb_native STATIC EXCLUDE_FROM_ALL ${MWN_OBJECT})
set_target_properties(ltc_mweb_native PROPERTIES LINKER_LANGUAGE CXX)
find_package(Threads REQUIRED)
target_link_libraries(ltc_mweb_native INTERFACE ltc_secp256k1_zkp Threads::Threads)

# For ctest: the same checks on the built object (CMakeLists.txt in test/).
set(LTC_MWEB_NATIVE_CHECK_ARGS
    -DNM=${CMAKE_NM}
    -DMERGED=${MWN_MERGED}
    -DOBJ=${MWN_OBJECT}
    -DFACADE=${CMAKE_CURRENT_SOURCE_DIR}/facade.symbols
    -DUNDEFINED_ALLOW=${CMAKE_CURRENT_SOURCE_DIR}/undefined.allow
    -P ${CMAKE_CURRENT_SOURCE_DIR}/check_symbols.cmake
    PARENT_SCOPE)
