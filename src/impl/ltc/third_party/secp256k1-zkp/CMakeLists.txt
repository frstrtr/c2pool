# SPDX-License-Identifier: AGPL-3.0-or-later
# Build wiring for the vendored secp256k1-zkp (see PROVENANCE.txt). This file is
# c2pool's own; ./upstream/ is litecoind's src/secp256k1-zkp, unmodified, minus
# the one file MANIFEST marks "x".
#
# ltc_secp256k1_zkp: static library, EXCLUDE_FROM_ALL, so only a target that
# links it builds it. Today the only such target is the KAT ltc_mweb_zkp_kat
# (src/impl/ltc/test). No c2pool binary links it.
#
# Do not link it into a target that also links the system libsecp256k1
# (SECP256K1_LIBRARIES in the top-level CMakeLists.txt): both export secp256k1_*
# C symbols, some with different signatures (secp256k1_schnorrsig_*). Phase 1b of
# docs/design/ltc-mweb-native.md prefixes the exported names first.
#
# Configuration = litecoind's configure.ac (v0.21.5.8, line 1775):
#   --disable-shared --with-pic --with-bignum=no --enable-module-generator
#   --enable-module-recovery --enable-module-commitment --enable-module-bulletproof
#   --enable-module-aggsig --enable-module-schnorrsig --enable-module-extrakeys
#   --enable-experimental
# and upstream/configure.ac's auto choices: __int128 -> 64-bit field and scalar,
# x86_64 inline asm when it compiles, endomorphism off. One deviation: no static
# ecmult_gen table (USE_ECMULT_STATIC_PRECOMPUTATION); the same table is built at
# context creation by the same code. Results are identical.

include(CheckCSourceCompiles)

set(ZKP_DIR ${CMAKE_CURRENT_SOURCE_DIR}/upstream)

# Build-time check: every vendored file still has the sha256 MANIFEST records.
set(ZKP_STAMP ${CMAKE_CURRENT_BINARY_DIR}/zkp_manifest.stamp)
file(GLOB_RECURSE ZKP_FILES LIST_DIRECTORIES false CONFIGURE_DEPENDS ${ZKP_DIR}/*)
add_custom_command(
    OUTPUT ${ZKP_STAMP}
    COMMAND ${CMAKE_COMMAND}
            -DMANIFEST=${CMAKE_CURRENT_SOURCE_DIR}/MANIFEST
            -DVENDORED=${ZKP_DIR}
            -DSTAMP=${ZKP_STAMP}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/verify_manifest.cmake
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/MANIFEST
            ${CMAKE_CURRENT_SOURCE_DIR}/verify_manifest.cmake
            ${ZKP_FILES}
    COMMENT "secp256k1-zkp: checking vendored files against MANIFEST"
    VERBATIM)
add_custom_target(ltc_secp256k1_zkp_manifest DEPENDS ${ZKP_STAMP})

add_library(ltc_secp256k1_zkp STATIC EXCLUDE_FROM_ALL ${ZKP_DIR}/src/secp256k1.c)
add_dependencies(ltc_secp256k1_zkp ltc_secp256k1_zkp_manifest)
set_target_properties(ltc_secp256k1_zkp PROPERTIES
    C_STANDARD 99
    POSITION_INDEPENDENT_CODE ON)

target_include_directories(ltc_secp256k1_zkp BEFORE
    PRIVATE ${ZKP_DIR} ${ZKP_DIR}/src
    PUBLIC  ${ZKP_DIR}/include)

target_compile_definitions(ltc_secp256k1_zkp PRIVATE
    SECP256K1_BUILD
    USE_NUM_NONE=1
    USE_FIELD_INV_BUILTIN=1
    USE_SCALAR_INV_BUILTIN=1
    ENABLE_MODULE_GENERATOR=1
    ENABLE_MODULE_RECOVERY=1
    ENABLE_MODULE_COMMITMENT=1
    ENABLE_MODULE_BULLETPROOF=1
    ENABLE_MODULE_AGGSIG=1
    ENABLE_MODULE_SCHNORRSIG=1
    ENABLE_MODULE_EXTRAKEYS=1)

check_c_source_compiles("
int main(void) { unsigned __int128 x = 1; x <<= 64; return (int)(x >> 127); }"
    C2POOL_ZKP_HAVE_INT128)
if(C2POOL_ZKP_HAVE_INT128)
    target_compile_definitions(ltc_secp256k1_zkp PRIVATE
        HAVE___INT128=1 USE_FIELD_5X52=1 USE_SCALAR_4X64=1)
else()
    target_compile_definitions(ltc_secp256k1_zkp PRIVATE
        USE_FIELD_10X26=1 USE_SCALAR_8X32=1)
endif()

# upstream/build-aux/m4/bitcoin_secp.m4 SECP_64BIT_ASM_CHECK, same snippet.
# With -fsanitize in CMAKE_C_FLAGS the field asm (field_5x52_asm_impl.h) fails
# with "impossible constraints" (too few free registers), so sanitizer builds
# use the C field code instead; both give the same results.
if(NOT CMAKE_C_FLAGS MATCHES "-fsanitize=")
    check_c_source_compiles("
#include <stdint.h>
int main(void) {
  uint64_t a = 11, tmp;
  __asm__ __volatile__(\"movq \$0x100000000,%1; mulq %%rsi\" : \"+a\"(a) : \"S\"(tmp) : \"cc\", \"%rdx\");
  return 0;
}" C2POOL_ZKP_HAVE_X86_64_ASM)
endif()
# The check result is cached; the -fsanitize test is repeated here so a build
# dir reconfigured with sanitizer C flags drops the asm too.
if(C2POOL_ZKP_HAVE_X86_64_ASM AND NOT CMAKE_C_FLAGS MATCHES "-fsanitize=")
    target_compile_definitions(ltc_secp256k1_zkp PRIVATE USE_ASM_X86_64=1)
endif()

# Upstream C, built as upstream builds it: its own warnings are not c2pool's.
if(MSVC)
    target_compile_options(ltc_secp256k1_zkp PRIVATE /w)
else()
    target_compile_options(ltc_secp256k1_zkp PRIVATE -w)
endif()
