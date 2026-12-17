# SPDX-License-Identifier: AGPL-3.0-or-later
# Build wiring for the vendored secp256k1-zkp (see PROVENANCE.txt). This file is
# c2pool's own; ./upstream/ is litecoind's src/secp256k1-zkp, unmodified, minus
# the one file MANIFEST marks "x".
#
# ltc_secp256k1_zkp: static library, EXCLUDE_FROM_ALL, so only a target that
# links it builds it. Today the only such target is the KAT ltc_mweb_zkp_kat
# (src/impl/ltc/test). No c2pool binary links it.
#
# Every global name the library defines carries the prefix c2pool_zkp_
# (c2pool_zkp_prefix.h, applied by the build unit c2pool_zkp_unit.c), so it can
# share a binary with the system libsecp256k1 (SECP256K1_LIBRARIES in the
# top-level CMakeLists.txt): both export the same secp256k1_* C names, some
# with different signatures (secp256k1_schnorrsig_*). check_prefix.cmake runs
# nm on the compiled unit before the archive is made, and the archive is not
# made if a global symbol lacks the prefix. c2pool code includes
# include/ltc_secp256k1_zkp.h, never an upstream header directly.
#
# Configuration = litecoind's configure.ac (v0.21.5.8, line 1775):
#   --disable-shared --with-pic --with-bignum=no --enable-module-generator
#   --enable-module-recovery --enable-module-commitment --enable-module-bulletproof
#   --enable-module-aggsig --enable-module-schnorrsig --enable-module-extrakeys
#   --enable-experimental
# and upstream/configure.ac's auto choices: __int128 -> 64-bit field and scalar,
# x86_64 inline asm when it compiles, the __builtin_* checks, endomorphism off.
# One deviation: no static ecmult_gen table (USE_ECMULT_STATIC_PRECOMPUTATION);
# the same table is built at context creation by the same code. Results are
# identical.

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

# The compiled unit: an object library, so the prefix check below can read it
# before the archive exists.
add_library(ltc_secp256k1_zkp_unit OBJECT EXCLUDE_FROM_ALL
    ${CMAKE_CURRENT_SOURCE_DIR}/c2pool_zkp_unit.c)
add_dependencies(ltc_secp256k1_zkp_unit ltc_secp256k1_zkp_manifest)
set_target_properties(ltc_secp256k1_zkp_unit PROPERTIES
    C_STANDARD 99
    POSITION_INDEPENDENT_CODE ON)

target_include_directories(ltc_secp256k1_zkp_unit BEFORE
    PRIVATE ${ZKP_DIR} ${ZKP_DIR}/src)

target_compile_definitions(ltc_secp256k1_zkp_unit PRIVATE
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
    target_compile_definitions(ltc_secp256k1_zkp_unit PRIVATE
        HAVE___INT128=1 USE_FIELD_5X52=1 USE_SCALAR_4X64=1)
else()
    target_compile_definitions(ltc_secp256k1_zkp_unit PRIVATE
        USE_FIELD_10X26=1 USE_SCALAR_8X32=1)
endif()

# upstream/configure.ac:201-264: the same five builtins, so the build uses
# what litecoind's build uses. Without them upstream/src falls back to portable
# loops that give the same results on every input upstream passes, only slower.
set(_zkp_builtin_EXPECT    "__builtin_expect(0,0)")
set(_zkp_builtin_POPCOUNT  "__builtin_popcount(0)")
set(_zkp_builtin_POPCOUNTL "__builtin_popcountl(0)")
set(_zkp_builtin_CTZL      "__builtin_ctzl(0)")
set(_zkp_builtin_CLZLL     "__builtin_clzll(1)")
foreach(_zkp_name EXPECT POPCOUNT POPCOUNTL CTZL CLZLL)
    check_c_source_compiles("
void myfunc(void) { (void)${_zkp_builtin_${_zkp_name}}; }
int main(void) { myfunc(); return 0; }" C2POOL_ZKP_HAVE_BUILTIN_${_zkp_name})
    if(C2POOL_ZKP_HAVE_BUILTIN_${_zkp_name})
        target_compile_definitions(ltc_secp256k1_zkp_unit PRIVATE
            HAVE_BUILTIN_${_zkp_name}=1)
    endif()
endforeach()

# upstream/build-aux/m4/bitcoin_secp.m4 SECP_64BIT_ASM_CHECK, same snippet.
# With -fsanitize the field asm (field_5x52_asm_impl.h) fails with "impossible
# constraints" (too few free registers), so sanitizer builds use the C field
# code instead; both give the same results. The flags are looked for in
# CMAKE_C_FLAGS, the build type's CMAKE_C_FLAGS_<CONFIG> and this directory's
# COMPILE_OPTIONS (add_compile_options above it).
string(TOUPPER "${CMAKE_BUILD_TYPE}" _zkp_config)
get_directory_property(_zkp_dir_options COMPILE_OPTIONS)
set(_zkp_c_flags "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${_zkp_config}} ${_zkp_dir_options}")
set(_zkp_sanitized OFF)
if(_zkp_c_flags MATCHES "-fsanitize=")
    set(_zkp_sanitized ON)
endif()
if(NOT _zkp_sanitized)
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
if(C2POOL_ZKP_HAVE_X86_64_ASM AND NOT _zkp_sanitized)
    target_compile_definitions(ltc_secp256k1_zkp_unit PRIVATE USE_ASM_X86_64=1)
endif()

# upstream/src/modules/schnorrsig/main_impl.h:444 checks
# n_sigs < (size_t)(1 << 31): the shift reaches the sign bit of an int,
# which GCC defines and UBSan's shift-base check reports at every batch
# verify of a build whose C flags sanitize. Such builds turn off only that
# check, only for this unit; upstream/ is unchanged.
if(_zkp_sanitized AND NOT MSVC)
    target_compile_options(ltc_secp256k1_zkp_unit PRIVATE -fno-sanitize=shift-base)
endif()

# Upstream C, built as upstream builds it: its own warnings are not c2pool's.
if(MSVC)
    target_compile_options(ltc_secp256k1_zkp_unit PRIVATE /w)
else()
    target_compile_options(ltc_secp256k1_zkp_unit PRIVATE -w)
endif()

# Prefix check: every global symbol of the compiled unit is c2pool_zkp_*.
# The stamp is written only when the check passes, so a failed check runs
# again on the next build. Without nm (MSVC) it cannot run; the configure log
# says so, and the two-library KAT is not built there (src/impl/ltc/test).
set(ZKP_PREFIX_STAMP ${CMAKE_CURRENT_BINARY_DIR}/zkp_prefix.stamp)
if(CMAKE_NM)
    add_custom_command(
        OUTPUT ${ZKP_PREFIX_STAMP}
        COMMAND ${CMAKE_COMMAND}
                -DNM=${CMAKE_NM}
                -DOBJ=$<TARGET_OBJECTS:ltc_secp256k1_zkp_unit>
                -DPREFIX=c2pool_zkp_
                -DSTRIP_UNDERSCORE=$<BOOL:${APPLE}>
                -DSTAMP=${ZKP_PREFIX_STAMP}
                -P ${CMAKE_CURRENT_SOURCE_DIR}/check_prefix.cmake
        DEPENDS ltc_secp256k1_zkp_unit
                $<TARGET_OBJECTS:ltc_secp256k1_zkp_unit>
                ${CMAKE_CURRENT_SOURCE_DIR}/check_prefix.cmake
        COMMENT "secp256k1-zkp: every global symbol carries c2pool_zkp_"
        VERBATIM)
    add_custom_target(ltc_secp256k1_zkp_prefix DEPENDS ${ZKP_PREFIX_STAMP})
else()
    message(STATUS "secp256k1-zkp: no nm; the c2pool_zkp_ symbol check does not run")
    add_custom_target(ltc_secp256k1_zkp_prefix)
endif()

add_library(ltc_secp256k1_zkp STATIC EXCLUDE_FROM_ALL
    $<TARGET_OBJECTS:ltc_secp256k1_zkp_unit>)
add_dependencies(ltc_secp256k1_zkp ltc_secp256k1_zkp_prefix)
target_include_directories(ltc_secp256k1_zkp
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
