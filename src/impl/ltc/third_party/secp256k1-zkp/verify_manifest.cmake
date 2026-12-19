# SPDX-License-Identifier: AGPL-3.0-or-later
# cmake [-DNAME=<label>] -DMANIFEST=<file> -DVENDORED=<dir> -DSTAMP=<file>
#       -P verify_manifest.cmake
#
# Fails unless every MANIFEST entry not marked "x" exists under VENDORED with the
# recorded sha256, and VENDORED holds no other file. Writes STAMP on success.
# verify.py additionally checks the git blob ids and the upstream tree id.

if(NOT DEFINED NAME OR NAME STREQUAL "")
    set(NAME secp256k1-zkp)
endif()
file(STRINGS "${MANIFEST}" lines)
set(expected 0)
set(errors "")
foreach(line IN LISTS lines)
    if(line MATCHES "^#" OR line STREQUAL "")
        continue()
    endif()
    string(REGEX MATCH "^([0-7]+) ([0-9a-f]+) ([0-9a-f]+) ([^ ]+)( x)?$" m "${line}")
    if(NOT m)
        message(FATAL_ERROR "${NAME} MANIFEST: bad line: ${line}")
    endif()
    set(sha256 "${CMAKE_MATCH_3}")
    set(path "${CMAKE_MATCH_4}")
    if(CMAKE_MATCH_5)
        continue()
    endif()
    math(EXPR expected "${expected} + 1")
    if(NOT EXISTS "${VENDORED}/${path}")
        string(APPEND errors "  missing: ${path}\n")
        continue()
    endif()
    file(SHA256 "${VENDORED}/${path}" have)
    if(NOT have STREQUAL sha256)
        string(APPEND errors "  differs from upstream: ${path}\n")
    endif()
endforeach()

file(GLOB_RECURSE present LIST_DIRECTORIES false "${VENDORED}/*")
list(LENGTH present n_present)
if(NOT n_present EQUAL expected)
    string(APPEND errors "  ${n_present} files under ${VENDORED}, MANIFEST lists ${expected}\n")
endif()

if(errors)
    message(FATAL_ERROR "${NAME}: vendored tree does not match MANIFEST\n${errors}")
endif()
file(WRITE "${STAMP}" "ok ${expected}\n")
