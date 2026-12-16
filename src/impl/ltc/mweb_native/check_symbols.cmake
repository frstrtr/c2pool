# SPDX-License-Identifier: AGPL-3.0-or-later
# Symbol checks on the libmw object (see CMakeLists.txt). Fails unless:
#   G1a  MERGED (the relocatable object before objcopy) defines no
#        STB_GNU_UNIQUE ("u") symbol: objcopy cannot make one local.
#   G1b  OBJ (after objcopy) defines exactly the global symbols listed in
#        FACADE, nothing more and nothing less.
#   G2   OBJ needs no secp256k1_* symbol: every secp256k1 call binds to the
#        c2pool_zkp_* names of the vendored secp256k1-zkp.
#   G4   every other symbol OBJ needs matches a pattern in UNDEFINED_ALLOW:
#        the C library, the compiler runtime, the C++ standard library and
#        c2pool_zkp_*. Any other name would bind to c2pool's code of the
#        same name at the final link.
#   cmake -DNM=<nm> -DMERGED=<obj> -DOBJ=<obj> -DFACADE=<file>
#         -DUNDEFINED_ALLOW=<file> [-DSTAMP=<file>] -P check_symbols.cmake
foreach(v NM MERGED OBJ FACADE UNDEFINED_ALLOW)
    if(NOT DEFINED ${v} OR "${${v}}" STREQUAL "")
        message(FATAL_ERROR "check_symbols.cmake: ${v} not set")
    endif()
endforeach()
if(DEFINED STAMP AND NOT "${STAMP}" STREQUAL "")
    file(REMOVE "${STAMP}")
endif()

function(read_list path out)
    file(STRINGS "${path}" lines)
    set(items "")
    foreach(line IN LISTS lines)
        string(STRIP "${line}" line)
        if(line STREQUAL "" OR line MATCHES "^#")
            continue()
        endif()
        list(APPEND items "${line}")
    endforeach()
    set(${out} "${items}" PARENT_SCOPE)
endfunction()

function(run_nm out)
    execute_process(COMMAND "${NM}" ${ARGN}
        OUTPUT_VARIABLE text ERROR_VARIABLE err RESULT_VARIABLE rc)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "mweb_native: ${NM} ${ARGN} failed (${rc}): ${err}")
    endif()
    string(REPLACE "\n" ";" lines "${text}")
    set(${out} "${lines}" PARENT_SCOPE)
endfunction()

set(errors "")

# G1a
run_nm(merged_lines --defined-only "${MERGED}")
set(unique "")
foreach(line IN LISTS merged_lines)
    if(line MATCHES "^[0-9A-Fa-f]+ u (.+)$")
        list(APPEND unique "${CMAKE_MATCH_1}")
    endif()
endforeach()
if(unique)
    list(JOIN unique "\n    " shown)
    string(APPEND errors
        "  G1a: STB_GNU_UNIQUE symbols (build with -fno-gnu-unique):\n    ${shown}\n")
endif()

# G1b
read_list("${FACADE}" facade)
run_nm(global_lines --defined-only -g "${OBJ}")
set(globals "")
foreach(line IN LISTS global_lines)
    if(line MATCHES "^[0-9A-Fa-f]+ [A-Za-z] (.+)$")
        list(APPEND globals "${CMAKE_MATCH_1}")
    endif()
endforeach()
set(extra "${globals}")
list(REMOVE_ITEM extra ${facade})
set(missing "${facade}")
list(REMOVE_ITEM missing ${globals})
if(extra)
    list(LENGTH extra n_extra)
    list(SUBLIST extra 0 40 shown)
    list(JOIN shown "\n    " shown)
    string(APPEND errors "  G1b: ${n_extra} global symbols not in the facade list:\n    ${shown}\n")
endif()
if(missing)
    list(JOIN missing "\n    " shown)
    string(APPEND errors "  G1b: facade symbols not defined:\n    ${shown}\n")
endif()

# G2 and G4
read_list("${UNDEFINED_ALLOW}" allow)
run_nm(undef_lines -u "${OBJ}")
set(n_undef 0)
set(bad_zkp "")
set(bad "")
foreach(line IN LISTS undef_lines)
    if(NOT line MATCHES "^ *[A-Za-z] (.+)$")
        continue()
    endif()
    set(name "${CMAKE_MATCH_1}")
    math(EXPR n_undef "${n_undef} + 1")
    if(name MATCHES "^secp256k1_")
        list(APPEND bad_zkp "${name}")
        continue()
    endif()
    set(ok FALSE)
    foreach(pattern IN LISTS allow)
        if(name MATCHES "${pattern}")
            set(ok TRUE)
            break()
        endif()
    endforeach()
    if(NOT ok)
        list(APPEND bad "${name}")
    endif()
endforeach()
if(bad_zkp)
    list(JOIN bad_zkp "\n    " shown)
    string(APPEND errors
        "  G2: unprefixed secp256k1 symbols (c2pool_zkp_prefix.h not forced in):\n    ${shown}\n")
endif()
if(bad)
    list(JOIN bad "\n    " shown)
    string(APPEND errors "  G4: needed symbols outside ${UNDEFINED_ALLOW}:\n    ${shown}\n")
endif()

if(errors)
    message(FATAL_ERROR "mweb_native: symbol check failed\n${errors}")
endif()
list(LENGTH globals n_globals)
message(STATUS "mweb_native: symbols ok (${n_globals} global, ${n_undef} needed)")
if(DEFINED STAMP AND NOT "${STAMP}" STREQUAL "")
    file(WRITE "${STAMP}" "ok ${n_globals} ${n_undef}\n")
endif()
