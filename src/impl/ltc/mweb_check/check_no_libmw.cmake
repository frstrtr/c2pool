# SPDX-License-Identifier: AGPL-3.0-or-later
# ctest LtcMwebNoLibmwInNode: c2pool-ltc links neither the libmw object
# (../mweb_native) nor the vendored zkp library; only the helper does.
#   -DNM=<nm> -DREADELF=<readelf> -DBIN=<c2pool-ltc> -DFACADE=<facade.symbols>
# Fails when the binary defines or needs a facade symbol, holds a
# c2pool_zkp_ symbol, or has a NEEDED entry naming either library.

foreach(v NM READELF BIN FACADE)
    if(NOT DEFINED ${v} OR "${${v}}" STREQUAL "")
        message(FATAL_ERROR "check_no_libmw: -D${v} is required")
    endif()
endforeach()

execute_process(COMMAND ${NM} -A ${BIN}
    OUTPUT_VARIABLE _syms ERROR_VARIABLE _err RESULT_VARIABLE _rc)
if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "check_no_libmw: nm ${BIN} failed (${_rc}): ${_err}")
endif()
string(LENGTH "${_syms}" _len)
if(_len LESS 1000)
    message(FATAL_ERROR "check_no_libmw: nm ${BIN} printed ${_len} bytes; a stripped binary cannot be checked")
endif()

file(STRINGS ${FACADE} _facade)
set(_bad "")
foreach(s IN LISTS _facade)
    if(s STREQUAL "")
        continue()
    endif()
    string(FIND "${_syms}" " ${s}\n" _at)
    if(NOT _at EQUAL -1)
        list(APPEND _bad "${s}")
    endif()
endforeach()
string(REGEX MATCHALL "[ \t]c2pool_zkp_[A-Za-z0-9_]+" _zkp "${_syms}")
list(LENGTH _zkp _nzkp)

execute_process(COMMAND ${READELF} -d ${BIN}
    OUTPUT_VARIABLE _dyn ERROR_VARIABLE _err RESULT_VARIABLE _rc)
if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "check_no_libmw: readelf -d ${BIN} failed (${_rc}): ${_err}")
endif()
string(REGEX MATCHALL "\\(NEEDED\\)[^\n]*\\[[^]\n]*(mweb|zkp)[^]\n]*\\]" _needed "${_dyn}")

if(_bad OR _nzkp GREATER 0 OR _needed)
    message(FATAL_ERROR "check_no_libmw: ${BIN} carries libmw or zkp code: "
        "facade symbols [${_bad}], ${_nzkp} c2pool_zkp_ symbols, NEEDED [${_needed}]")
endif()
message(STATUS "check_no_libmw: ${BIN}: no facade symbol, no c2pool_zkp_ symbol, no such NEEDED entry")
