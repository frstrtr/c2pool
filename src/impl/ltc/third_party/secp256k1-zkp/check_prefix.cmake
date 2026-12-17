# SPDX-License-Identifier: AGPL-3.0-or-later
# Fails the build if the compiled unit of ltc_secp256k1_zkp defines a global
# symbol without the c2pool_zkp_ prefix (see c2pool_zkp_prefix.h).
#   cmake -DNM=<nm> -DOBJ=<object> -DPREFIX=c2pool_zkp_ -DSTRIP_UNDERSCORE=<bool>
#         -DSTAMP=<file> -P check_prefix.cmake
# STRIP_UNDERSCORE: Mach-O symbol names start with "_".
foreach(v NM OBJ PREFIX STAMP)
    if(NOT DEFINED ${v} OR "${${v}}" STREQUAL "")
        message(FATAL_ERROR "check_prefix.cmake: ${v} not set")
    endif()
endforeach()
file(REMOVE "${STAMP}")

execute_process(COMMAND "${NM}" -g "${OBJ}"
    OUTPUT_VARIABLE out ERROR_VARIABLE err RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "secp256k1-zkp: ${NM} -g ${OBJ} failed (${rc}): ${err}")
endif()

# Defined symbols print as "<value> <type> <name>". Undefined ones (U, w, v)
# have no value field, so the pattern skips them.
string(REPLACE "\n" ";" lines "${out}")
set(prefixed 0)
set(bad "")
foreach(line IN LISTS lines)
    if(line MATCHES "^[0-9A-Fa-f]+ [A-Za-z] (.+)$")
        set(name "${CMAKE_MATCH_1}")
        if(STRIP_UNDERSCORE AND name MATCHES "^_(.+)$")
            set(name "${CMAKE_MATCH_1}")
        endif()
        # AddressSanitizer adds one ODR indicator per instrumented global,
        # named after it: __odr_asan.<name> (GCC) or __odr_asan_gen_<name>
        # (Clang). <name> is what is checked.
        if(name MATCHES "^__odr_asan(\\.|_gen_)(.+)$")
            set(name "${CMAKE_MATCH_2}")
        endif()
        string(FIND "${name}" "${PREFIX}" at)
        if(at EQUAL 0)
            math(EXPR prefixed "${prefixed} + 1")
        else()
            list(APPEND bad "${name}")
        endif()
    endif()
endforeach()

if(bad)
    list(JOIN bad "\n  " shown)
    message(FATAL_ERROR "secp256k1-zkp: global symbols without the ${PREFIX} "
        "prefix (add them to c2pool_zkp_prefix.h):\n  ${shown}")
endif()
if(prefixed EQUAL 0)
    message(FATAL_ERROR "secp256k1-zkp: no ${PREFIX} symbol in the nm output "
        "of ${OBJ}; the output format was not understood")
endif()
file(WRITE "${STAMP}" "${prefixed} global symbols, all ${PREFIX}*\n")
