# Fails unless the CTest file of a build directory registers at least one
# test named <SUITE>.<Name>, as `ctest -N -R "^<SUITE>\."` would list it.
# It reads the file and runs no ctest, so it writes nothing under the build
# directory's Testing/: a nested ctest there rewrites the running ctest's
# Testing/Temporary/LastTest.log.
#
#   cmake -DCTEST_FILE=<dir>/CTestTestfile.cmake -DSUITE=<suite>
#         -P check_ctest_lists.cmake
foreach(_v CTEST_FILE SUITE)
    if(NOT DEFINED ${_v} OR "${${_v}}" STREQUAL "")
        message(FATAL_ERROR "check_ctest_lists: ${_v} is not set")
    endif()
endforeach()

file(READ "${CTEST_FILE}" _ctest)
# Drop bracket quoting ([=[name]=]) first: a list element with an unpaired
# "[" would make list(LENGTH) miscount.
string(REGEX REPLACE "\\[=*\\[|\\]=*\\]" "" _ctest "${_ctest}")
string(REGEX MATCHALL "add_test\\(${SUITE}\\.[A-Za-z0-9_]+" _listed "${_ctest}")
list(LENGTH _listed _have)
if(_have EQUAL 0)
    message(FATAL_ERROR "check_ctest_lists: ${CTEST_FILE} lists no ${SUITE}.* test")
endif()
message(STATUS "check_ctest_lists: ${_have} ${SUITE}.* tests listed")
