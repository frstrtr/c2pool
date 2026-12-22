# SPDX-License-Identifier: AGPL-3.0-or-later
# c2pool-ltc-mweb-check: the helper process that runs libmw for c2pool-ltc's
# advisory MWEB check (src/impl/ltc/coin/mweb_advisor.hpp). It links the
# libmw object (../mweb_native) and nothing from c2pool; c2pool-ltc links
# neither (a ctest checks that).
#
# Built where the libmw object is built (Linux) and where glibc has
# posix_spawn_file_actions_addclosefrom_np (2.34+, checked in
# ../CMakeLists.txt): the node spawns the helper only with that file
# action. Elsewhere the advisor reports available=false.
# EXCLUDE_FROM_ALL, like the libmw object: built when named (the release
# packaging and the KATs that run it).

if(NOT TARGET ltc_mweb_native OR NOT LTC_MWEB_HAVE_ADDCLOSEFROM)
    message(STATUS "mweb_check: needs the libmw object and posix_spawn_file_actions_addclosefrom_np; not built")
    return()
endif()

# The top-level CMakeLists.txt forces core/boost_asio_compat.hpp into every
# C++ unit; it is c2pool code and stays out of the helper.
function(ltc_mweb_check_drop_forced_include tgt)
    get_target_property(_opts ${tgt} COMPILE_OPTIONS)
    if(_opts)
        string(REPLACE "$<$<COMPILE_LANGUAGE:CXX>:-include;core/boost_asio_compat.hpp>" ""
            _opts "${_opts}")
        list(REMOVE_ITEM _opts "")
        if(_opts MATCHES "boost_asio_compat")
            message(FATAL_ERROR "mweb_check: could not remove the boost_asio_compat.hpp -include")
        endif()
        set_property(TARGET ${tgt} PROPERTY COMPILE_OPTIONS "${_opts}")
    endif()
endfunction()

# The helper's first statements: one copy, linked into the helper and into
# every test helper (src/impl/ltc/test).
add_library(ltc_mweb_check_prologue STATIC EXCLUDE_FROM_ALL
    mweb_check_prologue.cpp)
target_include_directories(ltc_mweb_check_prologue PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
ltc_mweb_check_drop_forced_include(ltc_mweb_check_prologue)

# The LevelDB store of the MWEB state (../mweb_native/mweb_state.hpp).
add_library(ltc_mweb_state_store STATIC EXCLUDE_FROM_ALL state_store_leveldb.cpp)
target_link_libraries(ltc_mweb_state_store PUBLIC ${LEVELDB_LIBRARIES} Threads::Threads)
if(LEVELDB_INCLUDE_DIRS)
    target_include_directories(ltc_mweb_state_store SYSTEM PUBLIC ${LEVELDB_INCLUDE_DIRS})
endif()
ltc_mweb_check_drop_forced_include(ltc_mweb_state_store)

add_executable(c2pool-ltc-mweb-check EXCLUDE_FROM_ALL mweb_check_main.cpp mweb_state_server.cpp mweb_tx_server.cpp)
target_link_libraries(c2pool-ltc-mweb-check PRIVATE ltc_mweb_check_prologue ltc_mweb_native ltc_mweb_state_store)
ltc_mweb_check_drop_forced_include(c2pool-ltc-mweb-check)
# Beside c2pool-ltc: the node's default helper path is the directory of
# /proc/self/exe.
set_target_properties(c2pool-ltc-mweb-check PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY $<TARGET_FILE_DIR:c2pool-ltc>)

set(LTC_MWEB_CHECK_BUILT ON PARENT_SCOPE)
