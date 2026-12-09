# Differential fuzzer for the Dash coinbase value: the production C++
# (src/impl/dash: subsidy, masternode payee outputs, the v36 amounts rule and
# both v36 coinbase builders) against the Lean oracle exported from the locked
# closed part of ../dash-coinbase (spec/challenge). Testing only; never part of
# a default or release build, and not reachable from the top-level
# CMakeLists.txt.
#
# Stand-alone, from a c2pool checkout, a Lean toolchain and the node's
# dependencies (Boost with Boost.Log, nlohmann_json, yaml-cpp, LevelDB), taken
# from the repository's own conanfile.txt so the pins are the node's:
#
#   conan install . --output-folder build-dash-fuzz/conan --build=missing
#   cmake -S proto/lean/dash-coinbase-fuzz -B build-dash-fuzz -DCMAKE_CXX_COMPILER=clang++ \
#         -DCMAKE_C_COMPILER=clang \
#         -DCMAKE_TOOLCHAIN_FILE="$PWD/build-dash-fuzz/conan/conan_toolchain.cmake"
#   cmake --build build-dash-fuzz --target diff_dash_coinbase
#   build-dash-fuzz/diff_dash_coinbase -runs=1000000 corpus-dir
#
# Without conan, pass the header directories and the Boost.Log libraries
# instead: -DDEPS_INCLUDE_DIRS="<dir>;<dir>" -DDEPS_LIBRARIES="<lib>;<lib>".
#
# The c2pool sources the fuzzer compiles are listed in compiled-sources.txt and
# compiled in place from src/; the CI path filter must cover every entry.
# The oracle is built from a copy of ../dash-coinbase that holds every file
# except spec/solution/ and .lake/, the files the spec lock covers. So the
# oracle comes from the closed part only and never from a proof. A gate run may
# instead pass LEAN_PROJECT (its own verified copy) and LEAN_BIN_DIR.
cmake_minimum_required(VERSION 3.20)
project(dash_coinbase_diff_fuzz LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR
    "the fuzzer needs clang (libFuzzer); the compilers are ${CMAKE_C_COMPILER_ID} / ${CMAKE_CXX_COMPILER_ID}. "
    "Configure with -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++.")
endif()

get_filename_component(DASH_REPO "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(DASH_SPEC_SRC "${CMAKE_CURRENT_SOURCE_DIR}/../dash-coinbase")

set(LEAN_PROJECT "" CACHE PATH "Copy of the spec project to build the oracle from (default: made here)")
set(LEAN_BIN_DIR "" CACHE PATH "Lean toolchain bin/ holding lake and lean (default: found through lake)")
set(C2POOL_SRC "${DASH_REPO}/src" CACHE PATH "c2pool src/")
set(DEPS_INCLUDE_DIRS "" CACHE STRING "Header directories of Boost, nlohmann_json, yaml-cpp and LevelDB (instead of conan)")
set(DEPS_LIBRARIES "" CACHE STRING "Boost.Log and its Boost dependencies, as libraries (instead of conan)")

# The oracle project: the closed part only.
if(NOT LEAN_PROJECT)
  set(LEAN_PROJECT "${CMAKE_CURRENT_BINARY_DIR}/oracle_project")
  file(REMOVE_RECURSE "${LEAN_PROJECT}")
  file(COPY "${DASH_SPEC_SRC}/" DESTINATION "${LEAN_PROJECT}"
       PATTERN ".lake" EXCLUDE
       PATTERN ".git" EXCLUDE
       PATTERN "solution" EXCLUDE)
  if(EXISTS "${LEAN_PROJECT}/spec/solution")
    message(FATAL_ERROR "the oracle copy holds spec/solution; refusing to build the oracle from it")
  endif()
endif()

# The toolchain the project pins (lean-toolchain), found through lake.
if(NOT LEAN_BIN_DIR)
  find_program(DASH_LAKE lake HINTS "$ENV{ELAN_HOME}/bin" "$ENV{HOME}/.elan/bin")
  if(NOT DASH_LAKE)
    message(FATAL_ERROR "lake not found. Install elan (https://lean-lang.org) or pass -DLEAN_BIN_DIR=<toolchain>/bin.")
  endif()
  execute_process(COMMAND "${DASH_LAKE}" env lean --print-prefix
                  WORKING_DIRECTORY "${LEAN_PROJECT}"
                  OUTPUT_VARIABLE dash_lean_prefix OUTPUT_STRIP_TRAILING_WHITESPACE
                  RESULT_VARIABLE dash_rc)
  if(NOT dash_rc EQUAL 0 OR NOT EXISTS "${dash_lean_prefix}/bin/lake")
    message(FATAL_ERROR "could not find the Lean toolchain through ${DASH_LAKE} (got '${dash_lean_prefix}')")
  endif()
  set(LEAN_BIN_DIR "${dash_lean_prefix}/bin")
endif()

include("${CMAKE_CURRENT_SOURCE_DIR}/LeanOracle.cmake")

lean_oracle_library(dash_coinbase_oracle
  LEAN_PROJECT "${LEAN_PROJECT}"
  LEAN_BIN_DIR "${LEAN_BIN_DIR}"
  PACKAGE dashcoinbase
  LEAN_LIB DashSpec
  INIT_MODULES DashSpec.Oracle)

# The node's dependencies: explicit directories, or the conan packages of the
# repository's conanfile.txt.
if(DEPS_INCLUDE_DIRS)
  set(DASH_DEP_TARGETS ${DEPS_LIBRARIES})
else()
  find_package(Boost REQUIRED COMPONENTS log thread filesystem atomic)
  find_package(nlohmann_json REQUIRED)
  find_package(yaml-cpp REQUIRED)
  find_package(leveldb REQUIRED)
  set(DASH_DEP_TARGETS Boost::log Boost::thread Boost::filesystem Boost::atomic
      nlohmann_json::nlohmann_json yaml-cpp::yaml-cpp leveldb::leveldb)
endif()

add_diff_fuzzer(diff_dash_coinbase
  BINDING "${CMAKE_CURRENT_SOURCE_DIR}/binding.hpp"
  ORACLE dash_coinbase_oracle
  INCLUDE_DIRS "${C2POOL_SRC}" "${C2POOL_SRC}/btclibs" "${DASH_REPO}/include"
               "${C2POOL_SRC}/impl/dash/coin/vendor/dashscript/secp256k1/include"
               ${DEPS_INCLUDE_DIRS})

# The production translation units the headers under test call into, compiled
# in place with the same sanitizers. compiled-sources.txt is the one list; a
# missing entry stops the configure.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/compiled-sources.txt" dash_listed REGEX "^[^#]")
set(DASH_COMPILED_SOURCES "")
foreach(rel IN LISTS dash_listed)
  string(STRIP "${rel}" rel)
  if(rel STREQUAL "")
    continue()
  endif()
  set(abs "${DASH_REPO}/${rel}")
  if(NOT EXISTS "${abs}")
    message(FATAL_ERROR "compiled-sources.txt names ${rel}, which does not exist")
  endif()
  list(APPEND DASH_COMPILED_SOURCES "${abs}")
  if(rel MATCHES "^src/impl/dash/crypto/x11/.*[.]c$")
    set_source_files_properties("${abs}" PROPERTIES INCLUDE_DIRECTORIES "${C2POOL_SRC}/impl/dash/crypto/x11")
  endif()
endforeach()
# Both executables of add_diff_fuzzer: the verdict binary and its labels-only
# classify build (diff_dash_coinbase_classify), which run_fuzz.sh uses only in
# the replay after a campaign.
foreach(dash_target IN ITEMS diff_dash_coinbase diff_dash_coinbase_classify)
  target_sources(${dash_target} PRIVATE ${DASH_COMPILED_SOURCES})
  target_link_libraries(${dash_target} PRIVATE ${DASH_DEP_TARGETS} pthread)
endforeach()
