# The MWEB advisor (coin/mweb_advisor.cpp) spawns its helper only with
# posix_spawn_file_actions_addclosefrom_np (glibc 2.34+).
include(CheckSymbolExists)
set(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
check_symbol_exists(posix_spawn_file_actions_addclosefrom_np "spawn.h" LTC_MWEB_HAVE_ADDCLOSEFROM)
unset(CMAKE_REQUIRED_DEFINITIONS)

add_subdirectory(coin)
# litecoind's secp256k1-zkp, vendored for native MWEB (#2137). EXCLUDE_FROM_ALL.
add_subdirectory(third_party/secp256k1-zkp)
# The vendored libmw as one isolated object (#2137). EXCLUDE_FROM_ALL.
add_subdirectory(mweb_native)
# The helper process that runs libmw for the advisor (#2137).
add_subdirectory(mweb_check)

add_library(ltc OBJECT
    config_coin.hpp config_coin.cpp config_pool.hpp config_pool.cpp config.hpp
    node.hpp node.cpp
    peer.hpp
    protocol_actual.cpp protocol_legacy.cpp
    messages.hpp
    share_types.hpp share.hpp
)

target_link_libraries(ltc core pool sharechain ltc_coin btclibs c2pool_storage ${SECP256K1_LIBRARIES})

add_subdirectory(test)