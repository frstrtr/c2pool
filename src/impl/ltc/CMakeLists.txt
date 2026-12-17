add_subdirectory(coin)
# litecoind's secp256k1-zkp, vendored for native MWEB (#2137). EXCLUDE_FROM_ALL.
add_subdirectory(third_party/secp256k1-zkp)
# The vendored libmw as one isolated object (#2137). EXCLUDE_FROM_ALL.
add_subdirectory(mweb_native)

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