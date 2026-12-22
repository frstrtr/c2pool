
set(ltc_coin_impl 
    rpc_data.hpp
    rpc.hpp rpc.cpp
    p2p_connection.hpp p2p_connection.cpp
    p2p_node.cpp p2p_node.hpp 
    p2p_messages.hpp
    node.hpp
    coin_node.hpp coin_node.cpp
    mweb_advisor.hpp mweb_advisor.cpp mweb_advisor_json.hpp
    mweb_process.hpp mweb_process.cpp
    mweb_state_client.hpp mweb_state_client.cpp
)

set(ltc_coin_interface
    txidcache.hpp
    node_interface.hpp
    block.hpp
    transaction.hpp transaction.cpp
    header_chain.hpp
    mempool.hpp
    template_builder.hpp
)


add_library(ltc_coin OBJECT ${ltc_coin_interface} ${ltc_coin_impl})

target_link_libraries(ltc_coin core nlohmann_json::nlohmann_json)
# The MWEB helper is started (mweb_process.cpp) only with
# posix_spawn_file_actions_addclosefrom_np (checked in ../CMakeLists.txt).
if(LTC_MWEB_HAVE_ADDCLOSEFROM)
    target_compile_definitions(ltc_coin PRIVATE LTC_MWEB_HAVE_ADDCLOSEFROM=1)
endif()