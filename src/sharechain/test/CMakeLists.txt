if (BUILD_TESTING AND GTest_FOUND)
    # get_chain_bound_test.cpp: X1 stage A1, get_chain's bounds check walks n
    # steps instead of the whole chain; old and new side by side over random
    # forests (random_forest.hpp). In this allowlisted target (the #769 trap).
    # merged_payout_hash_memo_test.cpp: the compute_merged_payout_hash memo
    # (merged_payout_hash_memo.hpp): key fields, LRU replacement, threads.
    # share_variants_load_throw_test.cpp: ShareVariants::load frees the share
    # it allocated when the read throws (a live-instance count is the oracle).
    # prepared_list_same_hash_test.cpp: PreparedList keeps one node per hash
    # (the same share twice in a batch), checked against a verbatim copy of
    # the previous header (prepared_list_master_ref.hpp).
    # chain_generation_test.cpp: ShareChain::generation() changes on every
    # structure change (each mutator, random forests) and only then; a source
    # pin on the members that write the share maps.
    add_executable(sharechain_test share_test.cpp share_variants_clone_ownership_test.cpp
        get_chain_bound_test.cpp merged_payout_hash_memo_test.cpp
        share_variants_load_throw_test.cpp prepared_list_same_hash_test.cpp chain_generation_test.cpp)
    target_link_libraries(sharechain_test PRIVATE
        GTest::gtest_main GTest::gtest
        core ltc
    )
    target_link_libraries(sharechain_test PRIVATE c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)  # OBJECT-lib SCC direct-naming (#22/#39)

    include(GoogleTest)
    include_directories(${gtest_SOURCE_DIR}/include ${gtest_SOURCE_DIR})
    # #1130 source-structural KAT reads the shipped node.cpp / protocol_*.cpp
    # of all five lanes; give it the src/impl path.
    target_compile_definitions(sharechain_test PRIVATE
        C2POOL_IMPL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../impl")

    gtest_add_tests(sharechain_test "" AUTO)
endif()