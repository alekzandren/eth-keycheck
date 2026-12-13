add_executable(keycheck_tests
        test_derive.cpp
        test_bip39.cpp)

target_link_libraries(keycheck_tests PRIVATE keycheck_core GTest::gtest_main)
target_compile_definitions(keycheck_tests PRIVATE
        KEYCHECK_WORDLIST_PATH="${bip39_words_SOURCE_DIR}/english.txt")

include(GoogleTest)
gtest_discover_tests(keycheck_tests)