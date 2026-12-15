add_executable(keycheck_tests
  test_bip39.cpp
  test_derive.cpp
  test_scanner.cpp)

target_link_libraries(keycheck_tests PRIVATE keycheck_core GTest::gtest_main)
target_compile_definitions(keycheck_tests PRIVATE
  KEYCHECK_WORDLIST_PATH="${KEYCHECK_WORDLIST_FILE}")

if(MSVC)
  target_compile_options(keycheck_tests PRIVATE /W4)
else()
  target_compile_options(keycheck_tests PRIVATE -Wall -Wextra)
endif()

include(GoogleTest)
gtest_discover_tests(keycheck_tests)
