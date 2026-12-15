cmake_minimum_required(VERSION 3.24)
project(keycheck VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "" FORCE)
endif()

option(KEYCHECK_WERROR "Treat warnings as errors" ON)
option(KEYCHECK_SANITIZE "Build with sanitizers" OFF)

if(MSVC AND NOT KEYCHECK_SANITIZE)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_library(keycheck_warnings INTERFACE)
if(MSVC)
  target_compile_options(keycheck_warnings INTERFACE /W4 /permissive- /Zc:__cplusplus /utf-8 /EHsc)
  if(KEYCHECK_WERROR)
    target_compile_options(keycheck_warnings INTERFACE /WX)
  endif()
else()
  target_compile_options(keycheck_warnings INTERFACE -Wall -Wextra -Wpedantic -Wshadow)
  if(KEYCHECK_WERROR)
    target_compile_options(keycheck_warnings INTERFACE -Werror)
  endif()
endif()

if(KEYCHECK_SANITIZE)
  if(MSVC)
    add_compile_options(/fsanitize=address)
  else()
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=thread)
  endif()
endif()

find_package(Threads REQUIRED)

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

# ---------- libsecp256k1 ----------
set(SECP256K1_ENABLE_MODULE_ECDH OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_RECOVERY OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_EXTRAKEYS OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_SCHNORRSIG OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_ELLSWIFT OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_VALGRIND OFF CACHE BOOL "" FORCE)
set(SECP256K1_DISABLE_SHARED ON CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_STATIC ON CACHE BOOL "" FORCE)
FetchContent_Declare(secp256k1
  GIT_REPOSITORY https://github.com/bitcoin-core/secp256k1.git
  GIT_TAG v0.4.1
  GIT_SHALLOW TRUE)

# ---------- libcurl ----------
set(BUILD_CURL_EXE OFF CACHE BOOL "" FORCE)
set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_LIBCURL_DOCS OFF CACHE BOOL "" FORCE)
set(BUILD_MISC_DOCS OFF CACHE BOOL "" FORCE)
set(HTTP_ONLY ON CACHE BOOL "" FORCE)
set(CURL_USE_SCHANNEL ON CACHE BOOL "" FORCE)
set(CURL_ZLIB OFF CACHE BOOL "" FORCE)
set(CURL_BROTLI OFF CACHE BOOL "" FORCE)
set(CURL_ZSTD OFF CACHE BOOL "" FORCE)
set(CURL_USE_LIBPSL OFF CACHE BOOL "" FORCE)
set(CURL_USE_LIBSSH2 OFF CACHE BOOL "" FORCE)
set(USE_NGHTTP2 OFF CACHE BOOL "" FORCE)
set(CURL_DISABLE_LDAP ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_LDAPS ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_FTP ON CACHE BOOL "" FORCE)
set(ENABLE_DEBUG OFF CACHE BOOL "" FORCE)
FetchContent_Declare(curl
  GIT_REPOSITORY https://github.com/curl/curl.git
  GIT_TAG curl-8_11_1
  GIT_SHALLOW TRUE)

# ---------- nlohmann/json ----------
FetchContent_Declare(nlohmann_json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.3
  GIT_SHALLOW TRUE)

# ---------- GoogleTest ----------
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
FetchContent_Declare(googletest
  GIT_REPOSITORY https://github.com/google/googletest.git
  GIT_TAG v1.15.2
  GIT_SHALLOW TRUE)

# ---------- Official BIP39 wordlist ----------
FetchContent_Declare(bip39_words
        URL https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt
        DOWNLOAD_NO_EXTRACT TRUE)

FetchContent_MakeAvailable(secp256k1 curl nlohmann_json googletest bip39_words)

set(KEYCHECK_WORDLIST_FILE "${bip39_words_SOURCE_DIR}/english.txt")
if(NOT EXISTS "${KEYCHECK_WORDLIST_FILE}")
    message(FATAL_ERROR
            "BIP39 wordlist not found at ${KEYCHECK_WORDLIST_FILE}.\n"
            "Download english.txt from https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt\n"
            "and set -DFETCHCONTENT_SOURCE_DIR_BIP39_WORDS=<dir-with-english.txt>")
endif()

# ---------- Core ----------
add_library(keycheck_core STATIC
  src/balance_client.cpp
  src/bip32.cpp
  src/bip39.cpp
  src/config.cpp
  src/derive.cpp
  src/hex.cpp
  src/keccak.cpp
  src/pipeline.cpp
  src/rate_limiter.cpp
  src/scanner.cpp
  src/sha256.cpp
  src/sha512.cpp
  src/storage.cpp
  src/util.cpp)

target_include_directories(keycheck_core PUBLIC include)
target_link_libraries(keycheck_core
  PUBLIC secp256k1 nlohmann_json::nlohmann_json Threads::Threads keycheck_warnings
  PRIVATE CURL::libcurl)
target_compile_definitions(keycheck_core PRIVATE CURL_STATICLIB WIN32_LEAN_AND_MEAN NOMINMAX)

add_executable(keycheck src/main.cpp)
target_link_libraries(keycheck PRIVATE keycheck_core)

add_custom_command(TARGET keycheck POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
          "${KEYCHECK_WORDLIST_FILE}"
          "$<TARGET_FILE_DIR:keycheck>/bip39-english.txt"
  COMMAND ${CMAKE_COMMAND}
          "-DSRC=${CMAKE_CURRENT_SOURCE_DIR}/config.example.json"
          "-DDST=$<TARGET_FILE_DIR:keycheck>/config.json"
          -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/copy_if_absent.cmake"
  COMMENT "Staging wordlist and default config next to keycheck.exe")

enable_testing()
add_subdirectory(tests)
