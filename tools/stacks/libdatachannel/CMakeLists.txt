# Builds parley-libdatachannel against the libdatachannel checkout LIBDATACHANNEL_SOURCE names (tools/stacks/install.sh
# fetches it at the commit tools/stacks/oracles.tsv pins), linked statically, without media or WebSocket support.
cmake_minimum_required(VERSION 3.16)
project(parley-libdatachannel CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT LIBDATACHANNEL_SOURCE)
	message(FATAL_ERROR "set LIBDATACHANNEL_SOURCE to a libdatachannel checkout with its submodules")
endif()

set(NO_WEBSOCKET ON CACHE BOOL "" FORCE)
set(NO_MEDIA ON CACHE BOOL "" FORCE)
set(NO_EXAMPLES ON CACHE BOOL "" FORCE)
set(NO_TESTS ON CACHE BOOL "" FORCE)
set(USE_GNUTLS OFF CACHE BOOL "" FORCE)
set(USE_MBEDTLS OFF CACHE BOOL "" FORCE)
set(USE_NICE OFF CACHE BOOL "" FORCE)
set(PREFER_SYSTEM_LIB OFF CACHE BOOL "" FORCE)
add_subdirectory(${LIBDATACHANNEL_SOURCE} libdatachannel EXCLUDE_FROM_ALL)

find_package(OpenSSL REQUIRED)

add_executable(parley-libdatachannel driver.cpp)
target_link_libraries(parley-libdatachannel PRIVATE datachannel-static OpenSSL::Crypto)
