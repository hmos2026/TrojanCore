cmake_minimum_required(VERSION 3.16)
project(dshconnect_native CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CORE_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../../../../core)
set(MBEDTLS_DIR ${CORE_ROOT}/third_party/mbedtls)

file(GLOB MBEDTLS_SOURCES ${MBEDTLS_DIR}/library/*.c)

add_library(core SHARED
  napi_init.cpp
  ${CORE_ROOT}/src/core_api.cpp
  ${CORE_ROOT}/src/engine.cpp
  ${CORE_ROOT}/src/tcp_flow.cpp
  ${CORE_ROOT}/src/udp_flow.cpp
  ${CORE_ROOT}/src/trojan_client.cpp
  ${CORE_ROOT}/src/tls_stream.cpp
  ${CORE_ROOT}/src/net_util.cpp
  ${CORE_ROOT}/src/packet.cpp
  ${CORE_ROOT}/src/geoip.cpp
  ${CORE_ROOT}/src/dns_filter.cpp
  ${CORE_ROOT}/src/dns_parse.cpp
  ${CORE_ROOT}/src/fragment.cpp
  ${CORE_ROOT}/src/pac.cpp
  ${CORE_ROOT}/src/direct_stream.cpp
  ${CORE_ROOT}/src/sni_sniffer.cpp
  ${CORE_ROOT}/src/udp_relay.cpp
  ${MBEDTLS_SOURCES})

target_include_directories(core PRIVATE
  ${CORE_ROOT}/src
  ${MBEDTLS_DIR}/include
  ${MBEDTLS_DIR}/library)

target_compile_definitions(core PRIVATE
  MBEDTLS_CONFIG_FILE="mbedtls/mbedtls_config.h"
  DSH_OHOS=1)

target_compile_options(core PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter)

target_link_libraries(core PUBLIC
  libace_napi.z.so
  libhilog_ndk.z.so
  pthread)
