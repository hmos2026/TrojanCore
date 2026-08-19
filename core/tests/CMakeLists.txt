cmake_minimum_required(VERSION 3.16)
project(dshconnect_core_host_tests CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../third_party/mbedtls
                 ${CMAKE_BINARY_DIR}/mbedtls EXCLUDE_FROM_ALL)

add_executable(test_packet test_packet.cpp ../src/packet.cpp ../src/fragment.cpp)
target_include_directories(test_packet PRIVATE ../src)

add_executable(test_dns test_dns.cpp ../src/dns_filter.cpp ../src/dns_parse.cpp)
target_include_directories(test_dns PRIVATE ../src)

add_executable(test_geoip test_geoip.cpp ../src/geoip.cpp)
target_include_directories(test_geoip PRIVATE ../src)

add_executable(test_pac test_pac.cpp ../src/pac.cpp)
target_include_directories(test_pac PRIVATE ../src)

add_executable(test_direct test_direct.cpp ../src/direct_stream.cpp ../src/sni_sniffer.cpp ../src/net_util.cpp)
target_include_directories(test_direct PRIVATE ../src)
target_link_libraries(test_direct PRIVATE pthread)

add_executable(test_trojan_client
  test_trojan_client.cpp
  ../src/tls_stream.cpp
  ../src/trojan_client.cpp
  ../src/net_util.cpp)
target_include_directories(test_trojan_client PRIVATE ../src)
target_link_libraries(test_trojan_client PRIVATE mbedtls)

add_executable(test_sni test_sni.cpp ../src/sni_sniffer.cpp)
target_include_directories(test_sni PRIVATE ../src)

add_executable(test_engine
  test_engine.cpp
  ../src/engine.cpp
  ../src/tcp_flow.cpp
  ../src/udp_flow.cpp
  ../src/trojan_client.cpp
  ../src/tls_stream.cpp
  ../src/net_util.cpp
  ../src/packet.cpp
  ../src/fragment.cpp
  ../src/geoip.cpp
  ../src/dns_filter.cpp
  ../src/dns_parse.cpp
  ../src/pac.cpp
  ../src/direct_stream.cpp
  ../src/sni_sniffer.cpp
  ../src/udp_relay.cpp)
target_include_directories(test_engine PRIVATE ../src)
target_link_libraries(test_engine PRIVATE mbedtls pthread)
