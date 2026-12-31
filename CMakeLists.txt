# kerlico/mieru — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.22)
project(kerlico-mieru LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

add_library(kerlico-mieru STATIC
  src/mieru.cpp
  src/inbound.cpp
  src/session_types.cpp
  src/users.cpp
  src/session.cpp
  src/session_read.cpp
  src/session_write.cpp
  src/link.cpp
  src/tcp_read.cpp
  src/tcp_write.cpp
  src/udp_read.cpp
  src/udp_write.cpp
  src/tcp_relay.cpp
  src/landing.cpp
  src/inner_socks.cpp
  src/udp_relay.cpp
  src/module.cpp)
target_include_directories(kerlico-mieru PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-mieru PUBLIC kerlico-module  PRIVATE kerlico-crypto pthread)
kerlico_add_protocol(NAME mieru TARGET kerlico-mieru)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-mieru-server)
endif()

if(KERLICO_BUILD_TESTS)
  target_compile_definitions(kerlico-mieru PRIVATE KERLICO_MIERU_TESTS)
  kerlico_add_test(mieru SOURCES tests/mieru.cpp LIBS kerlico-mieru kerlico-crypto)
  kerlico_add_test(mieru_inbound SOURCES tests/inbound.cpp LIBS kerlico-mieru kerlico-crypto)
  kerlico_add_test(mieru_stress SOURCES tests/stress_boundary.cpp LIBS kerlico-mieru kerlico-crypto)
endif()
