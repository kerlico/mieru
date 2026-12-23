cmake_minimum_required(VERSION 3.20)
project(kerlico-mieru LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra -Wno-unused-parameter)

enable_testing()

string(REPLACE "-DNDEBUG" "" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
string(REPLACE "-DNDEBUG" "" CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")

include(cmake/BuildBoringSSL.cmake)
kerlico_build_boringssl()

add_subdirectory(src/core)
add_subdirectory(src/dns)
add_subdirectory(src/outbound)
add_subdirectory(src/protocols/mieru)

add_executable(kerlico-mieru-server src/main.cpp)
target_include_directories(kerlico-mieru-server PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party
)
target_link_libraries(kerlico-mieru-server PRIVATE
  kerlico-mieru
  kerlico-outbound
  kerlico-dns
  kerlico-core
  kerlico-crypto
  pthread
)
