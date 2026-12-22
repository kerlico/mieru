add_library(kerlico-mieru STATIC
  mieru.cpp
  inbound.cpp
)
target_link_libraries(kerlico-mieru
  PUBLIC kerlico-outbound
  PRIVATE kerlico-crypto pthread)
target_include_directories(kerlico-mieru
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include
  PUBLIC ${CMAKE_SOURCE_DIR}/src)

add_executable(mieru_tests tests/mieru.cpp)
target_link_libraries(mieru_tests PRIVATE kerlico-mieru kerlico-crypto)
add_test(NAME mieru COMMAND mieru_tests)

add_executable(mieru_inbound_tests tests/inbound.cpp)
target_link_libraries(mieru_inbound_tests PRIVATE kerlico-mieru kerlico-crypto kerlico-outbound)
add_test(NAME mieru_inbound COMMAND mieru_inbound_tests)

add_executable(mieru_stress_tests tests/stress_boundary.cpp)
target_link_libraries(mieru_stress_tests PRIVATE kerlico-mieru kerlico-crypto kerlico-outbound)
add_test(NAME mieru_stress COMMAND mieru_stress_tests)
