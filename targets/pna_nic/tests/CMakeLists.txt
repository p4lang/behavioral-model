# SPDX-FileCopyrightText: 2025 Glen Gibb
#
# SPDX-License-Identifier: Apache-2.0

# Define test data directory
add_definitions(-DTESTDATADIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata")
add_definitions(-DBMSIM_TESTDATADIR="${CMAKE_SOURCE_DIR}/tests/testdata")

add_executable(test_parse_pna
  main.cpp
  test_parse_pna.cpp
)

target_link_libraries(test_parse_pna
  pnanic
  gtest
  test_utils
  bmapps
)

target_include_directories(test_parse_pna PRIVATE
  ..
  ${CMAKE_SOURCE_DIR}/targets/test_utils
)

add_test(NAME pna_nic/test_parse_pna COMMAND test_parse_pna)

add_executable(pna_nic_test_meter_counter_bounds
  main.cpp
  test_meter_counter_bounds.cpp
)

target_link_libraries(pna_nic_test_meter_counter_bounds
  pnanic
  gtest
  bmapps
)

target_include_directories(pna_nic_test_meter_counter_bounds PRIVATE
  ..
)

set_target_properties(pna_nic_test_meter_counter_bounds PROPERTIES
  OUTPUT_NAME test_meter_counter_bounds
)

add_test(NAME pna_nic/test_meter_counter_bounds
  COMMAND pna_nic_test_meter_counter_bounds)

add_executable(pna_nic_test_hash
  main.cpp
  test_hash.cpp
)

target_link_libraries(pna_nic_test_hash
  pnanic
  gtest
  bmapps
)

target_include_directories(pna_nic_test_hash PRIVATE
  ..
)

set_target_properties(pna_nic_test_hash PROPERTIES
  OUTPUT_NAME test_hash
)

add_test(NAME pna_nic/test_hash
  COMMAND pna_nic_test_hash)

add_executable(pna_nic_test_direct_counter
  main.cpp
  test_direct_counter.cpp
)

target_link_libraries(pna_nic_test_direct_counter
  pnanic
  gtest
  bmapps
)

target_include_directories(pna_nic_test_direct_counter PRIVATE
  ..
)

set_target_properties(pna_nic_test_direct_counter PROPERTIES
  OUTPUT_NAME test_direct_counter
)

add_test(NAME pna_nic/test_direct_counter
  COMMAND pna_nic_test_direct_counter)

# FIXME: do we want the test_all target?
