# SPDX-FileCopyrightText: 2025 Glen Gibb
#
# SPDX-License-Identifier: Apache-2.0

# Define test data directory
add_definitions(-DTESTDATADIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata")

set(COMMON_SRCS main.cpp)
set(TESTS test_internet_checksum test_hash test_meter_counter_bounds
  test_meter_color_aware test_resubmit test_register_bounds test_counter_meter)
foreach(TEST_NAME ${TESTS})
  add_executable(${TEST_NAME}
    ${COMMON_SRCS}
    ${TEST_NAME}.cpp
  )

  target_link_libraries(${TEST_NAME}
    psaswitch
    gtest
    bmapps
  )
  if(WITH_THRIFT)
    target_link_libraries(${TEST_NAME}
      psaswitch_thrift
    )
  endif()

  target_include_directories(${TEST_NAME} PRIVATE
    ..
    ${CMAKE_SOURCE_DIR}/targets/test_utils
  )

  add_test(NAME psa_switch/${TEST_NAME} COMMAND ${TEST_NAME})
endforeach()

add_executable(psa_switch_test_all
  ${COMMON_SRCS}
  test_internet_checksum.cpp
  test_hash.cpp
  test_meter_counter_bounds.cpp
  test_meter_color_aware.cpp
  test_resubmit.cpp
  test_register_bounds.cpp
  test_counter_meter.cpp
)

target_link_libraries(psa_switch_test_all
  psaswitch
  #psaswitch_thrift
  gtest
  bmapps
)
if(WITH_THRIFT)
  target_link_libraries(psa_switch_test_all
    psaswitch_thrift
  )
endif()

target_include_directories(psa_switch_test_all PRIVATE
  ..
  ${CMAKE_SOURCE_DIR}/targets/test_utils
)

set_target_properties(psa_switch_test_all PROPERTIES
  OUTPUT_NAME test_all
)

add_test(NAME psa_switch/test_all COMMAND test_all
  CONFIGURATIONS test_all
)
