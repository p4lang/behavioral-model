# SPDX-FileCopyrightText: 2025 Glen Gibb
#
# SPDX-License-Identifier: Apache-2.0

# FIXME: Makefile.am contains references to WITH_SYSREPO. How is this set?

# Include directories
include_directories(
  ${CMAKE_CURRENT_BINARY_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/../../include
  ${CMAKE_CURRENT_SOURCE_DIR}/../simple_switch
  ${CMAKE_CURRENT_SOURCE_DIR}/../../PI
)

if(WITH_THRIFT)
  include_directories(
    ${CMAKE_CURRENT_BINARY_DIR}/../simple_switch/gen-cpp
  )
endif()

# Create simpleswitchgrpc library
add_library(simpleswitchgrpc STATIC
  switch_runner.cpp
  ${PROTO_GENERATED_FILES}
)

find_package(absl CONFIG QUIET)
if(absl_FOUND)
  message(STATUS "absl found.  Linking extra libraries for simple_switch_grpc.")
  set(EXTRA_LINK_LIBRARIES
      absl_strings
      absl_synchronization
  )
else()
  message(STATUS "absl not found.  No extra libraries being linked for simple_switch_grpc.")
  set(EXTRA_LINK_LIBRARIES
  )
endif()

target_link_libraries(simpleswitchgrpc
  simpleswitch
  bmpi
  bm_grpc_dataplane
  ${PROTOBUF_LIBRARIES}
  ${GRPC_LIBRARIES}
  ${EXTRA_LINK_LIBRARIES}
)

target_include_directories(simpleswitchgrpc PRIVATE
  ${CMAKE_BINARY_DIR}/services/cpp_out
  ${CMAKE_BINARY_DIR}/services/grpc_out
)

if(WITH_THRIFT)
  target_link_libraries(simpleswitchgrpc
    bmruntime
    runtimestubs
    simpleswitch_thrift
  )
endif()

# Create simple_switch_grpc executable
add_executable(simple_switch_grpc
  main.cpp
)

find_package(PkgConfig REQUIRED)
pkg_check_modules(GRPCPP REQUIRED grpc++)

target_link_libraries(simple_switch_grpc PRIVATE
  simpleswitchgrpc
  PI::pifeproto
  PI::pigrpcserver
  PI::pi
  $<$<PLATFORM_ID:Linux>:-Wl,--whole-archive>
  bmpi
  $<$<PLATFORM_ID:Linux>:-Wl,--no-whole-archive>
  PI::pip4info
  PI::piprotobuf
  ${PROTOBUF_LIBRARIES}
  ${GRPCPP_LIBRARIES}
)

if(WITH_THRIFT)
  target_link_libraries(simple_switch_grpc PRIVATE
         thrift
         simpleswitch_thrift
  )
endif()

# We follow this tutorial to link with grpc++_reflection:
# https://github.com/grpc/grpc/blob/master/doc/server_reflection_tutorial.md
#target_link_options(simple_switch_grpc PRIVATE
#  -Wl
#  --no-as-needed
#  -lgrpc++_reflection
#  --as-needed
#  -rdynamic
#)

# Install simple_switch_grpc executable
install(TARGETS simple_switch_grpc
  RUNTIME DESTINATION bin
)

# Build the tests
add_subdirectory(tests)
