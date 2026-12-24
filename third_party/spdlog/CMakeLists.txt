# SPDX-FileCopyrightText: 2025 Glen Gibb
#
# SPDX-License-Identifier: Apache-2.0

# spdlog is a header-only library, so we just need to install the headers
file(GLOB_RECURSE SPDLOG_HEADERS "bm/spdlog/*.h")

# Create interface library
add_library(spdlog INTERFACE)

# Set include directories
target_include_directories(spdlog INTERFACE
  ${CMAKE_CURRENT_SOURCE_DIR}
)

# Install headers
# FIXME: evaluate whether this is needed
install(DIRECTORY bm/spdlog
  DESTINATION include/bm
  FILES_MATCHING PATTERN "*.h"
)

# Install the license notices with the headers. Upstream spdlog also installs
# the one of fmt with the bundled fmt headers.
install(FILES LICENSE
  DESTINATION include/bm/spdlog
)
install(FILES bm/spdlog/fmt/bundled/fmt.license.rst
  DESTINATION include/bm/spdlog/fmt/bundled
)
