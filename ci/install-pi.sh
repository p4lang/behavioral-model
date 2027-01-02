#!/bin/sh

# SPDX-FileCopyrightText: 2026 Fabian Ruffy
#
# SPDX-License-Identifier: Apache-2.0

set -e

# Temporary pin to PR p4lang/PI#721 for cross-repo CI verification
git clone https://github.com/harshitgupta62/PI.git
cd PI
git checkout 78f11096256f02fac59799e761e9bb68b988322e
git submodule update --init --recursive

cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DPI_WITH_PROTO=ON \
  -DPI_WITH_BMV2=OFF \
  -DPI_ENABLE_TESTS=OFF \
  -DPI_ENABLE_EXAMPLES=OFF
cmake --build build -j"$(nproc)"
sudo cmake --install build
sudo ldconfig
