# SPDX-FileCopyrightText: 2018 Barefoot Networks, Inc.
#
# SPDX-License-Identifier: Apache-2.0

SUBDIRS = .

AM_CPPFLAGS += \
-isystem $(top_srcdir)/third_party/gtest/include \
-I$(srcdir)/.. \
-I$(srcdir)/ \
-I$(top_srcdir)/targets/test_utils \
-DTESTDATADIR=\"$(srcdir)/testdata\"
LDADD = $(builddir)/../libpsaswitch.la \
$(top_builddir)/third_party/gtest/libgtest.la \
$(top_builddir)/src/bm_apps/libbmapps.la

# Define unit tests
common_source = main.cpp
TESTS = test_internet_checksum \
test_hash \
test_meter_counter_bounds \
test_meter_color_aware \
test_resubmit \
test_register_bounds \
test_counter_meter

check_PROGRAMS = $(TESTS) test_all

# Sources for tests
test_internet_checksum_SOURCES = $(common_source) test_internet_checksum.cpp
test_hash_SOURCES = $(common_source) test_hash.cpp
test_meter_counter_bounds_SOURCES = $(common_source) test_meter_counter_bounds.cpp
test_meter_color_aware_SOURCES = $(common_source) test_meter_color_aware.cpp
test_resubmit_SOURCES = $(common_source) test_resubmit.cpp
test_register_bounds_SOURCES = $(common_source) test_register_bounds.cpp
test_counter_meter_SOURCES = $(common_source) test_counter_meter.cpp

test_all_SOURCES = $(common_source) \
test_internet_checksum.cpp \
test_hash.cpp \
test_meter_counter_bounds.cpp \
test_meter_color_aware.cpp \
test_resubmit.cpp \
test_register_bounds.cpp \
test_counter_meter.cpp

EXTRA_DIST = \
testdata/psa-resubmit-port.p4 \
testdata/psa-resubmit-port.json \
testdata/psa-counter-meter.p4 \
testdata/psa-counter-meter.json
