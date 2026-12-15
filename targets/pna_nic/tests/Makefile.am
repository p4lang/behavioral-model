# SPDX-FileCopyrightText: 2024 Marvell Technology, Inc.
#
# SPDX-License-Identifier: Apache-2.0

SUBDIRS = .

AM_CPPFLAGS += \
-isystem $(top_srcdir)/third_party/gtest/include \
-I$(srcdir)/.. \
-I$(srcdir)/ \
-I$(top_srcdir)/targets/test_utils \
-DTESTDATADIR=\"$(srcdir)/testdata\"

LDADD = $(builddir)/../libpnanic.la \
$(top_builddir)/third_party/gtest/libgtest.la \
$(top_builddir)/targets/test_utils/libtargetstestutils.la \
$(top_builddir)/src/bm_apps/libbmapps.la

# Define unit tests
common_source = main.cpp
TESTS = test_parse_pna test_meter_counter_bounds test_hash test_programs

check_PROGRAMS = $(TESTS) test_all

# Sources for tests
test_parse_pna_SOURCES = $(common_source) test_parse_pna.cpp
test_meter_counter_bounds_SOURCES = $(common_source) test_meter_counter_bounds.cpp
test_hash_SOURCES = $(common_source) test_hash.cpp
test_programs_SOURCES = $(common_source) test_programs.cpp

test_all_SOURCES = $(common_source) \
test_parse_pna.cpp \
test_meter_counter_bounds.cpp \
test_hash.cpp \
test_programs.cpp

EXTRA_DIST = \
testdata/pna-demo-L2-one-table.json \
testdata/pna-generic.p4 \
testdata/pna-generic.json \
testdata/pna-drop-packet.p4 \
testdata/pna-drop-packet.json \
testdata/pna-register.p4 \
testdata/pna-register.json \
testdata/pna-random.p4 \
testdata/pna-random.json \
testdata/pna-counter-meter.p4 \
testdata/pna-counter-meter.json
