# SPDX-FileCopyrightText: 2016 Barefoot Networks, Inc.
#
# SPDX-License-Identifier: Apache-2.0

ACLOCAL_AMFLAGS = ${ACLOCAL_FLAGS} -I m4

AM_CPPFLAGS += \
-I$(top_builddir)/thrift_src/gen-cpp

noinst_LTLIBRARIES = libbmruntime.la

libbmruntime_la_SOURCES = \
pre_utils.h \
server.cpp \
Standard_server.cpp \
SimplePre_server.cpp \
SimplePreLAG_server.cpp
