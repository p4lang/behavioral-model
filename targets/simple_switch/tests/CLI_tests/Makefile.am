# SPDX-FileCopyrightText: 2016 Barefoot Networks, Inc.
#
# SPDX-License-Identifier: Apache-2.0

ACLOCAL_AMFLAGS = ${ACLOCAL_FLAGS} -I m4

TESTS = \
table_dump_old.test \
table_dump.test \
table_dump_extra.test \
indirect_res.test \
mc_dump.test \
name_suffix.test \
pvs.test \
table_modify.test \
set_toeplitz_hash_key.test \
bad_values.test

# run_one_test.py.in included by default
# note that we do not distribute the P4 files on purpose (there is no point),
# even though they are checked in
EXTRA_DIST = \
table_dump_old.test \
testdata/table_dump_old.in \
testdata/table_dump_old.out \
table_dump.test \
testdata/table_dump.in \
testdata/table_dump.out \
testdata/ecmp.json \
table_dump_extra.test \
testdata/table_dump_extra.in \
testdata/table_dump_extra.out \
testdata/table_dump_extra.json \
indirect_res.test \
testdata/indirect_res.in \
testdata/indirect_res.out \
testdata/indirect_res.json \
mc_dump.test \
testdata/mc_dump.in \
testdata/mc_dump.out \
name_suffix.test \
testdata/name_suffix.in \
testdata/name_suffix.out \
testdata/name_suffix.json \
pvs.test \
testdata/pvs.in \
testdata/pvs.out \
testdata/pvs.json \
table_modify.test \
testdata/table_modify.in \
testdata/table_modify.out \
set_toeplitz_hash_key.test \
testdata/set_toeplitz_hash_key.in \
testdata/set_toeplitz_hash_key.out \
bad_values.test \
testdata/bad_values.in \
testdata/bad_values.out
