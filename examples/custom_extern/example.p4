/*
 * Copyright 2022 P4lang Authors
 * SPDX-FileCopyrightText: 2022 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <core.p4>
#include <v1model.p4>

#include "extern_lib/declaration.p4"

header eth_h {
    bit<48> dst;
    bit<48> src;
    bit<16> type;
}

header test_h {
    bit<8> a;
    bit<8> b;
    bit<8> c;
    bit<8> d;
}

struct header_t {
    eth_h eth;
    test_h test;
}

struct metadata_t {}

parser MyParser(
    packet_in pkt,
    out header_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t std_meta
) {
    state start {
        pkt.extract(hdr.eth);
        pkt.extract(hdr.test);
        transition accept;
    }
}

control MyVerifyChecksum(
    inout header_t hdr,
    inout metadata_t meta
) {
    apply {}
}

control MyIngress(
    inout header_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t std_meta
) {
    CustomCounter<bit<8>>(0x01) custom_counter;
    // Counts the packets, starting from 5. Only the control plane resets it.
    CustomCounter<bit<8>>(0x05) packet_counter;
    bit<8> count;

    apply {
        custom_set(hdr.test.a, 0xbd);

        custom_counter.increment_by(0x10);
        custom_counter.read(count);
        custom_set(hdr.test.b, count);

        custom_counter.reset();
        custom_counter.read(count);
        custom_set(hdr.test.c, count);

        packet_counter.increment_by(0x01);
        packet_counter.read(count);
        custom_set(hdr.test.d, count);

        // Always forward the packet to port 1.
        std_meta.egress_spec = 1;
    }
}

control MyEgress(
    inout header_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t std_meta
) {
    apply {}
}

control MyComputeChecksum(
    inout header_t hdr,
    inout metadata_t meta
) {
    apply {}
}

control MyDeparser(
    packet_out pkt,
    in header_t hdr
) {
    apply {
        pkt.emit(hdr.eth);
        pkt.emit(hdr.test);
    }
}

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
