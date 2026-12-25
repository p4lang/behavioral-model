// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

// Writes four random values into the packet: one from [5, 5], which is always
// 5, one from [0x10, 0x1f], and two whose bounds need more than 64 bits. Every
// packet is sent to port 1.

#include <core.p4>
#include <bmv2/pna.p4>

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header rnd_t {
    bit<16> fixed;
    bit<16> ranged;
    bit<72> wide_fixed;
    bit<72> wide_ranged;
}

struct headers_t {
    ethernet_t ethernet;
    rnd_t      rnd;
}

struct metadata_t { }

parser MainParserImpl(packet_in pkt,
                      out headers_t hdr,
                      inout metadata_t meta,
                      in pna_main_parser_input_metadata_t istd) {
    state start {
        pkt.extract(hdr.ethernet);
        pkt.extract(hdr.rnd);
        transition accept;
    }
}

control MainControlImpl(inout headers_t hdr,
                        inout metadata_t meta,
                        in pna_main_input_metadata_t istd,
                        inout pna_main_output_metadata_t ostd) {
    Random<bit<16>>(16w5, 16w5) rnd_fixed;
    Random<bit<16>>(16w0x10, 16w0x1f) rnd_ranged;
    Random<bit<72>>(72w0x10000000000000000,
                    72w0x10000000000000000) rnd_wide_fixed;
    Random<bit<72>>(72w0x10000000000000000,
                    72w0x27fffffffffffffff) rnd_wide_ranged;

    apply {
        hdr.rnd.fixed = rnd_fixed.read();
        hdr.rnd.ranged = rnd_ranged.read();
        hdr.rnd.wide_fixed = rnd_wide_fixed.read();
        hdr.rnd.wide_ranged = rnd_wide_ranged.read();
        send_to_port((PortId_t) 1);
    }
}

control MainDeparserImpl(packet_out pkt,
                         inout headers_t hdr,
                         in metadata_t meta,
                         in pna_main_output_metadata_t ostd) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.rnd);
    }
}

PNA_NIC(MainParserImpl(), MainControlImpl(), MainDeparserImpl()) main;
