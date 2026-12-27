// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

// Counts the packet in counter c and executes meter m (4 packet meters
// each) at a 72-bit index: its high byte is the high byte of the Ethernet
// source address, and its low byte is the low byte of the Ethernet destination
// address. Writes the color into the low byte of the Ethernet source address
// (PNA_MeterColor_t: RED 0, GREEN 1, YELLOW 2). Every packet is sent to
// port 1.

#include <core.p4>
#include <bmv2/pna.p4>

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

struct headers_t {
    ethernet_t ethernet;
}

struct metadata_t { }

parser MainParserImpl(packet_in pkt,
                      out headers_t hdr,
                      inout metadata_t meta,
                      in pna_main_parser_input_metadata_t istd) {
    state start {
        pkt.extract(hdr.ethernet);
        transition accept;
    }
}

control MainControlImpl(inout headers_t hdr,
                        inout metadata_t meta,
                        in pna_main_input_metadata_t istd,
                        inout pna_main_output_metadata_t ostd) {
    Counter<bit<32>, bit<72>>(4, PNA_CounterType_t.PACKETS_AND_BYTES) c;
    Meter<bit<72>>(4, PNA_MeterType_t.PACKETS) m;

    apply {
        bit<72> index = hdr.ethernet.src_addr[47:40] ++ (bit<56>) 0 ++
                        hdr.ethernet.dst_addr[7:0];
        c.count(index);
        PNA_MeterColor_t color = m.execute(index);
        if (color == PNA_MeterColor_t.RED) {
            hdr.ethernet.src_addr[7:0] = 0;
        } else if (color == PNA_MeterColor_t.GREEN) {
            hdr.ethernet.src_addr[7:0] = 1;
        } else {
            hdr.ethernet.src_addr[7:0] = 2;
        }
        send_to_port((PortId_t) 1);
    }
}

control MainDeparserImpl(packet_out pkt,
                         inout headers_t hdr,
                         in metadata_t meta,
                         in pna_main_output_metadata_t ostd) {
    apply {
        pkt.emit(hdr.ethernet);
    }
}

PNA_NIC(MainParserImpl(), MainControlImpl(), MainDeparserImpl()) main;
