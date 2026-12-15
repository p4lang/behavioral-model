// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

// Counts the packet in counter c and executes meter m (4 packet meters
// each) at the index in the low byte of the Ethernet destination address,
// and writes the color into the low byte of the Ethernet source address
// (PNA_MeterColor_t: RED 0, GREEN 1, YELLOW 2). Every packet is sent to
// port 1.
//
// p4c 1.2.5.19 stops with a compiler bug on the PNA Counter
// (width_bits() of PNA_CounterType_t). pna-counter-meter.json was compiled
// from this program without the two lines of counter c, and the counter was
// then added by hand in the form p4c uses for the PSA Counter: an extern
// instance of type Counter, a counter array, and a _Counter_count call
// before the _Meter_execute call.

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
    Counter<bit<32>, bit<8>>(4, PNA_CounterType_t.PACKETS) c;
    Meter<bit<8>>(4, PNA_MeterType_t.PACKETS) m;

    apply {
        c.count(hdr.ethernet.dst_addr[7:0]);
        PNA_MeterColor_t color = m.execute(hdr.ethernet.dst_addr[7:0]);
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
