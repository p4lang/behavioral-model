// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

// The low byte of the Ethernet destination address selects what the main
// control does. drop_packet() and send_to_port() are forwarding functions:
// the last one called decides what happens to the packet.
//   1: drop_packet()
//   2: drop_packet(); send_to_port(2)  -> sent to port 2
//   3: send_to_port(2); drop_packet()  -> dropped
//   other: send_to_port(1)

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
    apply {
        if (hdr.ethernet.dst_addr[7:0] == 1) {
            drop_packet();
        } else if (hdr.ethernet.dst_addr[7:0] == 2) {
            drop_packet();
            send_to_port((PortId_t) 2);
        } else if (hdr.ethernet.dst_addr[7:0] == 3) {
            send_to_port((PortId_t) 2);
            drop_packet();
        } else {
            send_to_port((PortId_t) 1);
        }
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
