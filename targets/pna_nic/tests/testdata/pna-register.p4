// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

// Each packet carries a register operation after its Ethernet header:
// op.write == 1 writes op.value at op.index, otherwise the main control
// reads the register at op.index into op.value. The register has 4
// elements, so indexes 4 and above are out of bounds. The index is wider than
// 64 bits. Every packet is sent to port 1.

#include <core.p4>
#include <bmv2/pna.p4>

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header op_t {
    bit<8>  write;
    bit<72> index;
    bit<32> value;
}

struct headers_t {
    ethernet_t ethernet;
    op_t       op;
}

struct metadata_t { }

parser MainParserImpl(packet_in pkt,
                      out headers_t hdr,
                      inout metadata_t meta,
                      in pna_main_parser_input_metadata_t istd) {
    state start {
        pkt.extract(hdr.ethernet);
        pkt.extract(hdr.op);
        transition accept;
    }
}

control MainControlImpl(inout headers_t hdr,
                        inout metadata_t meta,
                        in pna_main_input_metadata_t istd,
                        inout pna_main_output_metadata_t ostd) {
    Register<bit<32>, bit<72>>(4) regs;

    apply {
        if (hdr.op.write == 1) {
            regs.write(hdr.op.index, hdr.op.value);
        } else {
            hdr.op.value = regs.read(hdr.op.index);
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
        pkt.emit(hdr.op);
    }
}

PNA_NIC(MainParserImpl(), MainControlImpl(), MainDeparserImpl()) main;
