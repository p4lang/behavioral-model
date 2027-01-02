// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

// Counts the packet with a Counter and meters it with a Meter (4 elements
// each) at the index in the low byte of the Ethernet destination address,
// and writes the color into the low byte of the Ethernet source address
// (PSA_MeterColor_t: RED 0, GREEN 1, YELLOW 2). Every packet is sent to
// port 1.
//
// The two entries of table direct, for the destination addresses
// 00:11:22:33:44:00 and 00:11:22:33:44:03, then execute direct_m and overwrite
// the color.

#include <core.p4>
#include <bmv2/psa.p4>

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

struct headers_t {
    ethernet_t ethernet;
}

struct metadata_t { }

struct empty_t { }

parser IngressParserImpl(packet_in pkt,
                         out headers_t hdr,
                         inout metadata_t meta,
                         in psa_ingress_parser_input_metadata_t istd,
                         in empty_t resubmit_meta,
                         in empty_t recirculate_meta) {
    state start {
        pkt.extract(hdr.ethernet);
        transition accept;
    }
}

control cIngress(inout headers_t hdr,
                 inout metadata_t meta,
                 in psa_ingress_input_metadata_t istd,
                 inout psa_ingress_output_metadata_t ostd) {
    Counter<bit<32>, bit<8>>(4, PSA_CounterType_t.PACKETS_AND_BYTES) c;
    Meter<bit<8>>(4, PSA_MeterType_t.PACKETS) m;
    DirectMeter(PSA_MeterType_t.PACKETS) direct_m;

    action set_color(PSA_MeterColor_t color) {
        if (color == PSA_MeterColor_t.RED) {
            hdr.ethernet.src_addr[7:0] = 0;
        } else if (color == PSA_MeterColor_t.GREEN) {
            hdr.ethernet.src_addr[7:0] = 1;
        } else {
            hdr.ethernet.src_addr[7:0] = 2;
        }
    }

    action meter_direct() {
        set_color(direct_m.execute());
    }

    table direct {
        key = { hdr.ethernet.dst_addr: exact; }
        actions = { meter_direct; NoAction; }
        const default_action = NoAction();
        const entries = {
            0x001122334400: meter_direct();
            0x001122334403: meter_direct();
        }
        psa_direct_meter = direct_m;
    }

    apply {
        c.count(hdr.ethernet.dst_addr[7:0]);
        set_color(m.execute(hdr.ethernet.dst_addr[7:0]));
        direct.apply();
        send_to_port(ostd, (PortId_t) 1);
    }
}

parser EgressParserImpl(packet_in pkt,
                        out headers_t hdr,
                        inout metadata_t meta,
                        in psa_egress_parser_input_metadata_t istd,
                        in empty_t normal_meta,
                        in empty_t clone_i2e_meta,
                        in empty_t clone_e2e_meta) {
    state start {
        pkt.extract(hdr.ethernet);
        transition accept;
    }
}

control cEgress(inout headers_t hdr,
                inout metadata_t meta,
                in psa_egress_input_metadata_t istd,
                inout psa_egress_output_metadata_t ostd) {
    apply { }
}

control IngressDeparserImpl(packet_out pkt,
                            out empty_t clone_i2e_meta,
                            out empty_t resubmit_meta,
                            out empty_t normal_meta,
                            inout headers_t hdr,
                            in metadata_t meta,
                            in psa_ingress_output_metadata_t istd) {
    apply {
        pkt.emit(hdr.ethernet);
    }
}

control EgressDeparserImpl(packet_out pkt,
                           out empty_t clone_e2e_meta,
                           out empty_t recirculate_meta,
                           inout headers_t hdr,
                           in metadata_t meta,
                           in psa_egress_output_metadata_t istd,
                           in psa_egress_deparser_input_metadata_t edstd) {
    apply {
        pkt.emit(hdr.ethernet);
    }
}

IngressPipeline(IngressParserImpl(), cIngress(), IngressDeparserImpl()) ip;

EgressPipeline(EgressParserImpl(), cEgress(), EgressDeparserImpl()) ep;

PSA_Switch(ip, PacketReplicationEngine(), ep, BufferingQueueingEngine()) main;
