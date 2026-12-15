// Copyright 2024 Marvell Technology, Inc.
// SPDX-FileCopyrightText: 2024 Marvell Technology, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Rupesh Chiluka (rchiluka@marvell.com)
 *
 */

#include <bm/bm_sim/actions.h>
#include <bm/bm_sim/calculations.h>
#include <bm/bm_sim/core/primitives.h>
#include <bm/bm_sim/counters.h>
#include <bm/bm_sim/meters.h>
#include <bm/bm_sim/packet.h>
#include <bm/bm_sim/phv.h>
#include <bm/bm_sim/logger.h>
#include <bm/spdlog/fmt/ostr.h>

#include <random>
#include <thread>

#include "pna_nic.h"

namespace bm {

namespace pna {

class add_header : public ActionPrimitive<Header &> {
  void operator ()(Header &hdr) {
    // TODO(antonin): reset header to 0?
    if (!hdr.is_valid()) {
      hdr.reset();
      hdr.mark_valid();
      // updated the length packet register (register 0)
      auto &packet = get_packet();
      packet.set_register(0, packet.get_register(0) + hdr.get_nbytes_packet());
    }
  }
};

REGISTER_PRIMITIVE(add_header);

class add_header_fast : public ActionPrimitive<Header &> {
  void operator ()(Header &hdr) {
    hdr.mark_valid();
  }
};

REGISTER_PRIMITIVE(add_header_fast);

class remove_header : public ActionPrimitive<Header &> {
  void operator ()(Header &hdr) {
    const auto *header_union = hdr.get_union();
    const auto *valid_header = header_union ? header_union->get_valid_header()
                                           : (hdr.is_valid() ? &hdr : nullptr);
    if (valid_header) {
      // updated the length packet register (register 0)
      auto &packet = get_packet();
      packet.set_register(0, packet.get_register(0) -
                          valid_header->get_nbytes_packet());
    }
    hdr.mark_invalid();
  }
};

REGISTER_PRIMITIVE(remove_header);

// send_to_port() and drop_packet() are the forwarding functions of pna.p4:
// the last one called in the main control decides the fate of the packet

// extern function: send_to_port
class send_to_port : public ActionPrimitive<const Data &> {
  void operator ()(const Data &dest_port) {
    get_packet().set_egress_port(dest_port.get<uint32_t>());
    get_packet().set_register(PnaNic::PACKET_DROP_REG_IDX, 0);
  }
};

REGISTER_PRIMITIVE(send_to_port);

// extern function: drop_packet
class drop_packet : public ActionPrimitive<> {
  void operator ()() {
    get_packet().set_register(PnaNic::PACKET_DROP_REG_IDX, 1);
  }
};

REGISTER_PRIMITIVE(drop_packet);

// extern Register: read() and write()
// a read at an out-of-bounds index leaves the destination unchanged and a
// write at an out-of-bounds index has no effect, as in psa_switch
class register_read
  : public ActionPrimitive<Field &, const RegisterArray &, const Data &> {
  void operator ()(Field &dst, const RegisterArray &src, const Data &idx) {
    auto i = idx.get_uint();
    if (i >= src.size()) {
      BMLOG_ERROR_PKT(get_packet(),
                      "Attempted to read register '{}' with size {}"
                      " at out-of-bounds index {}."
                      "  Dest field was not updated.",
                      src.get_name(), src.size(), i);
      return;
    }
    dst.set(src[i]);
    BMLOG_TRACE_PKT(get_packet(),
                    "Read register '{}' at index {} read value {}",
                    src.get_name(), i, fmt::streamed(src[i]));
  }
};

REGISTER_PRIMITIVE(register_read);

class register_write
  : public ActionPrimitive<RegisterArray &, const Data &, const Data &> {
  void operator ()(RegisterArray &dst, const Data &idx, const Data &src) {
    auto i = idx.get_uint();
    if (i >= dst.size()) {
      BMLOG_ERROR_PKT(get_packet(),
                      "Attempted to write register '{}' with size {}"
                      " at out-of-bounds index {}."
                      "  No register array elements were updated.",
                      dst.get_name(), dst.size(), i);
      return;
    }
    dst[i].set(src);
    BMLOG_TRACE_PKT(get_packet(),
                    "Wrote register '{}' at index {} with value {}",
                    dst.get_name(), i, fmt::streamed(dst[i]));
  }
};

REGISTER_PRIMITIVE(register_write);

// extern Random: read()
// p4c does not instantiate the PNA_Random extern, it emits this primitive
class modify_field_rng_uniform
  : public ActionPrimitive<Data &, const Data &, const Data &> {
  void operator ()(Data &f, const Data &b, const Data &e) {
    // same generator as modify_field_rng_uniform in psa_switch
    using engine = std::default_random_engine;
    using hash = std::hash<std::thread::id>;
    static thread_local engine generator(hash()(std::this_thread::get_id()));
    using distrib64 = std::uniform_int_distribution<uint64_t>;
    distrib64 distribution(b.get_uint64(), e.get_uint64());
    f.set(distribution(generator));
  }
};

REGISTER_PRIMITIVE(modify_field_rng_uniform);

}  // namespace bm::pna

}  // namespace pna

// dummy function, which ensures that this unit is not discarded by the linker
// it is being called by the constructor of PnaNic
// the previous alternative was to have all the primitives in a header file (the
// primitives could also be placed in pna_nic.cpp directly), but I need
// this dummy function if I want to keep the primitives in their own file
int import_primitives() {
  return 0;
}
