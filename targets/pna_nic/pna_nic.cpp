// Copyright 2024 Marvell Technology, Inc.
// SPDX-FileCopyrightText: 2024 Marvell Technology, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Rupesh Chiluka (rchiluka@marvell.com)
 *
 */

#include <bm/bm_sim/parser.h>
#include <bm/bm_sim/tables.h>
#include <bm/bm_sim/logger.h>

#include <unistd.h>

#include <iostream>
#include <fstream>
#include <string>

#include "pna_nic.h"
#include "externs/pna_counter.h"
#include "externs/pna_meter.h"

extern int import_primitives();
extern int import_counters();
extern int import_meters();
extern int import_random();
extern int import_internet_checksum();
extern int import_hash();

namespace bm {

namespace pna {

packet_id_t PnaNic::packet_id = 0;


PnaNic::PnaNic(bool enable_swap)
  : Switch(enable_swap),
    input_buffer(1024),
    output_buffer(128),
    // cannot use std::bind because of a clang bug
    // https://stackoverflow.com/questions/32030141/is-this-incorrect-use-of-stdbind-or-a-compiler-bug
    my_transmit_fn([this](port_t port_num, packet_id_t pkt_id,
                          const char *buffer, int len) {
        _BM_UNUSED(pkt_id);
        this->transmit_fn(port_num, buffer, len);
    }),
    start(clock::now())
    {
  // recirculated is not required: the metadata of the generic pna.p4 of p4c
  // do not have it (they have loopedback instead), only those of bmv2/pna.p4
  add_required_field("pna_main_parser_input_metadata", "input_port");

  add_required_field("pna_main_input_metadata", "timestamp");
  add_required_field("pna_main_input_metadata", "parser_error");
  add_required_field("pna_main_input_metadata", "class_of_service");
  add_required_field("pna_main_input_metadata", "input_port");

  add_required_field("pna_main_output_metadata", "class_of_service");

  force_arith_header("pna_main_parser_input_metadata");
  force_arith_header("pna_main_input_metadata");
  force_arith_header("pna_main_output_metadata");

  // bm::Meter numbers the colors GREEN = 0, YELLOW = 1, RED = 2, but p4c
  // numbers PNA_MeterColor_t in its declaration order: RED = 0, GREEN = 1,
  // YELLOW = 2. The Meter extern converts the color itself, but the color of a
  // direct meter is written by the table.
  set_direct_meter_color_map({1, 2, 0});

  import_primitives();
  import_counters();
  import_meters();
  import_random();
  import_internet_checksum();
  import_hash();
}

#define PACKET_LENGTH_REG_IDX 0

int
PnaNic::receive_(port_t port_num, const char *buffer, int len) {
  // we limit the packet buffer to original size + 512 bytes, which means we
  // cannot add more than 512 bytes of header data to the packet, which should
  // be more than enough
  
  auto packet = new_packet_ptr(port_num, packet_id++, len,
                               bm::PacketBuffer(len + 512, buffer, len));

  BMELOG(packet_in, *packet);
  auto *phv = packet->get_phv();

  // many current p4 programs assume this
  // from pna spec - PNA does not mandate initialization of user-defined
  // metadata to known values as given as input to the parser
  phv->reset_metadata();
  
  if (phv->has_field("pna_main_parser_input_metadata.recirculated"))
    phv->get_field("pna_main_parser_input_metadata.recirculated").set(0);
  phv->get_field("pna_main_parser_input_metadata.input_port").set(port_num);

  // using packet register 0 to store length, this register will be updated for
  // each add_header / remove_header primitive call
  packet->set_register(PACKET_LENGTH_REG_IDX, len);
  packet->set_register(PACKET_DROP_REG_IDX, 0);

  input_buffer.push_front(std::move(packet));
  return 0;
}

void
PnaNic::start_and_return_() {
  threads_.push_back(std::thread(&PnaNic::main_thread, this));
  threads_.push_back(std::thread(&PnaNic::transmit_thread, this));
}

PnaNic::~PnaNic() {
  input_buffer.push_front(nullptr);
  output_buffer.push_front(nullptr);
  for (auto& thread_ : threads_) {
    thread_.join();
  }
}

void
PnaNic::reset_target_state_() {
  // pna_nic has no packet replication engine (unlike psa_switch, it never
  // adds a McSimplePreLAG component), so there is no target state to reset;
  // the Counter and Meter externs are reset with the other P4 objects
  bm::Logger::get()->debug("Resetting pna_nic target-specific state");
}

uint64_t
PnaNic::get_time_elapsed_us() const {
  return get_ts().count();
}

uint64_t
PnaNic::get_time_since_epoch_us() const {
  auto tp = clock::now();
  return duration_cast<ts_res>(tp.time_since_epoch()).count();
}

void
PnaNic::set_transmit_fn(TransmitFn fn) {
  my_transmit_fn = std::move(fn);
}

Counter::CounterErrorCode
PnaNic::read_counters(cxt_id_t cxt_id,
                      const std::string &counter_name,
                      size_t index,
                      MatchTableAbstract::counter_value_t *bytes,
                      MatchTableAbstract::counter_value_t *packets) {
  auto ex = get_context(cxt_id)->get_extern_instance(counter_name);
  auto *counter = dynamic_cast<PNA_Counter *>(ex.get());
  if (!counter) return Counter::CounterErrorCode::INVALID_COUNTER_NAME;
  if (index >= counter->size())
    return Counter::CounterErrorCode::INVALID_INDEX;
  counter->get_counter(index).query_counter(bytes, packets);
  return Counter::CounterErrorCode::SUCCESS;
}

Counter::CounterErrorCode
PnaNic::write_counters(cxt_id_t cxt_id,
                       const std::string &counter_name,
                       size_t index,
                       MatchTableAbstract::counter_value_t bytes,
                       MatchTableAbstract::counter_value_t packets) {
  auto ex = get_context(cxt_id)->get_extern_instance(counter_name);
  auto *counter = dynamic_cast<PNA_Counter *>(ex.get());
  if (!counter) return Counter::CounterErrorCode::INVALID_COUNTER_NAME;
  if (index >= counter->size())
    return Counter::CounterErrorCode::INVALID_INDEX;
  counter->get_counter(index).write_counter(bytes, packets);
  return Counter::CounterErrorCode::SUCCESS;
}

Counter::CounterErrorCode
PnaNic::reset_counters(cxt_id_t cxt_id,
                       const std::string &counter_name) {
  auto ex = get_context(cxt_id)->get_extern_instance(counter_name);
  auto *counter = dynamic_cast<PNA_Counter *>(ex.get());
  if (!counter) return Counter::CounterErrorCode::INVALID_COUNTER_NAME;
  return counter->reset_counters();
}

PnaNic::MeterErrorCode
PnaNic::meter_array_set_rates(
    cxt_id_t cxt_id, const std::string &meter_name,
    const std::vector<Meter::rate_config_t> &configs) {
  auto ex = get_context(cxt_id)->get_extern_instance(meter_name);
  auto *meter = dynamic_cast<PNA_Meter *>(ex.get());
  if (!meter) return Meter::MeterErrorCode::INVALID_METER_NAME;
  // A packet thread holds this lock while it runs Meter.execute()
  auto lock = meter->_unique_lock();
  return meter->set_rates(configs);
}

PnaNic::MeterErrorCode
PnaNic::meter_set_rates(cxt_id_t cxt_id,
                        const std::string &meter_name, size_t idx,
                        const std::vector<Meter::rate_config_t> &configs) {
  auto ex = get_context(cxt_id)->get_extern_instance(meter_name);
  auto *meter = dynamic_cast<PNA_Meter *>(ex.get());
  if (!meter) return Meter::MeterErrorCode::INVALID_METER_NAME;
  if (idx >= meter->size())
    return Meter::MeterErrorCode::INVALID_INDEX;
  // A packet thread holds this lock while it runs Meter.execute()
  auto lock = meter->_unique_lock();
  return meter->get_meter(idx).set_rates(configs);
}

PnaNic::MeterErrorCode
PnaNic::meter_get_rates(cxt_id_t cxt_id,
                        const std::string &meter_name, size_t idx,
                        std::vector<Meter::rate_config_t> *configs) {
  auto ex = get_context(cxt_id)->get_extern_instance(meter_name);
  auto *meter = dynamic_cast<PNA_Meter *>(ex.get());
  if (!meter) return Meter::MeterErrorCode::INVALID_METER_NAME;
  if (idx >= meter->size())
    return Meter::MeterErrorCode::INVALID_INDEX;
  *configs = meter->get_meter(idx).get_rates();
  return Meter::MeterErrorCode::SUCCESS;
}

PnaNic::MeterErrorCode
PnaNic::meter_reset_rates(cxt_id_t cxt_id,
                          const std::string &meter_name, size_t idx) {
  auto ex = get_context(cxt_id)->get_extern_instance(meter_name);
  auto *meter = dynamic_cast<PNA_Meter *>(ex.get());
  if (!meter) return Meter::MeterErrorCode::INVALID_METER_NAME;
  if (idx >= meter->size())
    return Meter::MeterErrorCode::INVALID_INDEX;
  // A packet thread holds this lock while it runs Meter.execute()
  auto lock = meter->_unique_lock();
  return meter->get_meter(idx).reset_rates();
}

void
PnaNic::transmit_thread() {
  while (1) {
    std::unique_ptr<Packet> packet;
    output_buffer.pop_back(&packet);

    if (packet == nullptr) break;
    BMELOG(packet_out, *packet);
    BMLOG_DEBUG_PKT(*packet, "Transmitting packet of size {} out of port {}",
                    packet->get_data_size(), packet->get_egress_port());

    my_transmit_fn(packet->get_egress_port(), packet->get_packet_id(),
                   packet->data(), packet->get_data_size());
  }
}

ts_res
PnaNic::get_ts() const {
  return duration_cast<ts_res>(clock::now() - start);
}

void
PnaNic::main_thread() {
  PHV *phv;

  while (1) {
    std::unique_ptr<Packet> packet;
    input_buffer.pop_back(&packet);
    if (packet == nullptr) break;

    phv = packet->get_phv();
    auto input_port =
        phv->get_field("pna_main_parser_input_metadata.input_port").
            get_uint();
    BMLOG_DEBUG_PKT(*packet, "Processing packet received on port {}",
                    input_port);
                    
    phv->get_field("pna_main_input_metadata.timestamp").set(
        get_ts().count());

    Parser *parser = this->get_parser("main_parser");
    parser->parse(packet.get());

    // pass relevant values from main parser
    if (phv->has_field("pna_main_input_metadata.recirculated") &&
        phv->has_field("pna_main_parser_input_metadata.recirculated")) {
      phv->get_field("pna_main_input_metadata.recirculated").set(
          phv->get_field("pna_main_parser_input_metadata.recirculated"));
    }
    phv->get_field("pna_main_input_metadata.parser_error").set(
        packet->get_error_code().get());
    phv->get_field("pna_main_input_metadata.class_of_service").set(0);
    phv->get_field("pna_main_input_metadata.input_port").set(
        phv->get_field("pna_main_parser_input_metadata.input_port"));
    
    Pipeline *main_mau = this->get_pipeline("main_control");
    main_mau->apply(packet.get());
    packet->reset_exit();

    if (packet->get_register(PACKET_DROP_REG_IDX)) {
      BMLOG_DEBUG_PKT(*packet, "Dropping packet at the end of main control");
      continue;
    }

    Deparser *deparser = this->get_deparser("main_deparser");
    deparser->deparse(packet.get());
    output_buffer.push_front(std::move(packet));
  }
}

}  // namespace bm::pna

}  // namespace bm
