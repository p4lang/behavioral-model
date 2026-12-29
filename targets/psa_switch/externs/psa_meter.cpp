// SPDX-FileCopyrightText: 2020 Cornell University
// Copyright 2020-present Cornell University
//
// SPDX-License-Identifier: Apache-2.0
/*
 * Yunhe Liu (yunheliu@cs.cornell.edu)
 *
 */

#include "psa_meter.h"
#include <bm/bm_sim/logger.h>
#include <bm/bm_sim/packet.h>
#include <iostream>

namespace bm {

namespace psa {

namespace {

// bmv2 meter implementation assign higher value for busier flow:
// (bmv2-meter) GREEN = 0, YELLOW = 1, RED = 2.
// PSA specification order enums differently:
// (see p4c/p4include/psa.p4)
// (PSA-specification) RED = 0, GREEN = 1, YELLOW = 2.
// The following functions map colors between the two orders.
Meter::color_t bmv2_to_psa_color(Meter::color_t color) {
  switch (color) {
  case 0:
    return 1;
  case 1:
    return 2;
  case 2:
    return 0;
  }
  return 1;
}

// an unknown PSA color is treated as GREEN, as a color-blind execute does
Meter::color_t psa_to_bmv2_color(Meter::color_t color) {
  switch (color) {
  case 0:
    return 2;
  case 1:
    return 0;
  case 2:
    return 1;
  }
  return 0;
}

// Checks the whole index before get<size_t>(), which keeps only the low bits
// of a wider index.
bool index_in_range(const Data &index, size_t size) {
  return index.sign() >= 0 && index < Data(size);
}

}  // namespace

void PSA_Meter::init() {
  bm::MeterArray::MeterType meter_type;
  if (type == "bytes") {
    meter_type = bm::MeterArray::MeterType::BYTES;
  } else {
    meter_type = bm::MeterArray::MeterType::PACKETS;
  }
  _meter = std::unique_ptr<MeterArray>(
      new MeterArray(get_name() + ".$impl", spec_id, meter_type,
                     rate_count.get<size_t>(), n_meters.get<size_t>()));
}

void PSA_Meter::execute(const Data &index, Data &value) {
  if (!index_in_range(index, size())) {
    log_out_of_bounds(index);
    return;
  }

  auto idx = index.get<size_t>();
  auto color_out = _meter->execute_meter(get_packet(), idx, 0u);
  value.set(bmv2_to_psa_color(color_out));
}

void PSA_Meter::execute_color_aware(const Data &index, const Data &color,
                                    Data &value) {
  if (!index_in_range(index, size())) {
    log_out_of_bounds(index);
    return;
  }

  auto idx = index.get<size_t>();
  auto pre_color = psa_to_bmv2_color(color.get<Meter::color_t>());
  // A meter without rates returns GREEN, as PSA requires for an uninitialized
  // meter; a configured meter takes the pre-color into account.
  auto color_out = _meter->execute_meter(get_packet(), idx, pre_color);
  value.set(bmv2_to_psa_color(color_out));
}

void PSA_Meter::log_out_of_bounds(const Data &index) {
  BMLOG_ERROR_PKT(get_packet(),
                  "Attempted to execute meter '{}' with size {}"
                  " at out-of-bounds index {}."
                  "  No meters were updated, and neither was"
                  " the value field.",
                  get_name(), size(), index.get_string_repr());
}

Meter &PSA_Meter::get_meter(size_t idx) { return _meter->get_meter(idx); }

const Meter &PSA_Meter::get_meter(size_t idx) const {
  return _meter->get_meter(idx);
}

Meter::MeterErrorCode
PSA_Meter::set_rates(const std::vector<Meter::rate_config_t> &configs) {
  return _meter->set_rates(configs);
}

BM_REGISTER_EXTERN_W_NAME(Meter, PSA_Meter);
BM_REGISTER_EXTERN_W_NAME_METHOD(Meter, PSA_Meter, execute, const Data &,
                                 Data &);
BM_REGISTER_EXTERN_W_NAME_METHOD(Meter, PSA_Meter, execute_color_aware,
                                 const Data &, const Data &, Data &);

} // namespace psa

} // namespace bm

int import_meters() { return 0; }
