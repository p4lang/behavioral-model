// SPDX-FileCopyrightText: 2019 Derek So
// Copyright 2019-present Derek So
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Derek So (dts76@cornell.edu)
 *
 */

#include "psa_counter.h"
#include <bm/bm_sim/logger.h>
#include <bm/bm_sim/packet.h>

namespace bm {

namespace psa {

void PSA_Counter::count(const Data &index) {
  if (!index.is_valid_index(size())) {
    BMLOG_ERROR_PKT(get_packet(),
                    "Attempted to update counter '{}' with size {}"
                    " at out-of-bounds index {}."
                    "  No counters were updated.",
                    get_name(), size(), index.get_string_repr());
    return;
  }

  _counter->get_counter(index.get<size_t>()).increment_counter(get_packet());
}

Counter &PSA_Counter::get_counter(size_t idx) {
  return _counter->get_counter(idx);
}

const Counter &PSA_Counter::get_counter(size_t idx) const {
  return _counter->get_counter(idx);
}

Counter::CounterErrorCode PSA_Counter::reset_counters() {
  return _counter->reset_counters();
}

void PSA_Counter::reset_state() {
  _counter->reset_state();
}

BM_REGISTER_EXTERN_W_NAME(Counter, PSA_Counter);
BM_REGISTER_EXTERN_W_NAME_METHOD(Counter, PSA_Counter, count, const Data &);

} // namespace psa

} // namespace bm

int import_counters() { return 0; }
