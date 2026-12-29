// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <bm/bm_sim/meters.h>
#include <bm/bm_sim/logger.h>
#include <bm/bm_sim/packet.h>

#include <algorithm>
#include <istream>
#include <ostream>
#include <vector>
#include <string>

namespace bm {

using MeterErrorCode = Meter::MeterErrorCode;

using ticks = std::chrono::microseconds;  // better with nanoseconds ?
using std::chrono::duration_cast;

MeterErrorCode
Meter::set_rate(size_t idx, const rate_config_t &config) {
  MeterRate &rate = rates[idx];
  rate.valid = true;
  rate.info_rate = config.info_rate;
  rate.burst_size = config.burst_size;
  rate.tokens = config.burst_size;
  rate.tokens_last = 0u;
  rate.color = (idx + 1);
  if (idx > 0) {
    MeterRate &prev_rate = rates[idx - 1];
    if (prev_rate.info_rate > rate.info_rate) return INVALID_INFO_RATE_VALUE;
  }
  return SUCCESS;
}

MeterErrorCode
Meter::reset_rates() {
  auto lock = unique_lock();
  for (MeterRate &rate : rates) {
    rate.valid = false;
  }
  configured = false;
  return SUCCESS;
}

Meter::color_t
Meter::execute(const Packet &pkt, color_t pre_color) {
  return execute(pkt, pre_color, clock::now());
}

Meter::color_t
Meter::execute(const Packet &pkt, color_t pre_color, clock::time_point now) {
  color_t packet_color = 0;

  if (!configured) return packet_color;

  int64_t micros_since_init = duration_cast<ticks>(now - time_init).count();

  auto lock = unique_lock();

  /* I tried to make this as accurate as I could. Everything is computed
     compared to a single time point (init). I do not use the interval since
     last update, because it would require multiple consecutive
     approximations. Maybe this is an overkill or I am underestimating the code
     I wrote for BMv1.
     The only thing that could go wrong is if tokens_since_init grew too large,
     but I think it would take years even at high throughput */
  for (MeterRate &rate : rates) {
    uint64_t tokens_since_init =
      static_cast<uint64_t>(micros_since_init * rate.info_rate);
    assert(tokens_since_init >= rate.tokens_last);
    size_t new_tokens = tokens_since_init - rate.tokens_last;
    rate.tokens_last = tokens_since_init;
    rate.tokens = std::min(rate.tokens + new_tokens, rate.burst_size);

    // As in the color-aware mode of RFC 2698, a packet that already has this
    // color or a higher one takes no tokens from this bucket.
    if (rate.color <= pre_color) continue;

    size_t input = (type == MeterType::PACKETS) ? 1u : pkt.get_ingress_length();

    if (rate.tokens < input) {
      packet_color = rate.color;
      break;
    } else {
      rate.tokens -= input;
    }
  }

  return std::max(pre_color, packet_color);
}

void
Meter::serialize(std::ostream *out) const {
  auto lock = unique_lock();
  (*out) << configured << "\n";
  if (configured) {
    for (const auto &rate : rates)
      (*out) << rate.info_rate << " " << rate.burst_size << "\n";
  }
}

void
Meter::deserialize(std::istream *in) {
  auto lock = unique_lock();
  (*in) >> configured;
  if (configured) {
    for (size_t i = 0; i < rates.size(); i++) {
      rate_config_t config;
      (*in) >> config.info_rate;
      (*in) >> config.burst_size;
      set_rate(i, config);
    }
  }
}

void
Meter::reset_time_origin(clock::time_point t) {
  auto lock = unique_lock();
  time_init = t;
}

std::vector<Meter::rate_config_t>
Meter::get_rates() const {
  std::vector<rate_config_t> configs;
  auto lock = unique_lock();
  if (!configured) return configs;
  // elegant but probably not the most efficient
  for (const MeterRate &rate : rates)
    configs.push_back(rate_config_t::make(rate.info_rate, rate.burst_size));
  std::reverse(configs.begin(), configs.end());
  return configs;
}


MeterArray::MeterArray(const std::string &name, p4object_id_t id,
                       MeterType type, size_t rate_count, size_t size)
    : NamedP4Object(name, id) {
  meters.reserve(size);
  for (size_t i = 0; i < size; i++)
    meters.emplace_back(type, rate_count);
}

MeterArray::color_t
MeterArray::execute_meter(const Packet &pkt, size_t idx, color_t pre_color) {
  BMLOG_DEBUG_PKT(pkt, "Executing meter {}[{}]", get_name(), idx);
  return meters[idx].execute(pkt, pre_color);
}

MeterArray::MeterErrorCode
MeterArray::set_rates(const std::vector<rate_config_t> &configs) {
  return set_rates(configs.begin(), configs.end());
}

MeterArray::MeterErrorCode
MeterArray::set_rates(const std::initializer_list<rate_config_t> &configs) {
  return set_rates(configs.begin(), configs.end());
}

void
MeterArray::reset_state() {
  for (auto &m : meters) m.reset_rates();
}

void
MeterArray::serialize(std::ostream *out) const {
  for (const auto &m : meters) m.serialize(out);
}

void
MeterArray::deserialize(std::istream *in) {
  for (auto &m : meters) m.deserialize(in);
}

}  // namespace bm
