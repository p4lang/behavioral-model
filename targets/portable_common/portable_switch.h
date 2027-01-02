/*
 * SPDX-FileCopyrightText: 2026 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PORTABLE_COMMON_PORTABLE_SWITCH_H_
#define PORTABLE_COMMON_PORTABLE_SWITCH_H_

#include <bm/bm_sim/switch.h>

#include <string>
#include <vector>

namespace bm {

// Implements the runtime calls for the counters and meters of psa_switch and
// pna_nic. CounterExtern and MeterExtern are their Counter and Meter externs.
//
// p4c emits a Meter as an extern instance, but a DirectMeter as a meter array
// of the core. The calls for meters try the core first, and then the extern
// instances. For a Counter, p4c emits both an extern instance and a counter
// array with the same name, but the packets only update the extern instance, so
// the calls for counters never use the counter array.
template <typename CounterExtern, typename MeterExtern>
class PortableSwitch : public Switch {
 public:
  using Switch::Switch;

  Counter::CounterErrorCode
  read_counters(cxt_id_t cxt_id,
                const std::string &counter_name,
                size_t index,
                MatchTableAbstract::counter_value_t *bytes,
                MatchTableAbstract::counter_value_t *packets) override {
    return with_extern<CounterExtern>(
        cxt_id, counter_name, Counter::INVALID_COUNTER_NAME,
        [&](CounterExtern *counter) {
          if (index >= counter->size()) return Counter::INVALID_INDEX;
          counter->get_counter(index).query_counter(bytes, packets);
          return Counter::SUCCESS;
        });
  }

  Counter::CounterErrorCode
  write_counters(cxt_id_t cxt_id,
                 const std::string &counter_name,
                 size_t index,
                 MatchTableAbstract::counter_value_t bytes,
                 MatchTableAbstract::counter_value_t packets) override {
    return with_extern<CounterExtern>(
        cxt_id, counter_name, Counter::INVALID_COUNTER_NAME,
        [&](CounterExtern *counter) {
          if (index >= counter->size()) return Counter::INVALID_INDEX;
          counter->get_counter(index).write_counter(bytes, packets);
          return Counter::SUCCESS;
        });
  }

  Counter::CounterErrorCode
  reset_counters(cxt_id_t cxt_id,
                 const std::string &counter_name) override {
    return with_extern<CounterExtern>(
        cxt_id, counter_name, Counter::INVALID_COUNTER_NAME,
        [](CounterExtern *counter) { return counter->reset_counters(); });
  }

  MeterErrorCode
  meter_array_set_rates(
      cxt_id_t cxt_id, const std::string &meter_name,
      const std::vector<Meter::rate_config_t> &configs) override {
    const auto rc = Switch::meter_array_set_rates(cxt_id, meter_name, configs);
    if (rc != Meter::INVALID_METER_NAME) return rc;
    return with_extern<MeterExtern>(
        cxt_id, meter_name, rc, [&](MeterExtern *meter) {
          // A packet thread holds this lock while it runs Meter.execute()
          auto lock = meter->_unique_lock();
          return meter->set_rates(configs);
        });
  }

  MeterErrorCode
  meter_set_rates(cxt_id_t cxt_id,
                  const std::string &meter_name, size_t idx,
                  const std::vector<Meter::rate_config_t> &configs) override {
    const auto rc = Switch::meter_set_rates(cxt_id, meter_name, idx, configs);
    if (rc != Meter::INVALID_METER_NAME) return rc;
    return with_extern<MeterExtern>(
        cxt_id, meter_name, rc, [&](MeterExtern *meter) {
          if (idx >= meter->size()) return Meter::INVALID_INDEX;
          auto lock = meter->_unique_lock();
          return meter->get_meter(idx).set_rates(configs);
        });
  }

  MeterErrorCode
  meter_get_rates(cxt_id_t cxt_id,
                  const std::string &meter_name, size_t idx,
                  std::vector<Meter::rate_config_t> *configs) override {
    const auto rc = Switch::meter_get_rates(cxt_id, meter_name, idx, configs);
    if (rc != Meter::INVALID_METER_NAME) return rc;
    return with_extern<MeterExtern>(
        cxt_id, meter_name, rc, [&](MeterExtern *meter) {
          if (idx >= meter->size()) return Meter::INVALID_INDEX;
          *configs = meter->get_meter(idx).get_rates();
          return Meter::SUCCESS;
        });
  }

  MeterErrorCode
  meter_reset_rates(cxt_id_t cxt_id,
                    const std::string &meter_name, size_t idx) override {
    const auto rc = Switch::meter_reset_rates(cxt_id, meter_name, idx);
    if (rc != Meter::INVALID_METER_NAME) return rc;
    return with_extern<MeterExtern>(
        cxt_id, meter_name, rc, [&](MeterExtern *meter) {
          if (idx >= meter->size()) return Meter::INVALID_INDEX;
          auto lock = meter->_unique_lock();
          return meter->get_meter(idx).reset_rates();
        });
  }

 private:
  // Returns the result of fn for the extern instance called name, or
  // invalid_name if there is no such instance or it is not an ExternT.
  template <typename ExternT, typename ErrorCode, typename Fn>
  ErrorCode with_extern(cxt_id_t cxt_id, const std::string &name,
                        ErrorCode invalid_name, Fn fn) {
    // ex holds the lock of the context, so that reset_state() cannot run in the
    // middle of fn
    auto ex = get_context(cxt_id)->get_extern_instance(name);
    auto *instance = dynamic_cast<ExternT *>(ex.get());
    return instance ? fn(instance) : invalid_name;
  }
};

}  // namespace bm

#endif  // PORTABLE_COMMON_PORTABLE_SWITCH_H_
