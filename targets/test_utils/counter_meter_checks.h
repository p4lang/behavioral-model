/*
 * SPDX-FileCopyrightText: 2026 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef TEST_UTILS_COUNTER_METER_CHECKS_H_
#define TEST_UTILS_COUNTER_METER_CHECKS_H_

#include <gtest/gtest.h>

#include <bm/bm_sim/switch.h>

#include <string>
#include <vector>

// Checks of the runtime calls for counters and meters, for the tests of
// psa_switch and pna_nic. name is the full name of the counter or meter, and
// size is the number of its elements (at least 2).

inline void check_counter_runtime(bm::Switch *sw, const std::string &name,
                                  size_t size) {
  using bm::Counter;
  SCOPED_TRACE(name);
  bm::MatchTableAbstract::counter_value_t bytes = 0, packets = 0;
  EXPECT_EQ(Counter::SUCCESS, sw->write_counters(0, name, 1, 100, 10));
  EXPECT_EQ(Counter::SUCCESS, sw->read_counters(0, name, 1, &bytes, &packets));
  EXPECT_EQ(100u, bytes);
  EXPECT_EQ(10u, packets);
  EXPECT_EQ(Counter::SUCCESS, sw->reset_counters(0, name));
  EXPECT_EQ(Counter::SUCCESS, sw->read_counters(0, name, 1, &bytes, &packets));
  EXPECT_EQ(0u, bytes);
  EXPECT_EQ(0u, packets);

  EXPECT_EQ(Counter::INVALID_INDEX,
            sw->read_counters(0, name, size, &bytes, &packets));
  EXPECT_EQ(Counter::INVALID_INDEX, sw->write_counters(0, name, size, 0, 0));
}

// The meters must have 2 rates each. They have no rates after the check.
inline void check_meter_runtime(bm::Switch *sw, const std::string &name,
                                size_t size) {
  using bm::Meter;
  using Rates = std::vector<Meter::rate_config_t>;
  SCOPED_TRACE(name);
  const Rates rates_1 = {{1, 10}, {2, 20}};
  const Rates rates_2 = {{3, 30}, {4, 40}};
  // reused, because meter_get_rates() must replace its content
  Rates rates;
  auto check_rates = [&](size_t idx, const Rates &expected) {
    SCOPED_TRACE(idx);
    EXPECT_EQ(Meter::SUCCESS, sw->meter_get_rates(0, name, idx, &rates));
    ASSERT_EQ(expected.size(), rates.size());
    for (size_t i = 0; i < expected.size(); i++) {
      EXPECT_EQ(expected[i].info_rate, rates[i].info_rate);
      EXPECT_EQ(expected[i].burst_size, rates[i].burst_size);
    }
  };

  EXPECT_EQ(Meter::SUCCESS, sw->meter_set_rates(0, name, 1, rates_1));
  check_rates(1, rates_1);
  check_rates(0, {});
  EXPECT_EQ(Meter::SUCCESS, sw->meter_array_set_rates(0, name, rates_2));
  for (size_t idx = 0; idx < size; idx++) check_rates(idx, rates_2);
  EXPECT_EQ(Meter::SUCCESS, sw->meter_reset_rates(0, name, 1));
  check_rates(1, {});
  check_rates(0, rates_2);

  EXPECT_EQ(Meter::INVALID_INDEX, sw->meter_set_rates(0, name, size, rates_1));
  EXPECT_EQ(Meter::INVALID_INDEX, sw->meter_get_rates(0, name, size, &rates));
  EXPECT_EQ(Meter::INVALID_INDEX, sw->meter_reset_rates(0, name, size));

  const Rates one_rate = {{1, 10}};
  EXPECT_EQ(Meter::BAD_RATES_LIST, sw->meter_set_rates(0, name, 1, one_rate));
  EXPECT_EQ(Meter::BAD_RATES_LIST,
            sw->meter_array_set_rates(0, name, one_rate));
  const Rates wrong_order = {{2, 20}, {1, 10}};
  EXPECT_EQ(Meter::INVALID_INFO_RATE_VALUE,
            sw->meter_set_rates(0, name, 1, wrong_order));
  EXPECT_EQ(Meter::INVALID_INFO_RATE_VALUE,
            sw->meter_array_set_rates(0, name, wrong_order));

  for (size_t idx = 0; idx < size; idx++)
    EXPECT_EQ(Meter::SUCCESS, sw->meter_reset_rates(0, name, idx));
}

// name is not a counter; it can be a meter or not exist at all.
inline void check_not_a_counter(bm::Switch *sw, const std::string &name) {
  using bm::Counter;
  SCOPED_TRACE(name);
  bm::MatchTableAbstract::counter_value_t bytes = 0, packets = 0;
  EXPECT_EQ(Counter::INVALID_COUNTER_NAME,
            sw->read_counters(0, name, 0, &bytes, &packets));
  EXPECT_EQ(Counter::INVALID_COUNTER_NAME,
            sw->write_counters(0, name, 0, 0, 0));
  EXPECT_EQ(Counter::INVALID_COUNTER_NAME, sw->reset_counters(0, name));
}

// name is not a meter; it can be a counter or not exist at all.
inline void check_not_a_meter(bm::Switch *sw, const std::string &name) {
  using bm::Meter;
  SCOPED_TRACE(name);
  std::vector<Meter::rate_config_t> rates = {{1, 10}, {2, 20}};
  EXPECT_EQ(Meter::INVALID_METER_NAME,
            sw->meter_array_set_rates(0, name, rates));
  EXPECT_EQ(Meter::INVALID_METER_NAME, sw->meter_set_rates(0, name, 0, rates));
  EXPECT_EQ(Meter::INVALID_METER_NAME, sw->meter_get_rates(0, name, 0, &rates));
  EXPECT_EQ(Meter::INVALID_METER_NAME, sw->meter_reset_rates(0, name, 0));
}

// Checks the Counter c (4 elements), the Meter m (4 elements) and the
// DirectMeter direct_m (2 elements) of the control called control in
// pna-counter-meter.p4 or psa-counter-meter.p4.
inline void check_counters_and_meters(bm::Switch *sw,
                                      const std::string &control) {
  check_counter_runtime(sw, control + ".c", 4);
  check_meter_runtime(sw, control + ".m", 4);
  check_meter_runtime(sw, control + ".direct_m", 2);
  for (const char *name : {".m", ".direct_m", ".x"})
    check_not_a_counter(sw, control + name);
  for (const char *name : {".c", ".x"})
    check_not_a_meter(sw, control + name);
}

#endif  // TEST_UTILS_COUNTER_METER_CHECKS_H_
