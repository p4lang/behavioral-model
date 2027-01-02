// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <gtest/gtest.h>

#include <bm/bm_sim/meters.h>
#include <bm/bm_sim/packet.h>
#include <bm/bm_sim/phv.h>
#include <bm/bm_sim/phv_source.h>

#include <chrono>
#include <thread>
#include <vector>

using namespace bm;

using std::chrono::milliseconds;

// Google Test fixture for meters tests
class MetersTest : public ::testing::Test {
 protected:
  using clock = std::chrono::high_resolution_clock;
  using MeterType = Meter::MeterType;
  using color_t = Meter::color_t;

 protected:
  PHVFactory phv_factory;

  std::unique_ptr<PHVSourceIface> phv_source{nullptr};

  MetersTest()
      : phv_source(PHVSourceIface::make_phv_source()) { }

  virtual void SetUp() {
    phv_source->set_phv_factory(0, &phv_factory);
  }

  // virtual void TearDown() { }

  Packet get_pkt(size_t pkt_size) {
    // dummy packet, won't be parsed
    return Packet::make_new(pkt_size, PacketBuffer(pkt_size * 2),
                            phv_source.get());
  }
};

// 2 rate 3 color marker
TEST_F(MetersTest, trTCM) {
  const color_t GREEN = 0;
  const color_t YELLOW = 1;
  const color_t RED = 2;

  Meter meter(MeterType::PACKETS, 2);
  // committed : 2 packets per second, burst size of 3
  Meter::rate_config_t committed_rate = {0.000002, 3};
  // peak : 10 packets per second, burst size of 1
  Meter::rate_config_t peak_rate = {0.00001, 1};
  meter.set_rates({committed_rate, peak_rate});

  std::vector<color_t> output;
  output.reserve(32);

  Packet pkt = get_pkt(128);

  // Anchor the meter's time origin at a fixed point and feed it explicit
  // time_points. No sleeping, no real clock involved.
  auto t = Meter::clock::time_point{};
  meter.reset_time_origin(t);

  for (size_t i = 0; i < 9; i++) {
    output.push_back(meter.execute(pkt, 0, t));
    t += milliseconds(90);
  }
  for (size_t i = 0; i < 3; i++) {
    output.push_back(meter.execute(pkt, 0, t));
    t += milliseconds(10);
  }
  t += milliseconds(200);
  output.push_back(meter.execute(pkt, 0, t));

  // expect output
  // i = 0, t = 0ms, GREEN
  // ptoks: 1 - 1 = 0, ctoks: 3 - 1 = 2
  // i = 1, t = 90 ms, RED
  // ptoks: 0, ctoks: 2
  // !!! 100ms -> ptoks: 0 + 1 = 1
  // i = 2, t = 180ms, GREEN
  // ptoks: 1 - 1 = 0, ctoks: 2 - 1 = 1
  // !!! 200ms -> ptoks: 0 + 1 = 1
  // i = 3, t = 270ms, GREEN
  // ptoks: 1 - 1 = 0, ctoks: 1 - 1 = 0
  // !!! 300ms -> ptoks: 0 + 1 = 1
  // i = 4, t = 360ms, YELLOW
  // ptoks: 1 - 1 = 0, ctoks: 0
  // !!! 400ms -> ptoks: 0 + 1 = 1
  // i = 5, t = 450ms, YELLOW
  // ptoks: 1 - 1 = 0, ctoks: 0
  // !!! 500ms -> ptoks: 0 + 1 = 1, ctoks: 0 + 1 = 1
  // i = 6, t = 540ms, GREEN
  // ptoks: 1 - 1 = 0, ctoks: 1 - 1 = 0
  // !!! 600ms -> ptoks: 0 + 1 = 1
  // i = 7, t = 630ms, YELLOW
  // ptoks: 1 - 1 = 0, ctoks: 0
  // !!! 700ms -> ptoks: 0 + 1 = 1
  // i = 8, t = 720ms, YELLOW
  // ptoks: 1 - 1 = 0, ctoks: 0
  // !!! 800ms -> ptoks: 0 + 1 = 1

  // i = 0, t = 810ms, YELLOW
  // ptoks: 1 - 1 = 0, ctoks: 0
  // i = 1, t = 830ms, RED
  // ptoks: 0, ctoks: 0
  // i = 2, t = 850ms, RED
  // ptoks: 0, ctoks: 0

  // then sleep for 200ms, i.e. past 1s so GREEN

  std::vector<color_t> expected = {
    GREEN, RED, GREEN, GREEN, YELLOW, YELLOW, GREEN, YELLOW, YELLOW,
    YELLOW, RED, RED,
    GREEN
  };

  ASSERT_EQ(expected, output);
}

TEST_F(MetersTest, GetRates) {
  Meter meter(MeterType::PACKETS, 2);
  // committed : 2 packets per second, burst size of 3
  Meter::rate_config_t committed_rate = {0.000002, 3};
  // peak : 10 packets per second, burst size of 1
  Meter::rate_config_t peak_rate = {0.00001, 1};
  const std::vector<Meter::rate_config_t> rates = {committed_rate, peak_rate};
  meter.set_rates(rates);

  const auto retrieved_rates = meter.get_rates();
  ASSERT_EQ(rates.size(), retrieved_rates.size());
  for (size_t i = 0; i < rates.size(); i++) {
    ASSERT_EQ(rates[i].info_rate, retrieved_rates[i].info_rate);
    ASSERT_EQ(rates[i].burst_size, retrieved_rates[i].burst_size);
  }
}

TEST_F(MetersTest, PreColor) {
  const color_t GREEN = 0;
  const color_t RED = 1;

  Meter meter(MeterType::PACKETS, 1);
  // 2 packets per second, burst size of 3
  Meter::rate_config_t rate = {0.000002, 3};
  meter.set_rates({rate});

  Packet pkt = get_pkt(128);

  ASSERT_EQ(GREEN, meter.execute(pkt));
  ASSERT_EQ(RED, meter.execute(pkt, RED));
  ASSERT_EQ(GREEN, meter.execute(pkt));
}

// Color-aware trTCM (RFC 2698): a RED packet takes no tokens, and a YELLOW
// packet takes tokens from the peak bucket only.
TEST_F(MetersTest, trTCMPreColorTokens) {
  const color_t GREEN = 0;
  const color_t YELLOW = 1;
  const color_t RED = 2;

  // committed: burst size of 1, peak: burst size of 2, no refill
  Meter::rate_config_t committed_rate = {0.000000001, 1};
  Meter::rate_config_t peak_rate = {0.000000001, 2};

  Packet pkt = get_pkt(128);
  auto t = Meter::clock::time_point{};

  Meter meter_1(MeterType::PACKETS, 2);
  meter_1.set_rates({committed_rate, peak_rate});
  meter_1.reset_time_origin(t);
  ASSERT_EQ(RED, meter_1.execute(pkt, RED, t));
  ASSERT_EQ(GREEN, meter_1.execute(pkt, GREEN, t));

  Meter meter_2(MeterType::PACKETS, 2);
  meter_2.set_rates({committed_rate, peak_rate});
  meter_2.reset_time_origin(t);
  ASSERT_EQ(YELLOW, meter_2.execute(pkt, YELLOW, t));
  ASSERT_EQ(GREEN, meter_2.execute(pkt, GREEN, t));
  // the YELLOW and GREEN packets used up the peak bucket
  ASSERT_EQ(RED, meter_2.execute(pkt, GREEN, t));
}

// The control plane changes the rates of a meter while a packet thread executes
// it. Built with -fsanitize=thread, this test can expose an access to the state
// of the meter without its lock.
TEST_F(MetersTest, UpdateRatesWhileExecuting) {
  static constexpr int kIterations = 1000;
  Meter meter(MeterType::PACKETS, 1);
  Packet pkt = get_pkt(128);
  int errors = 0;  // read after control has ended
  std::thread control([&] {
    for (int i = 0; i < kIterations; i++) {
      if (meter.set_rates({{0.000002, 3}}) != Meter::SUCCESS) errors++;
      if (meter.reset_rates() != Meter::SUCCESS) errors++;
    }
  });
  for (int i = 0; i < kIterations; i++) EXPECT_GE(1u, meter.execute(pkt));
  control.join();
  EXPECT_EQ(0, errors);
}
