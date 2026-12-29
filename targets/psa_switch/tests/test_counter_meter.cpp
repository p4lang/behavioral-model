// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <gtest/gtest.h>

#include <bm/bm_sim/transport.h>

#include <filesystem>
#include <string>
#include <vector>

#include "counter_meter_checks.h"
#include "packet_collector.h"
#include "psa_switch.h"

namespace fs = std::filesystem;

// psa-counter-meter.p4 counts and meters each packet at the index in the last
// byte of the destination address, and writes the color into the last byte of
// the source address.
class PSA_CounterMeterTest : public ::testing::Test {
 protected:
  void SetUp() override {
    fs::path json_path = fs::path(TESTDATADIR) / "psa-counter-meter.json";
    ASSERT_EQ(0, sw.init_objects(json_path.string(), 0,
                                 bm::TransportIface::make_dummy()));
    sw.set_dev_mgr_packet_in(0, "inproc://psa_counter_meter_test", nullptr);
    sw.set_transmit_fn([this](bm::port_t port, bm::packet_id_t,
                              const char *buffer, int len) {
      out.push(port, buffer, len);
    });
    sw.start_and_return();
  }

  // Sends a packet with the given index and returns its color, -1 on error.
  int color(char index) {
    std::string pkt("\x00\x11\x22\x33\x44\x00"   // dst_addr
                    "\x00\x66\x77\x88\x99\xaa"   // src_addr
                    "\x08\x00", 14);              // ether_type
    pkt[5] = index;
    bm::port_t port;
    std::string data;
    if (sw.receive(0, pkt.data(), static_cast<int>(pkt.size())) != 0 ||
        !out.pop(&port, &data) || data.size() != pkt.size())
      return -1;
    return data[11];
  }

  // declared before the switch, so that it outlives the switch threads
  PacketCollector out;
  bm::psa::PsaSwitch sw;
};

// reset_state() resets the Counter and Meter extern instances.
TEST_F(PSA_CounterMeterTest, ResetState) {
  using bm::Counter;
  using bm::Meter;
  static constexpr int kRed = 0, kGreen = 1;
  const std::string c("cIngress.c");
  const std::string m("cIngress.m");
  // a burst of 1 packet and a rate so low that it does not refill
  const std::vector<Meter::rate_config_t> rates = {
      Meter::rate_config_t::make(1e-9, 1),
      Meter::rate_config_t::make(1e-9, 1)};
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            sw.meter_set_rates(0, m, 1, rates));

  EXPECT_EQ(kGreen, color(1));  // takes the only token
  EXPECT_EQ(kRed, color(1));
  EXPECT_EQ(kRed, color(1));
  bm::MatchTableAbstract::counter_value_t bytes = 0, packets = 0;
  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS,
            sw.read_counters(0, c, 1, &bytes, &packets));
  EXPECT_EQ(3u * 14u, bytes);
  EXPECT_EQ(3u, packets);

  ASSERT_EQ(bm::RuntimeInterface::ErrorCode::SUCCESS, sw.reset_state());

  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS,
            sw.read_counters(0, c, 1, &bytes, &packets));
  EXPECT_EQ(0u, bytes);
  EXPECT_EQ(0u, packets);
  std::vector<Meter::rate_config_t> read_rates;
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            sw.meter_get_rates(0, m, 1, &read_rates));
  EXPECT_TRUE(read_rates.empty());

  // PSA v1.2 section 7.8: a meter without rates returns GREEN
  EXPECT_EQ(kGreen, color(1));
  EXPECT_EQ(kGreen, color(1));
}

// The runtime calls reach the Counter, the Meter and the DirectMeter, and return
// the errors.
TEST_F(PSA_CounterMeterTest, Runtime) {
  check_counters_and_meters(&sw, "cIngress");
}

// The control plane sets the rates of all the entries of table direct.
TEST_F(PSA_CounterMeterTest, DirectMeter) {
  using bm::Meter;
  static constexpr int kRed = 0, kGreen = 1, kYellow = 2;
  // a committed burst of 1 packet and a peak burst of 2, without refill
  ASSERT_EQ(Meter::SUCCESS,
            sw.meter_array_set_rates(0, "cIngress.direct_m",
                                     {{1e-9, 1}, {1e-9, 2}}));
  for (char dst : {0, 3}) {
    EXPECT_EQ(kGreen, color(dst));
    EXPECT_EQ(kYellow, color(dst));
    EXPECT_EQ(kRed, color(dst));
  }
}
