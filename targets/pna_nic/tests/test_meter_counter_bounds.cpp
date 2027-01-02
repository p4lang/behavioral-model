// SPDX-FileCopyrightText: 2026 The P4 Language Consortium & Devansh Singh
//
// SPDX-License-Identifier: Apache-2.0

#include <gtest/gtest.h>

#include <bm/bm_sim/extern.h>
#include <bm/bm_sim/packet.h>
#include <bm/bm_sim/phv.h>
#include <bm/bm_sim/phv_source.h>

#include <memory>
#include <string>
#include <vector>

#include "externs/pna_counter.h"
#include "externs/pna_meter.h"

using namespace bm;

namespace {

// Minimal packet fixture for testing extern execution without header parsing.
class PNA_MeterCounterBoundsTest : public ::testing::Test {
 protected:
  PHVFactory phv_factory;
  std::unique_ptr<PHVSourceIface> phv_source{PHVSourceIface::make_phv_source()};
  std::unique_ptr<Packet> packet{nullptr};

  virtual void SetUp() {
    phv_source->set_phv_factory(0, &phv_factory);
    packet = std::unique_ptr<Packet>(new Packet(Packet::make_new(
        64, PacketBuffer(128), phv_source.get())));
  }

  // Out-of-bounds indexes for a size of 4; the low 32 or 64 bits of the last
  // two are in bounds.
  const std::vector<Data> out_of_bounds_indexes{
      Data(4), Data(10), Data(-1), Data("0x100000000"),
      Data("0x10000000000000001")};
};

}  // namespace

TEST_F(PNA_MeterCounterBoundsTest, MeterOutOfBoundsIndex) {
  pna::PNA_Meter meter;
  meter._register_attributes();
  meter._set_attribute<Data>("n_meters", Data(4));
  meter._set_attribute<std::string>("type", "packets");
  meter._set_attribute<Data>("rate_count", Data(1));
  meter._set_name_and_id("test_meter", 0);
  meter.init();
  meter._set_packet_ptr(packet.get());

  ASSERT_EQ(4u, meter.size());

  for (const Data &index : out_of_bounds_indexes) {
    Data value(0xff);
    EXPECT_NO_THROW(meter.execute(index, value));
    // Verify output value remains unmodified
    EXPECT_EQ(Data(0xff), value) << "index " << index;
  }
}

TEST_F(PNA_MeterCounterBoundsTest, CounterOutOfBoundsIndex) {
  pna::PNA_Counter counter;
  counter._register_attributes();
  counter._set_attribute<Data>("n_counters", Data(4));
  counter._set_name_and_id("test_counter", 0);
  counter.init();
  counter._set_packet_ptr(packet.get());

  ASSERT_EQ(4u, counter.size());

  for (const Data &index : out_of_bounds_indexes) {
    EXPECT_NO_THROW(counter.count(index));
    // Verify counter state remains unmutated
    for (size_t i = 0; i < counter.size(); i++) {
      Counter::counter_value_t bytes = 1, packets = 1;
      counter.get_counter(i).query_counter(&bytes, &packets);
      EXPECT_EQ(0u, bytes) << "index " << index << ", counter " << i;
      EXPECT_EQ(0u, packets) << "index " << index << ", counter " << i;
    }
  }
}
