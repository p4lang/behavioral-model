// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <gtest/gtest.h>

#include <bm/bm_sim/ageing.h>
#include <bm/bm_sim/match_tables.h>

#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <cassert>

#include "utils.h"

using namespace bm;

using std::chrono::milliseconds;

// Google Test fixture for ageing tests
class AgeingTest : public ::testing::Test {
 protected:
  // declared first so that it outlives the sweep thread
  ManualClock manual_clock;

  PHVFactory phv_factory;

  const device_id_t device_id = 0;
  const cxt_id_t cxt_id = 0;

  MatchKeyBuilder key_builder;
  std::unique_ptr<MatchTable> table;

  HeaderType testHeaderType;
  header_id_t testHeader1{0}, testHeader2{1};
  ActionFn action_fn;

  std::shared_ptr<MemoryAccessor> ageing_writer;
  char buffer[4096];

  std::unique_ptr<AgeingMonitorIface> ageing_monitor;

  std::unique_ptr<PHVSourceIface> phv_source{nullptr};

  AgeingTest()
      : testHeaderType("test_t", 0),
        action_fn("actionA", 0, 0),
        ageing_writer(new MemoryAccessor(4096)),
        phv_source(PHVSourceIface::make_phv_source()) {
    testHeaderType.push_back_field("f16", 16);
    testHeaderType.push_back_field("f48", 48);
    phv_factory.push_back_header("test1", testHeader1, testHeaderType);
    phv_factory.push_back_header("test2", testHeader2, testHeaderType);

    key_builder.push_back_field(testHeader1, 0, 16, MatchKeyParam::Type::EXACT);

    using MUExact = MatchUnitExact<ActionEntry>;

    LookupStructureFactory factory;

    std::unique_ptr<MUExact> match_unit(new MUExact(1, key_builder, &factory));

    // counters disabled, ageing enabled
    table = std::unique_ptr<MatchTable>(
      new MatchTable("test_table", 0, std::move(match_unit), false, true));
    table->set_next_node(0, nullptr);
  }

  virtual void SetUp() {
    phv_source->set_phv_factory(0, &phv_factory);
  }

  // virtual void TearDown() { }

  Packet get_pkt() {
    // dummy packet, won't be parsed
    Packet packet = Packet::make_new(128, PacketBuffer(256), phv_source.get());
    packet.get_phv()->get_header(testHeader1).mark_valid();
    packet.get_phv()->get_header(testHeader2).mark_valid();
    // return std::move(packet);
    // enable NVRO
    return packet;
  }

  MatchErrorCode add_entry(const std::string &key, entry_handle_t *handle,
                           unsigned int ttl_ms) {
    ActionData action_data;
    std::vector<MatchKeyParam> match_key;
    match_key.emplace_back(MatchKeyParam::Type::EXACT, key);
    MatchErrorCode rc;
    rc = table->add_entry(match_key, &action_fn, action_data, handle);
    if (rc != MatchErrorCode::SUCCESS) return rc;
    return table->set_entry_ttl(*handle, ttl_ms);
  }

  MatchErrorCode delete_entry(entry_handle_t handle) {
    return table->delete_entry(handle);
  }

  bool send_pkt(const std::string &key, entry_handle_t *handle) {
    Packet pkt = get_pkt();
    Field &f = pkt.get_phv()->get_field(this->testHeader1, 0);
    f.set(key);
    bool hit;
    const ControlFlowNode *next_node;
    (void) next_node;
    // lookup is enough to update timestamp (done in match unit),
    // no need for apply_action
    table->lookup(pkt, &hit, handle, &next_node);
    return hit;
  }

  void init_monitor(unsigned int sweep_int) {
    ageing_monitor = AgeingMonitorIface::make(
        device_id, cxt_id, ageing_writer, sweep_int);
    ageing_monitor->add_table(table.get());
    wait_for_sweeps();
  }

  // Moves the clock forward and waits for the sweeps due by then to complete.
  void advance(unsigned int ms) {
    manual_clock.advance(milliseconds(ms));
    wait_for_sweeps();
  }

  void wait_for_sweeps() {
    if (!manual_clock.wait_until_idle(1))
      throw std::runtime_error("sweep thread did not go idle");
  }
};

TEST_F(AgeingTest, OneNotification) {
  std::string key_("\x0a\xba");
  std::string key("0x0aba");
  entry_handle_t handle_1;
  entry_handle_t lookup_handle;
  const unsigned int sweep_int = 100u;
  const unsigned int ttl = 250u;
  init_monitor(sweep_int);
  ASSERT_EQ(MatchErrorCode::SUCCESS, add_entry(key_, &handle_1, ttl));

  advance(2 * sweep_int);
  ASSERT_NE(MemoryAccessor::Status::CAN_READ, ageing_writer->check_status());

  // a hit restarts the TTL: at t = 400 the entry was last hit at t = 200
  ASSERT_TRUE(send_pkt(key, &lookup_handle));
  advance(2 * sweep_int);
  ASSERT_NE(MemoryAccessor::Status::CAN_READ, ageing_writer->check_status());

  advance(sweep_int);
  ASSERT_EQ(MemoryAccessor::Status::CAN_READ, ageing_writer->check_status());
  ageing_writer->read(buffer, sizeof(buffer));

  // a hit re-arms the notification, but deleting the entry cancels it
  ASSERT_TRUE(send_pkt(key, &lookup_handle));
  ASSERT_EQ(MatchErrorCode::SUCCESS, delete_entry(handle_1));
  advance(5 * sweep_int);
  ASSERT_NE(MemoryAccessor::Status::CAN_READ, ageing_writer->check_status());
}

// The timestamp of the last hit does not depend on the counting policy.
TEST_F(AgeingTest, NoCountOnHit) {
  std::string key_("\x0a\xba");
  std::string key("0x0aba");
  entry_handle_t handle_1;
  entry_handle_t lookup_handle;
  const unsigned int sweep_int = 100u;
  const unsigned int ttl = 250u;
  table->set_count_on_hit(false);
  init_monitor(sweep_int);
  ASSERT_EQ(MatchErrorCode::SUCCESS, add_entry(key_, &handle_1, ttl));

  // a hit restarts the TTL: at t = 400 the entry was last hit at t = 200
  advance(2 * sweep_int);
  ASSERT_TRUE(send_pkt(key, &lookup_handle));
  advance(2 * sweep_int);
  ASSERT_NE(MemoryAccessor::Status::CAN_READ, ageing_writer->check_status());

  advance(sweep_int);
  ASSERT_EQ(MemoryAccessor::Status::CAN_READ, ageing_writer->check_status());
}

TEST_F(AgeingTest, NoDuplicate) {
  std::string key_("\x0a\xba");
  entry_handle_t handle_1;
  const unsigned int sweep_int = 100u;
  const unsigned int ttl = 150u;
  init_monitor(sweep_int);
  ASSERT_EQ(MatchErrorCode::SUCCESS, add_entry(key_, &handle_1, ttl));

  advance(2 * sweep_int);
  ASSERT_EQ(MemoryAccessor::Status::CAN_READ, ageing_writer->check_status());
  ageing_writer->read(buffer, sizeof(buffer));

  for (int i = 0; i < 5; i++) {
    advance(sweep_int);
    ASSERT_NE(MemoryAccessor::Status::CAN_READ, ageing_writer->check_status());
  }
}

TEST_F(AgeingTest, GetTableNameFromId) {
  unsigned int sweep_int = 200u;
  init_monitor(sweep_int);
  EXPECT_EQ(ageing_monitor->get_table_name_from_id(0), "test_table");
  EXPECT_EQ(ageing_monitor->get_table_name_from_id(1), "");
}
