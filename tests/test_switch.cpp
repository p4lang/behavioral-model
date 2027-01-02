// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <bm/bm_runtime/bm_runtime.h>
#include <bm/bm_sim/switch.h>
#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "utils.h"

using namespace bm;

namespace fs = std::filesystem;

namespace {

char char2digit(char c) {
  if (c >= '0' && c <= '9')
    return (c - '0');
  if (c >= 'A' && c <= 'F')
    return (c - 'A' + 10);
  if (c >= 'a' && c <= 'f')
    return (c - 'a' + 10);
  assert(0);
  return 0;
}

class SwitchTest : public Switch {
 public:
  int receive_(port_t port_num, const char *buffer, int len) override {
    (void) port_num; (void) buffer; (void) len;
    return 0;
  }

  void start_and_return_() override {
  }

  // needed because the method is protected
  int deserialize(std::istream *in) {
    return Switch::deserialize(in);
  }
};

// dummy DevMgrIface implementation for testing
class MyDevMgr : public DevMgrIface {
 public:
  MyDevMgr() { p_monitor = PortMonitorIface::make_dummy(); }

 private:
  bool port_is_up_(port_t) const override { return true; }
  std::map<port_t, PortInfo> get_port_info_() const override {
    return {{99, PortInfo(99, "dummy_port")}};
  }
  ReturnCode port_add_(const std::string &, port_t,
                       const PortExtras &) override {
    return ReturnCode::SUCCESS;
  }
  ReturnCode port_remove_(port_t) override { return ReturnCode::SUCCESS; }
  ReturnCode set_packet_handler_(const PacketHandler &, void *) override {
    return ReturnCode::SUCCESS;
  }
  void transmit_fn_(port_t, const char *, int) override { }
  void start_() override { }
};

}  // namespace

TEST(Switch, GetConfig) {
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("empty_config.json");
  // the md5 is that file was computed with md5sum on Ubuntu
  fs::path md5_path = fs::path(TESTDATADIR) / fs::path("empty_config.md5");
  std::stringstream config_buffer;
  std::vector<char> md5(16);
  {
    std::ifstream fs(config_path.string());
    config_buffer << fs.rdbuf();
  }
  {
    std::ifstream fs(md5_path.string());
    for (size_t i = 0; i < md5.size(); i++) {
      char c1, c2;
      ASSERT_TRUE(fs.get(c1)); ASSERT_TRUE(fs.get(c2));
      md5[i] = (char2digit(c1) << 4) | char2digit(c2);
    }
  }
  SwitchTest sw;
  sw.init_objects(config_path.string(), 0, nullptr);

  ASSERT_EQ(config_buffer.str(), sw.get_config());

  ASSERT_EQ(std::string(md5.begin(), md5.end()), sw.get_config_md5());
}

TEST(Switch, ConfigOptions) {
  fs::path config_path =
      fs::path(TESTDATADIR) / fs::path("config_options.json");
  SwitchTest sw;
  sw.init_objects(config_path.string(), 0, nullptr);

  const auto config_options = sw.get_config_options();
  ASSERT_EQ(2u, config_options.size());
  ASSERT_EQ("aaa", config_options.at("key1"));
  ASSERT_EQ("12345", config_options.at("key2"));
}

TEST(Switch, HashConfigBadName) {
  SwitchTest sw;
  ASSERT_EQ(0, sw.init_objects_empty(0, nullptr));

  ASSERT_EQ(CustomCrcErrorCode::INVALID_CALCULATION_NAME,
            sw.set_crc16_custom_parameters(0, "bad_name", {}));
  ASSERT_EQ(CustomCrcErrorCode::INVALID_CALCULATION_NAME,
            sw.set_crc32_custom_parameters(0, "bad_name", {}));
  ASSERT_EQ(ToeplitzErrorCode::INVALID_CALCULATION_NAME,
            sw.set_toeplitz_key(0, "bad_name", ToeplitzMgr::key_t(4, '\x00')));
}

TEST(Switch, InitObjectsEmpty) {
  SwitchTest sw;
  ASSERT_EQ(0, sw.init_objects_empty(0, nullptr));
  ASSERT_EQ("{}", sw.get_config());
  sw.enable_config_swap();
  using clock = std::chrono::high_resolution_clock;
  using std::chrono::duration_cast;
  auto start = clock::now();
  std::thread config_push_thread([&sw]{
      std::string new_config("{}");
      sw.load_new_config(new_config);
      std::this_thread::sleep_for(std::chrono::seconds(1));
      sw.swap_configs();
      std::this_thread::sleep_for(std::chrono::seconds(1));
  });
  // start_and_return needs the DevMgr to be set
  sw.set_dev_mgr(std::unique_ptr<DevMgrIface>(new MyDevMgr()));
  sw.start_and_return();
  auto end = clock::now();
  config_push_thread.join();
  auto elapsed = duration_cast<std::chrono::milliseconds>(end - start).count();
  EXPECT_NEAR(elapsed, 1000, 500);
}

TEST(Switch, GetP4Objects) {
  // re-using serialize.json here as a convenience
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("serialize.json");
  SwitchTest sw;
  sw.init_objects(config_path.string(), 0, nullptr);

  ASSERT_EQ(nullptr, sw.get_parser("bad_parser"));
  ASSERT_NE(nullptr, sw.get_parser("parser"));

  ASSERT_EQ(nullptr, sw.get_deparser("bad_deparser"));
  ASSERT_NE(nullptr, sw.get_deparser("deparser"));

  ASSERT_EQ(nullptr, sw.get_pipeline("bad_pipeline"));
  ASSERT_NE(nullptr, sw.get_pipeline("ingress"));
}

TEST(Switch, SerializeState1) {
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("serialize.json");
  SwitchTest sw;
  sw.init_objects(config_path.string(), 0, nullptr);
  std::stringstream s1, s2;
  sw.mt_set_default_action(0, "send_frame", "_drop", ActionData());
  sw.mt_set_default_action(0, "forward", "_drop", ActionData());
  sw.mt_set_default_action(0, "ipv4_lpm", "_drop", ActionData());
  sw.serialize(&s1);
  sw.reset_state();
  sw.deserialize(&s1);
  sw.serialize(&s2);
  ASSERT_EQ(s1.str(), s2.str());
}

extern bool WITH_VALGRIND;  // defined in main.cpp

TEST(Switch, SerializeState2) {
  if (WITH_VALGRIND) {
    SUCCEED();
    return;
  }
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("serialize.json");
  SwitchTest sw;
  sw.init_objects(config_path.string(), 0, nullptr);
  int thrift_port = 10999;
  bm_runtime::start_server(&sw, thrift_port);
  std::stringstream s1, s2;
  CLIWrapper CLI(thrift_port, true);
  CLI.send_cmd("table_set_default send_frame _drop");
  CLI.send_cmd("table_set_default forward _drop");
  CLI.send_cmd("table_set_default ipv4_lpm _drop");
  CLI.send_cmd("table_add send_frame rewrite_mac 1 => 00:aa:bb:00:00:00");
  CLI.send_cmd("table_add send_frame rewrite_mac 2 => 00:aa:bb:00:00:01");
  CLI.send_cmd("table_add forward set_dmac 10.0.0.10 => 00:04:00:00:00:00");
  CLI.send_cmd("table_add forward set_dmac 10.0.1.10 => 00:04:00:00:00:01");
  CLI.send_cmd("table_add ipv4_lpm set_nhop 10.0.0.10/32 => 10.0.0.10 1");
  CLI.send_cmd("table_add ipv4_lpm set_nhop 10.0.1.10/32 => 10.0.1.10 2");
  CLI.send_cmd("meter_array_set_rates ipv4_lpm_meter 10000:5000 100000:20000");
  CLI.send_cmd("meter_set_rates port_meter 8 2:5 10:25");
  sw.serialize(&s1);
  sw.reset_state();
  sw.deserialize(&s1);
  sw.serialize(&s2);
  ASSERT_EQ(s1.str(), s2.str());
}

// TODO(antonin): unify the code for these three test cases?
TEST(Switch, ForceArithNone) {
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("one_header.json");
  SwitchTest sw;
  sw.init_objects(config_path.string(), 0, nullptr);
  Packet pkt = sw.new_packet(0, 0, 0, 128, PacketBuffer(256));
  ASSERT_FALSE(pkt.get_phv()->get_field("hdr.f1").get_arith_flag());
  ASSERT_FALSE(pkt.get_phv()->get_field("hdr.f2").get_arith_flag());
  ASSERT_FALSE(pkt.get_phv()->get_field("hdr.f3").get_arith_flag());
}

TEST(Switch, ForceArithField) {
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("one_header.json");
  SwitchTest sw;
  sw.force_arith_field("hdr", "f1");
  sw.init_objects(config_path.string(), 0, nullptr);
  Packet pkt = sw.new_packet(0, 0, 0, 128, PacketBuffer(256));
  ASSERT_TRUE(pkt.get_phv()->get_field("hdr.f1").get_arith_flag());
  ASSERT_FALSE(pkt.get_phv()->get_field("hdr.f2").get_arith_flag());
  ASSERT_FALSE(pkt.get_phv()->get_field("hdr.f3").get_arith_flag());
}

TEST(Switch, ForceArithHeader) {
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("one_header.json");
  SwitchTest sw;
  sw.force_arith_header("hdr");
  sw.init_objects(config_path.string(), 0, nullptr);
  Packet pkt = sw.new_packet(0, 0, 0, 128, PacketBuffer(256));
  ASSERT_TRUE(pkt.get_phv()->get_field("hdr.f1").get_arith_flag());
  ASSERT_TRUE(pkt.get_phv()->get_field("hdr.f2").get_arith_flag());
  ASSERT_TRUE(pkt.get_phv()->get_field("hdr.f3").get_arith_flag());
}

// The color map is used for the first configuration and for the next ones.
TEST(Switch, DirectMeterColorMap) {
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("serialize.json");
  std::stringstream config_buffer;
  config_buffer << std::ifstream(config_path.string()).rdbuf();

  // returns the color written by the direct meter of the table ipv4_lpm, which
  // is GREEN because the meter has no rates
  auto get_color = [](SwitchTest *sw) {
    entry_handle_t handle;
    EXPECT_EQ(MatchErrorCode::SUCCESS,
              sw->mt_add_entry(0, "ipv4_lpm",
                               {MatchKeyParam(MatchKeyParam::Type::LPM,
                                              std::string(4, '\x0a'), 32)},
                               "_drop", ActionData(), &handle));
    Packet pkt = sw->new_packet(0, 0, 0, 128, PacketBuffer(256));
    PHV *phv = pkt.get_phv();
    phv->get_header("ipv4").mark_valid();
    phv->get_field("ipv4.ttl").set(64);
    phv->get_field("ipv4.dstAddr").set("0x0a0a0a0a");
    phv->get_field("routing_metadata.meter1").set(99);
    sw->get_pipeline("ingress")->apply(&pkt);
    return phv->get_field("routing_metadata.meter1").get_int();
  };

  SwitchTest sw_default;
  sw_default.force_arith_field("routing_metadata", "meter1");  // for get_int()
  ASSERT_EQ(0, sw_default.init_objects(config_path.string(), 0, nullptr));
  EXPECT_EQ(0, get_color(&sw_default));

  SwitchTest sw;
  sw.enable_config_swap();
  sw.force_arith_field("routing_metadata", "meter1");
  sw.set_direct_meter_color_map({1, 2, 0});
  ASSERT_EQ(0, sw.init_objects(config_path.string(), 0, nullptr));
  EXPECT_EQ(1, get_color(&sw));

  ASSERT_EQ(RuntimeInterface::ErrorCode::SUCCESS,
            sw.load_new_config(config_buffer.str()));
  ASSERT_EQ(RuntimeInterface::ErrorCode::SUCCESS, sw.swap_configs());
  EXPECT_EQ(1, get_color(&sw));
}

// set_count_on_hit() is used for the first configuration and for the next ones.
TEST(Switch, CountOnHit) {
  fs::path config_path =
      fs::path(TESTDATADIR) / fs::path("direct_counter.json");
  std::stringstream config_buffer;
  config_buffer << std::ifstream(config_path.string()).rdbuf();

  // checks the number of packets counted for a hit on an entry whose action
  // calls count_direct 0, 1 and 2 times, and for a miss with a default action
  // which calls it once
  auto check = [](SwitchTest *sw, const std::vector<uint64_t> &hits,
                  uint64_t miss) {
    uint64_t bytes, packets;
    Packet pkt = sw->new_packet(0, 0, 0, 128, PacketBuffer(256));
    auto &f = pkt.get_phv()->get_field("meta.f");
    for (size_t i = 0; i < hits.size(); i++) {
      entry_handle_t handle;
      const std::string key({'\0', static_cast<char>(i)});
      ASSERT_EQ(MatchErrorCode::SUCCESS,
                sw->mt_add_entry(
                    0, "t", {MatchKeyParam(MatchKeyParam::Type::EXACT, key)},
                    "count_" + std::to_string(i), ActionData(), &handle));
      f.set(i);
      sw->get_pipeline("ingress")->apply(&pkt);
      ASSERT_EQ(MatchErrorCode::SUCCESS,
                sw->mt_read_counters(0, "t", handle, &bytes, &packets));
      EXPECT_EQ(hits[i], packets);
      EXPECT_EQ(128 * hits[i], bytes);
    }
    ASSERT_EQ(MatchErrorCode::SUCCESS,
              sw->mt_set_default_action(0, "t", "count_1", ActionData()));
    f.set(hits.size());
    sw->get_pipeline("ingress")->apply(&pkt);
    ASSERT_EQ(MatchErrorCode::SUCCESS,
              sw->mt_read_default_entry_counters(0, "t", &bytes, &packets));
    EXPECT_EQ(miss, packets);
    EXPECT_EQ(128 * miss, bytes);
  };

  SwitchTest sw_default;
  ASSERT_EQ(0, sw_default.init_objects(config_path.string(), 0, nullptr));
  check(&sw_default, {1, 2, 3}, 1);

  SwitchTest sw;
  sw.enable_config_swap();
  sw.set_count_on_hit(false);
  ASSERT_EQ(0, sw.init_objects(config_path.string(), 0, nullptr));
  check(&sw, {0, 1, 2}, 1);

  ASSERT_EQ(RuntimeInterface::ErrorCode::SUCCESS,
            sw.load_new_config(config_buffer.str()));
  ASSERT_EQ(RuntimeInterface::ErrorCode::SUCCESS, sw.swap_configs());
  check(&sw, {0, 1, 2}, 1);

  uint64_t bytes, packets;
  EXPECT_EQ(MatchErrorCode::INVALID_TABLE_NAME,
            sw.mt_read_default_entry_counters(0, "bad", &bytes, &packets));
  EXPECT_EQ(MatchErrorCode::INVALID_TABLE_NAME,
            sw.mt_write_default_entry_counters(0, "bad", 1, 1));
}

// that's the best place I could find for this test...
TEST(Switch, ExternSafeAccess) {
  fs::path config_path = fs::path(TESTDATADIR) / fs::path("one_extern.json");
  SwitchTest sw;
  sw.init_objects(config_path.string(), 0, nullptr);
  auto context = sw.get_context(0);
  auto extern_wrapper = context->get_extern_instance("extern_1");
  auto extern_instance = extern_wrapper.get();
  ASSERT_NE(nullptr, extern_instance);
}

TEST(Switch, MyDevMgr) {
  std::unique_ptr<MyDevMgr> my_dev_mgr(new MyDevMgr());
  SwitchTest sw;
  int argc = 2;
  char argv0[] = "switch_test";
  char argv1[] = "--no-p4";
  char *argv[] = {argv0, argv1};
  sw.init_from_command_line_options(
      argc, argv, nullptr, nullptr, std::move(my_dev_mgr));

  auto port_info = sw.get_port_info();
  auto dummy_port = port_info.begin()->first;
  EXPECT_EQ(99, dummy_port);
}

TEST(Switch, MyTransport) {
  auto transport = std::make_shared<MemoryAccessor>(1024);
  std::unique_ptr<MyDevMgr> my_dev_mgr(new MyDevMgr());
  SwitchTest sw;
  int argc = 2;
  char argv0[] = "switch_test";
  char argv1[] = "--no-p4";
  char *argv[] = {argv0, argv1};
  sw.init_from_command_line_options(
      argc, argv, nullptr, transport, std::move(my_dev_mgr));
  sw.transport_send_probe(0xaba);
  struct msg_t {
    char sub_topic[4];
    uint64_t switch_id;
    uint64_t x;
    char _padding[12];  // the header size for notifications is always 32 bytes
  } __attribute__((packed));
  msg_t msg;
  transport->read(reinterpret_cast<char *>(&msg), sizeof(msg));
  EXPECT_EQ(0xaba, msg.x);
}
