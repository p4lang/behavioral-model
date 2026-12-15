// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

// Loads small programs compiled with p4c-bm2-pna (sources in testdata/) into
// pna_nic and checks how they process packets.

#include <gtest/gtest.h>

#include <bm/bm_sim/transport.h>

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <queue>
#include <set>
#include <string>
#include <utility>

#include "pna_nic.h"

namespace fs = std::filesystem;

namespace {

// Collects the packets transmitted by the NIC.
class PacketCollector {
 public:
  void push(bm::port_t port, const char *buffer, int len) {
    std::lock_guard<std::mutex> lock(mutex);
    packets.emplace(port, std::string(buffer, len));
    cv.notify_all();
  }

  // Waits for the next packet; returns false if none comes before timeout.
  bool pop(bm::port_t *port, std::string *data,
           std::chrono::milliseconds timeout = std::chrono::seconds(5)) {
    std::unique_lock<std::mutex> lock(mutex);
    if (!cv.wait_for(lock, timeout, [this] { return !packets.empty(); }))
      return false;
    *port = packets.front().first;
    *data = packets.front().second;
    packets.pop();
    return true;
  }

 private:
  std::mutex mutex;
  std::condition_variable cv;
  std::queue<std::pair<bm::port_t, std::string> > packets;
};

// Ethernet header with the given last byte of the destination address
std::string ethernet(char dst_last_byte) {
  std::string pkt("\x00\x11\x22\x33\x44\x00"   // dst_addr
                  "\x00\x66\x77\x88\x99\xaa"   // src_addr
                  "\x08\x00", 14);              // ether_type
  pkt[5] = dst_last_byte;
  return pkt;
}

}  // namespace

class PNA_ProgramTest : public ::testing::Test {
 protected:
  // Loads testdata/<json_name> into the NIC and starts it.
  void start(const std::string &json_name) {
    fs::path json_path = fs::path(TESTDATADIR) / json_name;
    ASSERT_EQ(0, nic.init_objects(json_path.string(), 0,
                                  bm::TransportIface::make_dummy()));
    nic.set_dev_mgr_packet_in(0, "inproc://pna_program_test", nullptr);
    nic.set_transmit_fn([this](bm::port_t port, bm::packet_id_t,
                               const char *buffer, int len) {
      out.push(port, buffer, len);
    });
    nic.start_and_return();
  }

  void send(bm::port_t port, const std::string &pkt) {
    ASSERT_EQ(0, nic.receive(port, pkt.data(), static_cast<int>(pkt.size())));
  }

  // declared before the NIC, so that it outlives the NIC threads
  PacketCollector out;
  bm::pna::PnaNic nic;
};

// pna-generic.p4 is compiled with the generic pna.p4, whose metadata have
// no recirculated field. It writes the input port into the last byte of the
// source address and sends the packet to port 2.
TEST_F(PNA_ProgramTest, GenericPnaP4) {
  ASSERT_NO_FATAL_FAILURE(start("pna-generic.json"));
  const std::string pkt = ethernet('\x00');
  ASSERT_NO_FATAL_FAILURE(send(5, pkt));

  bm::port_t port;
  std::string data;
  ASSERT_TRUE(out.pop(&port, &data));
  EXPECT_EQ(2u, port);
  std::string expected = pkt;
  expected[11] = '\x05';
  EXPECT_EQ(expected, data);
}

// pna-drop-packet.p4: the low byte of the destination address selects the
// calls of drop_packet() and send_to_port(); the last call decides.
TEST_F(PNA_ProgramTest, DropPacket) {
  ASSERT_NO_FATAL_FAILURE(start("pna-drop-packet.json"));
  // 1: drop; 2: drop, then send to port 2; 3: send to port 2, then drop;
  // 4: send to port 1
  for (char c : {'\x01', '\x02', '\x03', '\x04'})
    ASSERT_NO_FATAL_FAILURE(send(0, ethernet(c)));

  // packets go through the NIC in order: only cases 2 and 4 come out
  bm::port_t port;
  std::string data;
  ASSERT_TRUE(out.pop(&port, &data));
  EXPECT_EQ(2u, port);
  EXPECT_EQ(ethernet('\x02'), data);
  ASSERT_TRUE(out.pop(&port, &data));
  EXPECT_EQ(1u, port);
  EXPECT_EQ(ethernet('\x04'), data);
  EXPECT_FALSE(out.pop(&port, &data, std::chrono::milliseconds(200)));
}

// pna-register.p4: each packet carries a register operation (write, index,
// value) after its Ethernet header; the register has 4 elements, so indexes
// 4 and above are out of bounds. A write has no effect on the packet, a read
// puts the value it reads into the packet.
TEST_F(PNA_ProgramTest, Register) {
  ASSERT_NO_FATAL_FAILURE(start("pna-register.json"));
  auto op = [](char write, char index, const std::string &value) {
    return ethernet('\x00') + std::string(1, write) + std::string(1, index) +
        value;
  };
  const std::string v1("\x11\x22\x33\x44", 4);
  const std::string v2("\xaa\xaa\xaa\xaa", 4);
  const std::string v3("\xde\xad\xbe\xef", 4);
  const std::string zero(4, '\x00');
  const std::pair<std::string, std::string> steps[] = {
    {op(1, 2, v1), op(1, 2, v1)},    // regs[2] = v1
    {op(0, 2, zero), op(0, 2, v1)},  // read regs[2]
    {op(1, 9, v2), op(1, 9, v2)},    // write out of bounds: no effect
    {op(0, 9, v3), op(0, 9, v3)},    // read out of bounds: value unchanged
    {op(0, 0, v3), op(0, 0, zero)},  // the other registers are still 0
    {op(0, 1, v3), op(0, 1, zero)},
    {op(0, 3, v3), op(0, 3, zero)},
    {op(0, 2, v3), op(0, 2, v1)},
  };
  for (const auto &step : steps) {
    ASSERT_NO_FATAL_FAILURE(send(0, step.first));
    bm::port_t port;
    std::string data;
    ASSERT_TRUE(out.pop(&port, &data));
    EXPECT_EQ(1u, port);
    EXPECT_EQ(step.second, data);
  }
}

// pna-random.p4: writes a Random value from [5, 5] and one from [0x10, 0x1f]
// into the 4 bytes after the Ethernet header.
TEST_F(PNA_ProgramTest, Random) {
  ASSERT_NO_FATAL_FAILURE(start("pna-random.json"));
  const std::string pkt = ethernet('\x00') + std::string(4, '\x00');
  std::set<int> values;
  for (int i = 0; i < 32; i++) {
    ASSERT_NO_FATAL_FAILURE(send(0, pkt));
    bm::port_t port;
    std::string data;
    ASSERT_TRUE(out.pop(&port, &data));
    ASSERT_EQ(pkt.size(), data.size());
    EXPECT_EQ(std::string("\x00\x05", 2), data.substr(14, 2));
    int ranged = (static_cast<unsigned char>(data[16]) << 8) |
        static_cast<unsigned char>(data[17]);
    EXPECT_LE(0x10, ranged);
    EXPECT_GE(0x1f, ranged);
    values.insert(ranged);
  }
  // 32 draws from 16 values are all the same with a probability of 16^-31
  EXPECT_LT(1u, values.size());
}
