// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <gtest/gtest.h>

#include <bm/bm_sim/transport.h>

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <queue>
#include <string>
#include <utility>

#include "psa_switch.h"

namespace fs = std::filesystem;

namespace {

// Collects the packets transmitted by the switch.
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

}  // namespace

// psa-resubmit-port.p4 resubmits every packet once. In the resubmit pass it
// writes istd.ingress_port into the low 32 bits of the Ethernet source
// address and sends the packet to port 3.
class PSA_ResubmitTest : public ::testing::Test {
 protected:
  explicit PSA_ResubmitTest(const char *json = "psa-resubmit-port.json")
      : json(json) { }

  void SetUp() override {
    fs::path json_path = fs::path(TESTDATADIR) / json;
    ASSERT_EQ(0, sw.init_objects(json_path.string(), 0,
                                 bm::TransportIface::make_dummy()));
    sw.set_dev_mgr_packet_in(0, "inproc://psa_resubmit_test", nullptr);
    sw.set_transmit_fn([this](bm::port_t port, bm::packet_id_t,
                              const char *buffer, int len) {
      out.push(port, buffer, len);
    });
    sw.start_and_return();
  }

  const char *json;
  // declared before the switch, so that it outlives the switch threads
  PacketCollector out;
  bm::psa::PsaSwitch sw;
};

TEST_F(PSA_ResubmitTest, ResubmitKeepsIngressPort) {
  const std::string pkt("\x00\x11\x22\x33\x44\x55"   // dst_addr
                        "\x00\x66\x77\x88\x99\xaa"   // src_addr
                        "\x08\x00", 14);              // ether_type
  ASSERT_EQ(0, sw.receive(5, pkt.data(), static_cast<int>(pkt.size())));

  bm::port_t port;
  std::string data;
  ASSERT_TRUE(out.pop(&port, &data));
  EXPECT_EQ(3u, port);
  ASSERT_EQ(pkt.size(), data.size());
  // PSA v1.2 section 6.1: a resubmitted packet has the ingress_port of the
  // packet that was resubmitted
  EXPECT_EQ(std::string("\x00\x00\x00\x05", 4), data.substr(8, 4));
}

// psa-resubmit-headers.p4 also resubmits every packet once. The first pass adds
// a header that the parser never extracts. The second pass sends the packet to
// port 3 without changing it, unless the parser failed: then it sets the
// Ethernet destination address to 0.
//
// PSA v1.2 section 6.1.2: a resubmitted packet has no modification from the
// ingress processing. So each test expects the packet that it sent.
class PSA_ResubmitHeadersTest : public PSA_ResubmitTest {
 protected:
  PSA_ResubmitHeadersTest() : PSA_ResubmitTest("psa-resubmit-headers.json") { }

  void check_unchanged(const std::string &pkt) {
    ASSERT_EQ(0, sw.receive(5, pkt.data(), static_cast<int>(pkt.size())));
    bm::port_t port;
    std::string data;
    ASSERT_TRUE(out.pop(&port, &data));
    EXPECT_EQ(3u, port);
    EXPECT_EQ(pkt, data);
  }
};

// The header added by the first pass must not be valid in the second pass.
TEST_F(PSA_ResubmitHeadersTest, AddedHeaderIsInvalid) {
  check_unchanged(std::string("\x00\x11\x22\x33\x44\x55"   // dst_addr
                              "\x00\x66\x77\x88\x99\xaa"   // src_addr
                              "\x08\x00"                   // ether_type
                              "\x01\x02\x03\x04", 18));    // payload
}

// Both passes extract two tags into a header stack of size 2.
TEST_F(PSA_ResubmitHeadersTest, HeaderStackIsEmpty) {
  check_unchanged(std::string("\x00\x11\x22\x33\x44\x55"   // dst_addr
                              "\x00\x66\x77\x88\x99\xaa"   // src_addr
                              "\xf0\xf0"                   // ether_type
                              "\x00\x01\x00\x02", 18));    // tags
}
