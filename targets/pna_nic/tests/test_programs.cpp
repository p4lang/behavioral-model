// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

// Loads small programs compiled with p4c-bm2-pna (sources in testdata/) into
// pna_nic and checks how they process packets.

#include <gtest/gtest.h>

#include <bm/bm_sim/transport.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <queue>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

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
  auto op_wide = [](char write, const std::string &index,
                    const std::string &value) {
    return ethernet('\x00') + std::string(1, write) + index + value;
  };
  auto op = [&op_wide](char write, char index, const std::string &value) {
    return op_wide(write, std::string(8, '\x00') + index, value);
  };
  // 2^32 and 2^64 + 1: their low bits are the valid indexes 0 and 1
  const std::string wide0("\x00\x00\x00\x00\x01\x00\x00\x00\x00", 9);
  const std::string wide1("\x01\x00\x00\x00\x00\x00\x00\x00\x01", 9);
  const std::string v1("\x11\x22\x33\x44", 4);
  const std::string v2("\xaa\xaa\xaa\xaa", 4);
  const std::string v3("\xde\xad\xbe\xef", 4);
  const std::string zero(4, '\x00');
  const std::pair<std::string, std::string> steps[] = {
    {op(1, 2, v1), op(1, 2, v1)},    // regs[2] = v1
    {op(0, 2, zero), op(0, 2, v1)},  // read regs[2]
    {op(1, 9, v2), op(1, 9, v2)},    // write out of bounds: no effect
    {op(0, 9, v3), op(0, 9, v3)},    // read out of bounds: value unchanged
    {op_wide(1, wide0, v2), op_wide(1, wide0, v2)},
    {op_wide(1, wide1, v2), op_wide(1, wide1, v2)},
    {op_wide(0, wide0, v3), op_wide(0, wide0, v3)},
    {op_wide(0, wide1, v3), op_wide(0, wide1, v3)},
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

// pna-random.p4: writes Random values into the 22 bytes after the Ethernet
// header: 2 bytes from [5, 5], 2 from [0x10, 0x1f], 9 from [2^64, 2^64] and 9
// from [2^64, 0x27fffffffffffffff].
TEST_F(PNA_ProgramTest, Random) {
  ASSERT_NO_FATAL_FAILURE(start("pna-random.json"));
  const std::string pkt = ethernet('\x00') + std::string(22, '\x00');
  const std::string wide_lo = '\x01' + std::string(8, '\x00');
  const std::string wide_hi = "\x02\x7f" + std::string(7, '\xff');
  std::set<int> values;
  std::set<std::string> wide_values;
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
    EXPECT_EQ(wide_lo, data.substr(18, 9));
    // strings of the same length compare like the unsigned numbers
    const std::string wide = data.substr(27, 9);
    EXPECT_LE(wide_lo, wide);
    EXPECT_GE(wide_hi, wide);
    wide_values.insert(wide);
  }
  // 32 draws from 16 values are all the same with a probability of 16^-31
  EXPECT_LT(1u, values.size());
  EXPECT_LT(1u, wide_values.size());
}

// pna-counter-meter.p4: counts and meters each packet at a 72-bit index (high
// byte of the source address, 56 zero bits, low byte of the destination
// address), and writes the meter color into the low byte of the source address
// (RED 0, GREEN 1, YELLOW 2). The Counter and the Meter are extern instances;
// the runtime interface must reach them.
TEST_F(PNA_ProgramTest, CounterAndMeterRuntime) {
  using bm::Counter;
  using bm::Meter;
  ASSERT_NO_FATAL_FAILURE(start("pna-counter-meter.json"));
  const std::string c("MainControlImpl.c");
  const std::string m("MainControlImpl.m");

  // meter 1: a burst of 1 packet and a rate so low that it does not refill
  const std::vector<Meter::rate_config_t> rates = {
      Meter::rate_config_t::make(1e-9, 1),
      Meter::rate_config_t::make(1e-9, 1)};
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_set_rates(0, m, 1, rates));
  std::vector<Meter::rate_config_t> read_rates;
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_get_rates(0, m, 1, &read_rates));
  ASSERT_EQ(2u, read_rates.size());
  EXPECT_EQ(1u, read_rates[0].burst_size);
  EXPECT_EQ(1u, read_rates[1].burst_size);

  // The low 64 bits of 2^64 + 1 are a valid index, but the whole index is out
  // of bounds: the packet is neither counted nor metered. Its color is not
  // specified.
  bm::port_t port;
  std::string data;
  std::string wide_index = ethernet(1);
  wide_index[6] = 1;
  ASSERT_NO_FATAL_FAILURE(send(0, wide_index));
  ASSERT_TRUE(out.pop(&port, &data));

  // 3 packets at index 1: GREEN, then RED; 1 at index 2 (no rates): GREEN
  const char indexes[] = {1, 1, 1, 2};
  const char colors[] = {1, 0, 0, 1};
  for (size_t i = 0; i < sizeof(indexes); i++) {
    ASSERT_NO_FATAL_FAILURE(send(0, ethernet(indexes[i])));
    ASSERT_TRUE(out.pop(&port, &data));
    ASSERT_EQ(14u, data.size());
    EXPECT_EQ(colors[i], data[11]) << "packet " << i;
  }

  bm::MatchTableAbstract::counter_value_t bytes = 0, packets = 0;
  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS,
            nic.read_counters(0, c, 1, &bytes, &packets));
  EXPECT_EQ(3u * 14u, bytes);
  EXPECT_EQ(3u, packets);
  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS,
            nic.read_counters(0, c, 2, &bytes, &packets));
  EXPECT_EQ(14u, bytes);
  EXPECT_EQ(1u, packets);

  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS,
            nic.write_counters(0, c, 1, 100, 10));
  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS,
            nic.read_counters(0, c, 1, &bytes, &packets));
  EXPECT_EQ(100u, bytes);
  EXPECT_EQ(10u, packets);

  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS, nic.reset_counters(0, c));
  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS,
            nic.read_counters(0, c, 1, &bytes, &packets));
  EXPECT_EQ(0u, bytes);
  EXPECT_EQ(0u, packets);

  // meter_array_set_rates() sets the rates of every meter
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_array_set_rates(0, m, rates));
  read_rates.clear();
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_get_rates(0, m, 3, &read_rates));
  EXPECT_EQ(2u, read_rates.size());

  // wrong indexes and names, including a counter used as a meter and back
  EXPECT_EQ(Counter::CounterErrorCode::INVALID_INDEX,
            nic.read_counters(0, c, 4, &bytes, &packets));
  EXPECT_EQ(Counter::CounterErrorCode::INVALID_COUNTER_NAME,
            nic.read_counters(0, "MainControlImpl.x", 0, &bytes, &packets));
  EXPECT_EQ(Counter::CounterErrorCode::INVALID_COUNTER_NAME,
            nic.read_counters(0, m, 0, &bytes, &packets));
  EXPECT_EQ(Meter::MeterErrorCode::INVALID_INDEX,
            nic.meter_set_rates(0, m, 4, rates));
  EXPECT_EQ(Meter::MeterErrorCode::INVALID_METER_NAME,
            nic.meter_set_rates(0, c, 0, rates));
}

// reset_state() resets the Counter and Meter extern instances too.
TEST_F(PNA_ProgramTest, CounterAndMeterResetState) {
  using bm::Counter;
  using bm::Meter;
  ASSERT_NO_FATAL_FAILURE(start("pna-counter-meter.json"));
  const std::string c("MainControlImpl.c");
  const std::string m("MainControlImpl.m");
  const std::vector<Meter::rate_config_t> rates = {
      Meter::rate_config_t::make(1e-9, 1),
      Meter::rate_config_t::make(1e-9, 1)};
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_set_rates(0, m, 1, rates));

  // a packet at index 1 is counted, GREEN, and takes the only tokens
  bm::port_t port;
  std::string data;
  ASSERT_NO_FATAL_FAILURE(send(0, ethernet(1)));
  ASSERT_TRUE(out.pop(&port, &data));
  ASSERT_EQ(14u, data.size());
  EXPECT_EQ(1, data[11]);

  ASSERT_EQ(bm::RuntimeInterface::ErrorCode::SUCCESS, nic.reset_state());

  bm::MatchTableAbstract::counter_value_t bytes = 1, packets = 1;
  ASSERT_EQ(Counter::CounterErrorCode::SUCCESS,
            nic.read_counters(0, c, 1, &bytes, &packets));
  EXPECT_EQ(0u, bytes);
  EXPECT_EQ(0u, packets);
  std::vector<Meter::rate_config_t> read_rates;
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_get_rates(0, m, 1, &read_rates));
  EXPECT_TRUE(read_rates.empty());

  // the meter has no rates any more: GREEN, not RED
  ASSERT_NO_FATAL_FAILURE(send(0, ethernet(1)));
  ASSERT_TRUE(out.pop(&port, &data));
  ASSERT_EQ(14u, data.size());
  EXPECT_EQ(1, data[11]);
}

// meter_reset_rates() removes the rates of one meter and leaves the others.
TEST_F(PNA_ProgramTest, MeterResetRates) {
  using bm::Meter;
  ASSERT_NO_FATAL_FAILURE(start("pna-counter-meter.json"));
  const std::string m("MainControlImpl.m");
  const std::vector<Meter::rate_config_t> rates = {
      Meter::rate_config_t::make(1e-9, 1),
      Meter::rate_config_t::make(1e-9, 1)};

  // sends a packet to the meter at index and returns the color, -1 on error
  auto color = [this](char index) -> int {
    const std::string pkt = ethernet(index);
    bm::port_t port;
    std::string data;
    if (nic.receive(0, pkt.data(), static_cast<int>(pkt.size())) != 0 ||
        !out.pop(&port, &data) || data.size() != pkt.size())
      return -1;
    return data[11];
  };

  // the first packet takes the only token of the meter
  for (char index : {1, 2}) {
    ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
              nic.meter_set_rates(0, m, index, rates));
    EXPECT_EQ(1, color(index));  // GREEN
    EXPECT_EQ(0, color(index));  // RED
  }

  std::vector<Meter::rate_config_t> read_rates;
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_get_rates(0, m, 1, &read_rates));
  EXPECT_EQ(2u, read_rates.size());
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS, nic.meter_reset_rates(0, m, 1));
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_get_rates(0, m, 1, &read_rates));
  EXPECT_TRUE(read_rates.empty());
  EXPECT_EQ(1, color(1));  // no rates: GREEN
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            nic.meter_get_rates(0, m, 2, &read_rates));
  EXPECT_EQ(2u, read_rates.size());
  EXPECT_EQ(0, color(2));  // still RED

  EXPECT_EQ(Meter::MeterErrorCode::INVALID_INDEX,
            nic.meter_reset_rates(0, m, 4));
  EXPECT_EQ(Meter::MeterErrorCode::INVALID_METER_NAME,
            nic.meter_reset_rates(0, "MainControlImpl.c", 0));
}

// The control plane changes the rates of a meter while a packet thread runs it.
// Built with -fsanitize=thread, this test can show a data race on the meter if
// the runtime calls do not hold the lock of the Meter extern instance.
TEST_F(PNA_ProgramTest, UpdateMeterRatesWhileMetering) {
  using bm::Meter;
  ASSERT_NO_FATAL_FAILURE(start("pna-counter-meter.json"));
  const std::string m("MainControlImpl.m");
  const std::vector<Meter::rate_config_t> rates = {
      Meter::rate_config_t::make(1e-9, 1),
      Meter::rate_config_t::make(1e-9, 1)};
  std::atomic<bool> stop{false};
  int errors = 0;  // read after control has ended
  std::thread control([&] {
    const auto success = Meter::MeterErrorCode::SUCCESS;
    do {
      if (nic.meter_set_rates(0, m, 1, rates) != success) errors++;
      if (nic.meter_array_set_rates(0, m, rates) != success) errors++;
      if (nic.meter_reset_rates(0, m, 1) != success) errors++;
    } while (!stop);
  });
  const std::string pkt = ethernet(1);
  size_t received = 0;
  for (int i = 0; i < 200; i++) {
    if (nic.receive(0, pkt.data(), static_cast<int>(pkt.size())) != 0) break;
    bm::port_t port;
    std::string data;
    if (!out.pop(&port, &data)) break;
    received++;
  }
  stop = true;
  control.join();
  EXPECT_EQ(200u, received);
  EXPECT_EQ(0, errors);
}
