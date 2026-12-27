/*
 * SPDX-FileCopyrightText: 2026 The P4 Language Consortium
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef TEST_UTILS_PACKET_COLLECTOR_H_
#define TEST_UTILS_PACKET_COLLECTOR_H_

#include <bm/bm_sim/packet.h>

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <queue>
#include <string>
#include <utility>

// Collects the packets transmitted by a target; call push() from its transmit
// function.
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

#endif  // TEST_UTILS_PACKET_COLLECTOR_H_
