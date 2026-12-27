// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <gtest/gtest.h>

#include <bm/bm_sim/transport.h>

#include <filesystem>
#include <string>

#include "psa_switch.h"

namespace fs = std::filesystem;

// In PSA, a hit only updates the direct counter if the action calls count().
// The JSON file is shared with the tests of bm_sim; they cover the other cases.
TEST(PSA_DirectCounter, NoCountOnHit) {
  bm::psa::PsaSwitch sw;
  const fs::path json_path =
      fs::path(BMSIM_TESTDATADIR) / "direct_counter.json";
  ASSERT_EQ(0, sw.init_objects(json_path.string(), 0,
                               bm::TransportIface::make_dummy()));

  auto pkt = sw.new_packet_ptr(0, 0, 128, bm::PacketBuffer(256));
  auto &f = pkt->get_phv()->get_field("meta.f");
  for (int i = 0; i < 3; i++) {
    bm::entry_handle_t handle;
    const std::string key({'\0', static_cast<char>(i)});
    ASSERT_EQ(bm::MatchErrorCode::SUCCESS,
              sw.mt_add_entry(
                  0, "t",
                  {bm::MatchKeyParam(bm::MatchKeyParam::Type::EXACT, key)},
                  "count_" + std::to_string(i), bm::ActionData(), &handle));
    f.set(i);
    sw.get_pipeline("ingress")->apply(pkt.get());
    uint64_t bytes, packets;
    ASSERT_EQ(bm::MatchErrorCode::SUCCESS,
              sw.mt_read_counters(0, "t", handle, &bytes, &packets));
    EXPECT_EQ(static_cast<uint64_t>(i), packets);
  }
}
