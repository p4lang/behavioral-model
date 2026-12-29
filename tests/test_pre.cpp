// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Srikrishna Gopu (krishna@barefootnetworks.com)
 *
 */

#include <gtest/gtest.h>

#include <bm/bm_sim/simple_pre.h>
#include <bm/bm_sim/simple_pre_lag.h>

#include <bitset>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using namespace bm;

TEST(McSimplePre, Replicate) {
  McSimplePre pre;
  McSimplePre::mgrp_t mgid = 0x400;
  McSimplePre::mgrp_hdl_t mgrp_hdl;
  std::vector<McSimplePre::l1_hdl_t> l1_hdl_list;
  McSimplePre::rid_t rid_list[] = {0x200, 0x211, 0x221};
  std::vector<std::vector<McSimplePre::egress_port_t>> port_list1(
      {{1, 4}, {5, 6}, {2, 7, 8, 9}});
  std::vector<std::vector<McSimplePre::egress_port_t>> port_list2(
      {{1, 4}, {5, 6}, {2, 9}});
  McSimplePre::McReturnCode rc;
  McSimplePre::McIn ingress_info;
  std::vector<McSimplePre::McOut> egress_info;
  unsigned int count = 0;
  constexpr size_t kNumNodes = 3;

  rc = pre.mc_mgrp_create(mgid, &mgrp_hdl);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

  McSimplePre::PortMap port_maps[kNumNodes];
  for (unsigned int i = 0; i < kNumNodes; i++) {
    McSimplePre::l1_hdl_t l1_hdl;
    McSimplePre::PortMap &port_map = port_maps[i];
    for (unsigned int j = 0; j < port_list1[i].size(); j++) {
      port_map[port_list1[i][j]] = 1;
    }
    rc = pre.mc_node_create(rid_list[i], port_map, &l1_hdl);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
    l1_hdl_list.push_back(l1_hdl);
    rc = pre.mc_node_associate(mgrp_hdl, l1_hdl);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
  }

  ingress_info.mgid = mgid;
/*
 *             ---------------
 *             | mgid = 0x400|
 *             ---------------
 *                    |
 *                    V
 *             ---------------    ---------------    ---------------
 *             | rid = 0x200 | -> | rid = 0x211 | -> | rid = 0x221 |
 *             ---------------    ---------------    ---------------
 *                    |                  |                  |
 *                    V                  V                  V
 * ----------   ---------------   ---------------     ---------------
 * port_map |   | 1, 4        |   | 5, 6        |     | 2, 7, 8, 9  |
 * ----------   ---------------   ---------------     ---------------
 */

  egress_info = pre.replicate(ingress_info);
  count = 0;
  for (unsigned int i = 0; i < kNumNodes; i++) {
    for (unsigned int j = 0; j < port_list1[i].size(); j++) {
      ASSERT_EQ(egress_info[count].rid, rid_list[i]);
      ASSERT_EQ(egress_info[count].egress_port, port_list1[i][j]);
      count++;
    }
  }
  // number of replicated copies = 8
  ASSERT_EQ(egress_info.size(), count);

  // remove ports 7 and 8 from 3rd node port_map
  McSimplePre::PortMap &port_map_2 = port_maps[2];
  port_map_2[7] = 0;
  port_map_2[8] = 0;
  rc = pre.mc_node_update(l1_hdl_list[2], port_map_2);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);
  ingress_info.mgid = mgid;

/*
 * Multicast tree view
 *
 *             ---------------
 *             | mgid = 0x400|
 *             ---------------
 *                    |
 *                    V
 *             ---------------    ---------------    ---------------
 *             | rid = 0x200 | -> | rid = 0x211 | -> | rid = 0x221 |
 *             ---------------    ---------------    ---------------
 *                    |                  |                  |
 *                    V                  V                  V
 * ----------   ---------------   ---------------     ---------------
 * port_map |   | 1, 4        |   | 5, 6        |     | 2, 9        |
 * ----------   ---------------   ---------------     ---------------
 */
  egress_info = pre.replicate(ingress_info);
  count = 0;
  for (unsigned int i = 0; i < kNumNodes; i++) {
    for (unsigned int j = 0; j < port_list2[i].size(); j++) {
      ASSERT_EQ(egress_info[count].rid, rid_list[i]);
      ASSERT_EQ(egress_info[count].egress_port, port_list2[i][j]);
      count++;
    }
  }
  // number of replicated copies = 6
  ASSERT_EQ(egress_info.size(), count);

  // cleanup
  for (unsigned int i = 0; i < l1_hdl_list.size(); i++) {
    rc = pre.mc_node_dissociate(mgrp_hdl, l1_hdl_list[i]);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
    rc = pre.mc_node_destroy(l1_hdl_list[i]);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
  }
  rc = pre.mc_mgrp_destroy(mgrp_hdl);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);
}

TEST(McSimplePre, DestroyWithoutDissociate) {
  McSimplePre pre;
  McSimplePre::mgrp_t mgid = 0x400;
  McSimplePre::mgrp_hdl_t mgrp_hdl;
  McSimplePre::l1_hdl_t l1_hdl;
  McSimplePre::rid_t rid = 0x200;
  McSimplePre::egress_port_t port = 9;
  McSimplePre::PortMap port_map;
  port_map[port] = 1;
  McSimplePre::McIn ingress_info = {mgid};

  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_mgrp_create(mgid, &mgrp_hdl));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_create(rid, port_map, &l1_hdl));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_associate(mgid, l1_hdl));

  const auto egress_info_1 = pre.replicate(ingress_info);
  EXPECT_EQ(1u, egress_info_1.size());
  EXPECT_EQ(rid, egress_info_1.at(0).rid);
  EXPECT_EQ(port, egress_info_1.at(0).egress_port);

  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_destroy(l1_hdl));
  const auto egress_info_2 = pre.replicate(ingress_info);
  EXPECT_TRUE(egress_info_2.empty());
}

TEST(McSimplePre, DestroyGroupWithoutDissociate) {
  McSimplePre pre;
  McSimplePre::mgrp_t mgid = 0x400;
  McSimplePre::mgrp_hdl_t mgrp_hdl;
  McSimplePre::l1_hdl_t l1_hdl;
  McSimplePre::rid_t rid = 0x200;
  McSimplePre::egress_port_t port = 9;
  McSimplePre::PortMap port_map;
  port_map[port] = 1;
  McSimplePre::McIn ingress_info = {mgid};

  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_mgrp_create(mgid, &mgrp_hdl));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_create(rid, port_map, &l1_hdl));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_associate(mgrp_hdl, l1_hdl));

  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_mgrp_destroy(mgrp_hdl));
  EXPECT_TRUE(pre.replicate(ingress_info).empty());

  // The node must be dissociated when the group is destroyed.
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_destroy(l1_hdl));
}

TEST(McSimplePreLAG, Replicate) {
  McSimplePreLAG pre;
  McSimplePre::mgrp_t mgid = 0x400;
  McSimplePre::mgrp_hdl_t mgrp_hdl;
  std::vector<McSimplePre::l1_hdl_t> l1_hdl_list;
  McSimplePre::rid_t rid_list[] = {0x200, 0x211, 0x221};
  std::vector<std::vector<McSimplePre::egress_port_t>> port_list1(
      {{1, 4}, {5, 6}, {2, 7, 8, 9}});
  std::vector<std::vector<McSimplePre::egress_port_t>> port_list2(
      {{1, 4}, {5, 6}, {2, 9}});
  std::vector<std::vector<McSimplePre::egress_port_t>> lag_port_list1(
      {{10, 12, 20, 21}, {11, 14, 16, 24}, {34, 38, 41, 42}});
  std::vector<std::vector<McSimplePre::egress_port_t>> lag_port_list2(
      {{10, 12}, {11, 16}});
  std::vector<McSimplePreLAG::lag_id_t> lag_id_slist1 = {2, 22, 24};
  std::vector<McSimplePreLAG::lag_id_t> lag_id_slist2 = {2, 22};
  std::vector<std::vector<McSimplePreLAG::lag_id_t>> lag_id_list1(
      {{2, 22}, {24}});
  std::vector<std::vector<McSimplePreLAG::lag_id_t>> lag_id_list2({{2, 22}});
  McSimplePre::McReturnCode rc;
  McSimplePre::McIn ingress_info;
  std::vector<McSimplePre::McOut> egress_info;
  unsigned int count = 0;
  unsigned int member_count = 0;
  constexpr unsigned int kNumNodes = 3;

  rc = pre.mc_mgrp_create(mgid, &mgrp_hdl);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

  // Update lag membership
  for (unsigned int i = 0; i < lag_id_slist1.size(); i++) {
    McSimplePre::PortMap lag_port_map;
    for (unsigned int j = 0; j < lag_port_list1[i].size(); j++) {
      lag_port_map[lag_port_list1[i][j]] = 1;
    }
    rc = pre.mc_set_lag_membership(lag_id_slist1[i], lag_port_map);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
  }

  McSimplePre::PortMap port_maps[kNumNodes];
  McSimplePre::LagMap lag_maps[kNumNodes];
  for (unsigned int i = 0; i < 3; i++) {
    McSimplePre::l1_hdl_t l1_hdl;
    McSimplePre::PortMap &port_map = port_maps[i];
    for (unsigned int j = 0; j < port_list1[i].size(); j++) {
      port_map[port_list1[i][j]] = 1;
    }

    if (i < lag_id_list1.size()) {
      McSimplePre::LagMap &lag_map = lag_maps[i];
      for (unsigned int j = 0; j < lag_id_list1[i].size(); j++) {
        lag_map[lag_id_list1[i][j]] = 1;
      }
    }

    rc = pre.mc_node_create(rid_list[i], port_maps[i], lag_maps[i], &l1_hdl);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
    l1_hdl_list.push_back(l1_hdl);
    rc = pre.mc_node_associate(mgrp_hdl, l1_hdl);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
  }

/*
 * Multicast tree view
 *
 *             ---------------
 *             | mgid = 0x400|
 *             ---------------
 *                    |
 *                    V
 *             ---------------    ---------------    ---------------
 *             | rid = 0x200 | -> | rid = 0x211 | -> | rid = 0x221 |
 *             ---------------    ---------------    ---------------
 *                    |                  |                  |
 *                    V                  V                  V
 *-----------   ---------------   ---------------    ---------------
 * port_map |   | 1, 4        |   | 5, 6        |    | 2, 7, 8, 9  |
 *-----------   ---------------   ---------------    ---------------
 * lag_map  |   | 2, 22       |   | 24          |    |             |
 *-----------   ---------------   ---------------    ---------------
 *
 * Lag table
 *
 *-----------   ---------------   ---------------    ---------------
 * lag_index|   | 2           |   | 22          |    | 24          |
 *-----------   ---------------   ---------------    ---------------
 *                     |                 |                  |
 *                     V                 V                  V
 *-----------   ----------------  ----------------   ----------------
 * port_map |   |10, 12, 20, 21|  |11, 14, 16, 24|   |34, 38, 41, 42|
 *-----------   ----------------  ----------------   ----------------
 */
  ingress_info.mgid = mgid;
  egress_info = pre.replicate(ingress_info);

  count = 0;
  member_count = 0;
  for (unsigned int i = 0; i < 3; i++) {
    for (unsigned int j = 0; j < port_list1[i].size(); j++) {
      ASSERT_EQ(egress_info[count].rid, rid_list[i]);
      ASSERT_EQ(egress_info[count].egress_port, port_list1[i][j]);
      count++;
    }
    if (i < lag_id_list1.size()) {
      for (unsigned int j = 0; j < lag_id_list1[i].size(); j++) {
        ASSERT_EQ(egress_info[count].rid, rid_list[i]);
        ASSERT_NE(std::find(lag_port_list1[member_count].begin(),
                          lag_port_list1[member_count].end(),
                          egress_info[count].egress_port),
                  lag_port_list1[member_count].end());
        count++;
        member_count++;
      }
    }
  }
  ASSERT_EQ(egress_info.size(), count);

  // update lag membership
  for (unsigned int i = 0; i < lag_id_slist2.size(); i++) {
    McSimplePre::PortMap lag_port_map;
    for (unsigned int j = 0; j < lag_port_list2[i].size(); j++) {
      lag_port_map[lag_port_list2[i][j]] = 1;
    }
    rc = pre.mc_set_lag_membership(lag_id_slist2[i], lag_port_map);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
  }

  // remove ports 7 and 8 from 3rd node port_map
  McSimplePre::PortMap &port_map_2 = port_maps[2];
  port_map_2[7] = 0;
  port_map_2[8] = 0;
  rc = pre.mc_node_update(l1_hdl_list[2], port_maps[2], lag_maps[2]);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

  McSimplePre::LagMap &lag_map_1 = lag_maps[1];
  lag_map_1[24] = 0;
  rc = pre.mc_node_update(l1_hdl_list[1], port_maps[1], lag_maps[1]);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

/*
 * Multicast tree view
 *
 *             ---------------
 *             | mgid = 0x400|
 *             ---------------
 *                    |
 *                    V
 *             ---------------    ---------------    ---------------
 *             | rid = 0x200 | -> | rid = 0x211 | -> | rid = 0x221 |
 *             ---------------    ---------------    ---------------
 *                    |                  |                  |
 *                    V                  V                  V
 *-----------   ---------------   ---------------    ---------------
 * port_map |   | 1, 4        |   | 5, 6        |    | 2, 9        |
 *-----------   ---------------   ---------------    ---------------
 * lag_map  |   | 2, 22       |   |             |    |             |
 *-----------   ---------------   ---------------    ---------------
 *
 * Lag table
 *-----------   ---------------   ---------------
 * lag_index|   | 2           |   | 22          |
 *-----------   ---------------   ---------------
 *                     |                 |
 *                     V                 V
 *-----------   ----------------  ----------------
 * port_map |   |10, 12, 20, 21|  |11, 14, 16, 24|
 *-----------   ----------------  ----------------
 */
  ingress_info.mgid = mgid;
  egress_info = pre.replicate(ingress_info);

  count = 0;
  member_count = 0;
  for (unsigned int i = 0; i < 3; i++) {
    for (unsigned int j = 0; j < port_list2[i].size(); j++) {
      ASSERT_EQ(egress_info[count].rid, rid_list[i]);
      ASSERT_EQ(egress_info[count].egress_port, port_list2[i][j]);
      count++;
    }
    if (i < lag_id_list2.size()) {
      for (unsigned int j = 0; j < lag_id_list2[i].size(); j++) {
        ASSERT_EQ(egress_info[count].rid, rid_list[i]);
        ASSERT_NE(std::find(lag_port_list2[member_count].begin(),
                          lag_port_list2[member_count].end(),
                          egress_info[count].egress_port),
                  lag_port_list2[member_count].end());
        count++;
        member_count++;
      }
    }
  }
  ASSERT_EQ(egress_info.size(), count);

  // cleanup
  for (unsigned int i = 0; i < l1_hdl_list.size(); i++) {
    rc = pre.mc_node_dissociate(mgrp_hdl, l1_hdl_list[i]);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
    rc = pre.mc_node_destroy(l1_hdl_list[i]);
    ASSERT_EQ(rc, McSimplePre::SUCCESS);
  }
  rc = pre.mc_mgrp_destroy(mgrp_hdl);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);
}

TEST(McSimplePreLAG, ResetState) {
  McSimplePreLAG pre;
  McSimplePreLAG::mgrp_hdl_t mgrp;
  McSimplePreLAG::l1_hdl_t l1h;
  ASSERT_EQ(McSimplePre::SUCCESS, pre.mc_mgrp_create(1, &mgrp));
  McSimplePreLAG::PortMap port_map;
  port_map[1] = 1;
  ASSERT_EQ(McSimplePre::SUCCESS, pre.mc_node_create(0, port_map, {}, &l1h));
  ASSERT_EQ(McSimplePre::SUCCESS, pre.mc_node_associate(mgrp, l1h));
  McSimplePreLAG::LagMap lag_map;
  lag_map[2] = 1;
  ASSERT_EQ(McSimplePre::SUCCESS, pre.mc_node_create(0, {}, lag_map, &l1h));
  ASSERT_EQ(McSimplePre::SUCCESS, pre.mc_node_associate(mgrp, l1h));
  ASSERT_EQ(McSimplePre::SUCCESS, pre.mc_set_lag_membership(2, port_map));

  auto mc_out_1 = pre.replicate({1});
  ASSERT_EQ(2u, mc_out_1.size());

  // probably not the best test for reset
  pre.reset_state();
  auto mc_out_2 = pre.replicate({1});
  ASSERT_EQ(0u, mc_out_2.size());

  ASSERT_EQ(McSimplePre::SUCCESS, pre.mc_mgrp_create(1, &mgrp));
  auto mc_out_3 = pre.replicate({1});
  ASSERT_EQ(0u, mc_out_3.size());
}

TEST(McSimplePreLAG, LAGMembershipNotSet) {
  McSimplePreLAG pre;
  McSimplePreLAG::mgrp_t mgid = 0x400;
  McSimplePreLAG::mgrp_hdl_t mgrp;
  McSimplePreLAG::l1_hdl_t l1h;
  McSimplePreLAG::rid_t rid = 0x200;
  McSimplePreLAG::LagMap lag_map;
  McSimplePreLAG::lag_id_t lag_id = 2;
  lag_map[lag_id] = 1;

  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_mgrp_create(mgid, &mgrp));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_create(rid, {}, lag_map, &l1h));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_associate(mgrp, l1h));

  McSimplePre::McIn ingress_info{mgid};
  auto egress_info = pre.replicate(ingress_info);
  ASSERT_EQ(0u, egress_info.size());
}

TEST(McSimplePreLAG, LAGEmptyMembership) {
  McSimplePreLAG pre;
  McSimplePreLAG::mgrp_t mgid = 0x400;
  McSimplePreLAG::mgrp_hdl_t mgrp;
  McSimplePreLAG::l1_hdl_t l1h;
  McSimplePreLAG::rid_t rid = 0x200;
  McSimplePreLAG::LagMap lag_map;
  McSimplePreLAG::lag_id_t lag_id = 2;
  lag_map[lag_id] = 1;

  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_mgrp_create(mgid, &mgrp));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_create(rid, {}, lag_map, &l1h));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_associate(mgrp, l1h));
  // empty port map for this lag index
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_set_lag_membership(lag_id, {}));

  McSimplePre::McIn ingress_info{mgid};
  auto egress_info = pre.replicate(ingress_info);
  ASSERT_EQ(0u, egress_info.size());
}

TEST(McSimplePreLAG, LAGHashSelectsMember) {
  McSimplePreLAG pre;
  McSimplePreLAG::mgrp_t mgid = 0x400;
  McSimplePreLAG::mgrp_hdl_t mgrp;
  McSimplePreLAG::l1_hdl_t l1h;
  McSimplePreLAG::rid_t rid = 0x200;
  McSimplePreLAG::LagMap lag_map;
  McSimplePreLAG::lag_id_t lag_id = 2;
  lag_map[lag_id] = 1;

  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_mgrp_create(mgid, &mgrp));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_create(rid, {}, lag_map, &l1h));
  EXPECT_EQ(McSimplePre::SUCCESS, pre.mc_node_associate(mgrp, l1h));

  McSimplePreLAG::PortMap lag_port_map;
  const std::vector<unsigned int> members = {3, 7, 11};
  for (auto port : members) lag_port_map[port] = 1;
  EXPECT_EQ(McSimplePre::SUCCESS,
            pre.mc_set_lag_membership(lag_id, lag_port_map));

  // Same hash should always select the same member.
  for (int i = 0; i < 3; i++) {
    McSimplePre::McIn ingress_info{mgid, 0x1234};
    auto egress_info = pre.replicate(ingress_info);
    ASSERT_EQ(1u, egress_info.size());
    ASSERT_EQ(members[0x1234 % members.size()], egress_info[0].egress_port);
  }

  // Different hashes should reach all members.
  std::set<McSimplePre::egress_port_t> selected_ports;
  for (uint64_t hash = 0; hash < members.size(); hash++) {
    McSimplePre::McIn ingress_info{mgid, hash};
    auto egress_info = pre.replicate(ingress_info);
    ASSERT_EQ(1u, egress_info.size());
    selected_ports.insert(egress_info[0].egress_port);
  }
  ASSERT_EQ(members.size(), selected_ports.size());
}

TEST(McSimplePre, ConfigurableLimits) {
  // Create a PRE with very small limits
  McSimplePre pre(2 /* mgid_table_size */,
                  2 /* l1_max_entries */,
                  2 /* l2_max_entries */);

  McSimplePre::mgrp_hdl_t mgrp_hdl1, mgrp_hdl2, mgrp_hdl3;
  McSimplePre::McReturnCode rc;

  // Create 2 groups - should succeed (limit is 2)
  rc = pre.mc_mgrp_create(1, &mgrp_hdl1);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);
  rc = pre.mc_mgrp_create(2, &mgrp_hdl2);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

  // 3rd group should fail with TABLE_FULL
  rc = pre.mc_mgrp_create(3, &mgrp_hdl3);
  ASSERT_EQ(rc, McSimplePre::TABLE_FULL);

  // Create 2 nodes - should succeed (l1 limit is 2)
  McSimplePre::l1_hdl_t l1_hdl1, l1_hdl2, l1_hdl3;
  McSimplePre::PortMap port_map;
  port_map[1] = 1;

  rc = pre.mc_node_create(0x100, port_map, &l1_hdl1);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);
  rc = pre.mc_node_create(0x101, port_map, &l1_hdl2);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

  // 3rd node should fail with TABLE_FULL
  rc = pre.mc_node_create(0x102, port_map, &l1_hdl3);
  ASSERT_EQ(rc, McSimplePre::TABLE_FULL);
}

TEST(McSimplePre, DefaultLimits) {
  // Default constructor should use the original hardcoded values
  McSimplePre pre;

  McSimplePre::McReturnCode rc;
  McSimplePre::mgrp_hdl_t mgrp_hdl;

  // Should be able to create at least one group (limit is 4096 by default)
  rc = pre.mc_mgrp_create(1, &mgrp_hdl);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

  // Clean up
  rc = pre.mc_mgrp_destroy(mgrp_hdl);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);
}

TEST(McSimplePreLAG, ConfigurableLimits) {
  // Create a PRE LAG with small limits
  McSimplePreLAG pre(2 /* mgid_table_size */,
                     2 /* l1_max_entries */,
                     2 /* l2_max_entries */);

  McSimplePre::mgrp_hdl_t mgrp_hdl1, mgrp_hdl2, mgrp_hdl3;
  McSimplePre::McReturnCode rc;

  // Create 2 groups - should succeed
  rc = pre.mc_mgrp_create(1, &mgrp_hdl1);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);
  rc = pre.mc_mgrp_create(2, &mgrp_hdl2);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

  // 3rd group should fail with TABLE_FULL
  rc = pre.mc_mgrp_create(3, &mgrp_hdl3);
  ASSERT_EQ(rc, McSimplePre::TABLE_FULL);

  // Create 2 nodes with LAG - should succeed
  McSimplePreLAG::l1_hdl_t l1_hdl1, l1_hdl2, l1_hdl3;
  McSimplePreLAG::LagMap lag_map;
  lag_map[1] = 1;

  rc = pre.mc_node_create(0x100, {}, lag_map, &l1_hdl1);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);
  rc = pre.mc_node_create(0x101, {}, lag_map, &l1_hdl2);
  ASSERT_EQ(rc, McSimplePre::SUCCESS);

  // 3rd node should fail with TABLE_FULL
  rc = pre.mc_node_create(0x102, {}, lag_map, &l1_hdl3);
  ASSERT_EQ(rc, McSimplePre::TABLE_FULL);
}

// Port maps arrive from the control plane as strings, highest port first.
TEST(McSimplePre, PortMapFromString) {
  const size_t size = McSimplePre::PORT_MAP_SIZE;

  // ports 1 and 5
  const McSimplePre::PortMap port_map(std::string("100010"));
  for (size_t port = 0; port < size; port++)
    EXPECT_EQ(port == 1 || port == 5, port_map[port]) << "port " << port;

  // leading zeros beyond the size of the map are accepted
  const McSimplePre::PortMap padded(std::string(100, '0') +
                                    std::string(size - 6, '0') + "100010");
  for (size_t port = 0; port < size; port++)
    EXPECT_EQ(port == 1 || port == 5, padded[port]) << "port " << port;

  // the highest port that fits
  const McSimplePre::PortMap highest("1" + std::string(size - 1, '0'));
  EXPECT_TRUE(highest[size - 1]);

  // the first port that does not fit is rejected
  EXPECT_THROW(McSimplePre::PortMap{"1" + std::string(size, '0')},
               std::out_of_range);

  // ports 1 and size + 88 together: rejected, instead of shifting port 1 off
  // the map and setting port size - 1
  std::string too_large(size + 89, '0');
  too_large.front() = '1';
  too_large[too_large.size() - 2] = '1';
  EXPECT_THROW(McSimplePre::PortMap{too_large}, std::out_of_range);

  // characters other than 0 and 1 are still rejected
  EXPECT_THROW(McSimplePre::PortMap{"x" + std::string(size, '0')},
               std::invalid_argument);
}
