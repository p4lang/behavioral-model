/*
 * SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
 * Copyright 2013-present Barefoot Networks, Inc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

namespace cpp sswitch_runtime
namespace py sswitch_runtime

struct MirroringSessionConfig {
  1:optional i32 port;
  2:optional i32 mgid;
}

enum MirroringOperationErrorCode {
  SESSION_NOT_FOUND = 1,
}

exception InvalidMirroringOperation {
  1:MirroringOperationErrorCode code;
}

service SimpleSwitch {

  // deprecated, use the mirroring_session_* RPCs instead
  i32 mirroring_mapping_add(1:i32 mirror_id, 2:i32 egress_port);
  i32 mirroring_mapping_delete(1:i32 mirror_id);
  i32 mirroring_mapping_get_egress_port(1:i32 mirror_id);

  void mirroring_session_add(1:i32 mirror_id, 2:MirroringSessionConfig config)
  throws (1:InvalidMirroringOperation ouch);
  void mirroring_session_delete(1:i32 mirror_id)
  throws (1:InvalidMirroringOperation ouch);
  MirroringSessionConfig mirroring_session_get(1:i32 mirror_id)
  throws (1:InvalidMirroringOperation ouch);

  i32 set_egress_priority_queue_depth(1:i32 port_num, 2:i32 priority, 3:i32 depth_pkts);
  i32 set_egress_queue_depth(1:i32 port_num, 2:i32 depth_pkts);
  i32 set_all_egress_queue_depths(1:i32 depth_pkts);
  i32 set_egress_priority_queue_rate(1:i32 port_num, 2:i32 priority, 3:i64 rate_pps);
  i32 set_egress_queue_rate(1:i32 port_num, 2:i64 rate_pps);
  i32 set_all_egress_queue_rates(1:i64 rate_pps);
  i32 set_egress_port_rate(1:i32 port_num, 2:i64 rate_bps);
  i32 set_all_egress_port_rates(1:i64 rate_bps);

  // these methods are here as an experiment, prefer get_time_elapsed_us() when
  // possible
  i64 get_time_elapsed_us();
  i64 get_time_since_epoch_us();

}
