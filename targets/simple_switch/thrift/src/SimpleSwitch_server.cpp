// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <bm/config.h>
#include <bm/SimpleSwitch.h>

#include <thrift/protocol/TBinaryProtocol.h>
#include <thrift/server/TSimpleServer.h>
#include <thrift/transport/TServerSocket.h>
#include <thrift/transport/TBufferTransports.h>

namespace thrift_provider = apache::thrift;

#include <bm/bm_sim/switch.h>
#include <bm/bm_sim/logger.h>
#include <bm/thrift/stdcxx.h>

#include "simple_switch.h"

namespace sswitch_runtime {

class SimpleSwitchHandler : virtual public SimpleSwitchIf {
 public:
  explicit SimpleSwitchHandler(SimpleSwitch *sw)
    : switch_(sw) { }

  int32_t mirroring_mapping_add(const int32_t mirror_id,
                                const int32_t egress_port) {
    bm::Logger::get()->trace("mirroring_mapping_add [DEPRECATED]");
    SimpleSwitch::MirroringSessionConfig config = {};  // value-initialization
    config.egress_port = egress_port;
    config.egress_port_valid = true;
    return switch_->mirroring_add_session(mirror_id, config);
  }

  int32_t mirroring_mapping_delete(const int32_t mirror_id) {
    bm::Logger::get()->trace("mirroring_mapping_delete [DEPRECATED]");
    return switch_->mirroring_delete_session(mirror_id);
  }

  int32_t mirroring_mapping_get_egress_port(const int32_t mirror_id) {
    bm::Logger::get()->trace("mirroring_mapping_get_egress_port [DEPRECATED]");
    SimpleSwitch::MirroringSessionConfig config;
    if (switch_->mirroring_get_session(mirror_id, &config) &&
        config.egress_port_valid) {
      return config.egress_port;
    }
    return -1;
  }

  void mirroring_session_add(const int32_t mirror_id,
                             const MirroringSessionConfig &config) {
    bm::Logger::get()->trace("mirroring_sesssion_add");
    SimpleSwitch::MirroringSessionConfig config_ = {};  // value-initialization
    if (config.__isset.port) {
      config_.egress_port = config.port;
      config_.egress_port_valid = true;
    }
    if (config.__isset.mgid) {
      config_.mgid = config.mgid;
      config_.mgid_valid = true;
    }
    switch_->mirroring_add_session(mirror_id, config_);
  }

  void mirroring_session_delete(const int32_t mirror_id) {
    bm::Logger::get()->trace("mirroring_session_delete");
    auto session_found = switch_->mirroring_delete_session(mirror_id);
    if (!session_found) {
      InvalidMirroringOperation e;
      e.code = MirroringOperationErrorCode::SESSION_NOT_FOUND;
      throw e;
    }
  }

  void mirroring_session_get(MirroringSessionConfig& _return,
                             const int32_t mirror_id) {
    bm::Logger::get()->trace("mirroring_session_get");
    SimpleSwitch::MirroringSessionConfig config;
    if (switch_->mirroring_get_session(mirror_id, &config)) {
     if (config.egress_port_valid) _return.__set_port(config.egress_port);
     if (config.mgid_valid) _return.__set_mgid(config.mgid);
    } else {
      InvalidMirroringOperation e;
      e.code = MirroringOperationErrorCode::SESSION_NOT_FOUND;
      throw e;
    }
  }

  int32_t set_egress_priority_queue_depth(const int32_t port_num,
                                          const int32_t priority,
                                          const int32_t depth_pkts) {
    bm::Logger::get()->trace("set_egress_priority_queue_depth");
    if (port_num < 0 || priority < 0 || depth_pkts < 0) {
      bm::Logger::get()->error(
          "Invalid negative argument for set_egress_priority_queue_depth");
      return -1;
    }
    return switch_->set_egress_priority_queue_depth(
        static_cast<size_t>(port_num), static_cast<size_t>(priority),
        static_cast<uint32_t>(depth_pkts));
  }

  int32_t set_egress_queue_depth(const int32_t port_num,
                                 const int32_t depth_pkts) {
    bm::Logger::get()->trace("set_egress_queue_depth");
    if (port_num < 0 || depth_pkts < 0) {
      bm::Logger::get()->error(
          "Invalid negative argument for set_egress_queue_depth");
      return -1;
    }
    return switch_->set_egress_queue_depth(static_cast<size_t>(port_num),
                                           static_cast<uint32_t>(depth_pkts));
  }

  int32_t set_all_egress_queue_depths(const int32_t depth_pkts) {
    bm::Logger::get()->trace("set_all_egress_queue_depths");
    if (depth_pkts < 0) {
      bm::Logger::get()->error(
          "Invalid negative argument for set_all_egress_queue_depths");
      return -1;
    }
    return switch_->set_all_egress_queue_depths(
        static_cast<uint32_t>(depth_pkts));
  }

  int32_t set_egress_priority_queue_rate(const int32_t port_num,
                                         const int32_t priority,
                                         const int64_t rate_pps) {
    bm::Logger::get()->trace("set_egress_priority_queue_rate");
    if (port_num < 0 || priority < 0 || rate_pps < 0) {
      bm::Logger::get()->error(
          "Invalid negative argument for set_egress_priority_queue_rate");
      return -1;
    }
    return switch_->set_egress_priority_queue_rate(
        static_cast<size_t>(port_num), static_cast<size_t>(priority),
        static_cast<uint64_t>(rate_pps));
  }

  int32_t set_egress_queue_rate(const int32_t port_num,
                                const int64_t rate_pps) {
    bm::Logger::get()->trace("set_egress_queue_rate");
    if (port_num < 0 || rate_pps < 0) {
      bm::Logger::get()->error(
          "Invalid negative argument for set_egress_queue_rate");
      return -1;
    }
    return switch_->set_egress_queue_rate(static_cast<size_t>(port_num),
                                          static_cast<uint64_t>(rate_pps));
  }

  int32_t set_all_egress_queue_rates(const int64_t rate_pps) {
    bm::Logger::get()->trace("set_all_egress_queue_rates");
    if (rate_pps < 0) {
      bm::Logger::get()->error(
          "Invalid negative argument for set_all_egress_queue_rates");
      return -1;
    }
    return switch_->set_all_egress_queue_rates(static_cast<uint64_t>(rate_pps));
  }

  int32_t set_egress_port_rate(const int32_t port_num,
                               const int64_t rate_bps) {
    bm::Logger::get()->trace("set_egress_port_rate");
    if (port_num < 0 || rate_bps < 0) {
      bm::Logger::get()->error(
          "Invalid negative argument for set_egress_port_rate");
      return -1;
    }
    return switch_->set_egress_port_rate(static_cast<size_t>(port_num),
                                         static_cast<uint64_t>(rate_bps));
  }

  int32_t set_all_egress_port_rates(const int64_t rate_bps) {
    bm::Logger::get()->trace("set_all_egress_port_rates");
    if (rate_bps < 0) {
      bm::Logger::get()->error(
          "Invalid negative argument for set_all_egress_port_rates");
      return -1;
    }
    return switch_->set_all_egress_port_rates(static_cast<uint64_t>(rate_bps));
  }

  int64_t get_time_elapsed_us() {
    bm::Logger::get()->trace("get_time_elapsed_us");
    // cast from unsigned to signed
    return static_cast<int64_t>(switch_->get_time_elapsed_us());
  }

  int64_t get_time_since_epoch_us() {
    bm::Logger::get()->trace("get_time_since_epoch_us");
    // cast from unsigned to signed
    return static_cast<int64_t>(switch_->get_time_since_epoch_us());
  }

 private:
  SimpleSwitch *switch_;
};

stdcxx::shared_ptr<SimpleSwitchIf> get_handler(SimpleSwitch *sw) {
  return stdcxx::shared_ptr<SimpleSwitchHandler>(new SimpleSwitchHandler(sw));
}

}  // namespace sswitch_runtime
