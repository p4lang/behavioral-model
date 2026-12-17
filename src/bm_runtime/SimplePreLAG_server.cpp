// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <bm/SimplePreLAG.h>

#include <bm/bm_sim/switch.h>
#include <bm/bm_sim/simple_pre_lag.h>
#include <bm/bm_sim/logger.h>
#include <bm/thrift/stdcxx.h>

#include <stdexcept>
#include <string>

namespace bm_runtime { namespace simple_pre_lag {

using namespace bm;

// A port map naming a port that the PRE cannot represent makes the McPre::Set
// constructor throw; report it to the client as an invalid PRE operation.
template <typename T>
T to_set(const std::string &map) {
  try {
    return T(map);
  } catch (const std::out_of_range &) {
    Logger::get()->error("Port map has a port that does not fit in the PRE, "
                         "ports must be less than {}", T().size());
    InvalidMcOperation imo;
    imo.code = McOperationErrorCode::ERROR;
    throw imo;
  }
}

class SimplePreLAGHandler : virtual public SimplePreLAGIf {
public:
  SimplePreLAGHandler(SwitchWContexts *sw) {
    for (cxt_id_t cxt_id = 0; cxt_id < sw->get_nb_cxts(); cxt_id++) {
      auto pre = sw->get_cxt_component<McSimplePreLAG>(cxt_id);
      assert(pre != nullptr);
      pres.push_back(pre);
    }
  }

  BmMcMgrpHandle bm_mc_mgrp_create(const int32_t cxt_id, const BmMcMgrp mgrp) {
    Logger::get()->trace("bm_mc_mgrp_create");
    McSimplePre::mgrp_hdl_t mgrp_hdl;
    McSimplePre::McReturnCode error_code = pres.at(cxt_id)->mc_mgrp_create(
        mgrp, &mgrp_hdl);
    if(error_code != McSimplePre::SUCCESS) {
      InvalidMcOperation imo;
      imo.code = (McOperationErrorCode::type) error_code;
      throw imo;
    }
    return mgrp_hdl;
  }

  void bm_mc_mgrp_destroy(const int32_t cxt_id, const BmMcMgrpHandle mgrp_handle) {
    Logger::get()->trace("bm_mc_mgrp_destroy");
    McSimplePre::McReturnCode error_code = pres.at(cxt_id)->mc_mgrp_destroy(
        mgrp_handle);
    if(error_code != McSimplePre::SUCCESS) {
      InvalidMcOperation imo;
      imo.code = (McOperationErrorCode::type) error_code;
      throw imo;
    }
  }

  BmMcL1Handle bm_mc_node_create(const int32_t cxt_id, const BmMcRid rid, const BmMcPortMap& port_map, const BmMcLagMap& lag_map) {
    Logger::get()->trace("bm_mc_node_create");
    McSimplePre::l1_hdl_t l1_hdl;
    McSimplePre::McReturnCode error_code = pres.at(cxt_id)->mc_node_create(
        rid, to_set<McSimplePre::PortMap>(port_map),
        to_set<McSimplePre::LagMap>(lag_map), &l1_hdl);
    if(error_code != McSimplePre::SUCCESS) {
      InvalidMcOperation imo;
      imo.code = (McOperationErrorCode::type) error_code;
      throw imo;
    }
    return l1_hdl;
  }

  void bm_mc_node_associate(const int32_t cxt_id, const BmMcMgrpHandle mgrp_handle, const BmMcL1Handle l1_handle) {
    Logger::get()->trace("bm_mc_node_associate");
    McSimplePre::McReturnCode error_code = pres.at(cxt_id)->mc_node_associate(
        mgrp_handle, l1_handle);
    if(error_code != McSimplePre::SUCCESS) {
      InvalidMcOperation imo;
      imo.code = (McOperationErrorCode::type) error_code;
      throw imo;
    }
  }

  void bm_mc_node_dissociate(const int32_t cxt_id, const BmMcMgrpHandle mgrp_handle, const BmMcL1Handle l1_handle) {
    Logger::get()->trace("bm_mc_node_dissociate");
    McSimplePre::McReturnCode error_code = pres.at(cxt_id)->mc_node_dissociate(
        mgrp_handle, l1_handle);
    if(error_code != McSimplePre::SUCCESS) {
      InvalidMcOperation imo;
      imo.code = (McOperationErrorCode::type) error_code;
      throw imo;
    }
  }

  void bm_mc_node_destroy(const int32_t cxt_id, const BmMcL1Handle l1_handle) {
    Logger::get()->trace("bm_mc_node_destroy");
    McSimplePre::McReturnCode error_code = pres.at(cxt_id)->mc_node_destroy(
        l1_handle);
    if(error_code != McSimplePre::SUCCESS) {
      InvalidMcOperation imo;
      imo.code = (McOperationErrorCode::type) error_code;
      throw imo;
    }
  }

  void bm_mc_node_update(const int32_t cxt_id, const BmMcL1Handle l1_handle, const BmMcPortMap& port_map, const BmMcLagMap& lag_map) {
    Logger::get()->trace("bm_mc_node_update");
    McSimplePre::McReturnCode error_code = pres.at(cxt_id)->mc_node_update(
        l1_handle, to_set<McSimplePre::PortMap>(port_map),
        to_set<McSimplePre::LagMap>(lag_map));
    if(error_code != McSimplePre::SUCCESS) {
      InvalidMcOperation imo;
      imo.code = (McOperationErrorCode::type) error_code;
      throw imo;
    }
  }

  void bm_mc_set_lag_membership(const int32_t cxt_id, const BmMcLagIndex lag_index, const BmMcPortMap& port_map) {
    Logger::get()->trace("bm_mc_set_lag_membership");
    McSimplePre::McReturnCode error_code =
        pres.at(cxt_id)->mc_set_lag_membership(
            lag_index, to_set<McSimplePre::PortMap>(port_map));
    if(error_code != McSimplePre::SUCCESS) {
      InvalidMcOperation imo;
      imo.code = (McOperationErrorCode::type) error_code;
      throw imo;
    }
  }

  void bm_mc_get_entries(std::string& _return, const int32_t cxt_id) {
    Logger::get()->trace("bm_mc_get_entries");
    _return = pres.at(cxt_id)->mc_get_entries();
  }

private:
  std::vector<std::shared_ptr<McSimplePreLAG> > pres{};
};

::stdcxx::shared_ptr<SimplePreLAGIf> get_handler(SwitchWContexts *switch_) {
  return ::stdcxx::shared_ptr<SimplePreLAGHandler>(
      new SimplePreLAGHandler(switch_));
}

}  // namespace simple_pre_lag
}  // namespace bm_runtime
