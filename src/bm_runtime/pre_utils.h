// SPDX-FileCopyrightText: 2026 Salvatore1021
//
// SPDX-License-Identifier: Apache-2.0

#ifndef BM_RUNTIME_PRE_UTILS_H_
#define BM_RUNTIME_PRE_UTILS_H_

#include <bm/bm_sim/logger.h>

#include <stdexcept>
#include <string>

namespace bm_runtime {

// A port or LAG map naming an out-of-range index or containing non-binary
// characters makes the McPre::Set constructor throw; report it to the client
// as an invalid PRE operation.
template <typename Set, typename Exception, typename ErrorCode>
Set to_set(const std::string &map, ErrorCode code) {
  try {
    return Set(map);
  } catch (const std::out_of_range &) {
    bm::Logger::get()->error(
        "Map has an index that does not fit in the PRE, "
        "indices must be less than {}",
        Set().size());
    Exception imo;
    imo.code = code;
    throw imo;
  } catch (const std::invalid_argument &) {
    bm::Logger::get()->error(
        "Map contains an invalid character, expected only '0' and '1'");
    Exception imo;
    imo.code = code;
    throw imo;
  }
}

}  // namespace bm_runtime

#endif  // BM_RUNTIME_PRE_UTILS_H_
