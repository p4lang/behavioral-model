/*
 * SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
 * Copyright 2013-present Barefoot Networks, Inc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Srikrishna Gopu (krishna@barefootnetworks.com)
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#ifndef BM_BM_SIM_PRE_H_
#define BM_BM_SIM_PRE_H_

#include <string>
#include <bitset>
#include <stdexcept>

namespace bm {

namespace McPre {

template <size_t set_size>
class Set {
 public:
  using reference = typename std::bitset<set_size>::reference;

 public:
  constexpr Set() noexcept { }

  //! Builds the set from a string of '0' and '1' characters, written with the
  //! highest element first, as for std::bitset. Throws std::out_of_range if
  //! the string contains an element that does not fit in the set.
  explicit Set(const std::string &str)
    : port_map(fit_to_size(str)) { }

  bool operator[] (size_t pos) const { return port_map[pos]; }
  reference operator[] (size_t pos) { return port_map[pos]; }

  constexpr size_t size() const noexcept { return port_map.size(); }

 private:
  // Given a longer string, std::bitset would keep its first set_size
  // characters, i.e. the highest elements, and shift every element down. We
  // keep the last set_size characters instead, and refuse to drop an element.
  static std::string fit_to_size(const std::string &str) {
    if (str.size() <= set_size) return str;
    const auto excess = str.size() - set_size;
    for (size_t i = 0; i < excess; i++) {
      if (str[i] == '1')
        throw std::out_of_range("element does not fit in McPre::Set");
      if (str[i] != '0')
        throw std::invalid_argument("McPre::Set string must be 0s and 1s");
    }
    return str.substr(excess);
  }

  std::bitset<set_size> port_map{};
};

}  // namespace McPre

}  // namespace bm

#endif  // BM_BM_SIM_PRE_H_
