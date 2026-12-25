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

#ifndef BM_BM_SIM_CORE_PRIMITIVES_H_
#define BM_BM_SIM_CORE_PRIMITIVES_H_

#include <bm/bm_sim/actions.h>

#include <string>
#include <vector>

namespace bm {

namespace core {

struct assign : public ActionPrimitive<Data &, const Data &> {
  void operator ()(Data &dst, const Data &src) {
    dst.set(src);
  }
};

struct assign_VL : public ActionPrimitive<Field &, const Field &> {
  void operator ()(Field &dst, const Field &src) {
    dst.assign_VL(src);
  }
};

struct assign_header : public ActionPrimitive<Header &, const Header &> {
  void operator ()(Header &dst, const Header &src);
};

struct assign_union
    : public ActionPrimitive<HeaderUnion &, const HeaderUnion &> {
  void operator ()(HeaderUnion &dst, const HeaderUnion &src);
};

struct assign_header_stack
    : public ActionPrimitive<HeaderStack &, const HeaderStack &> {
  void operator ()(HeaderStack &dst, const HeaderStack &src);
};

struct assign_union_stack
    : public ActionPrimitive<HeaderUnionStack &, const HeaderUnionStack &> {
  void operator ()(HeaderUnionStack &dst, const HeaderUnionStack &src);
};

struct push : public ActionPrimitive<StackIface &, const Data &> {
  void operator ()(StackIface &stack, const Data &num);
};

struct pop : public ActionPrimitive<StackIface &, const Data &> {
  void operator ()(StackIface &stack, const Data &num);
};

struct assert_ : public ActionPrimitive<const Data &> {
  void operator ()(const Data &src);
};

struct assume_ : public ActionPrimitive<const Data &> {
  void operator ()(const Data &src);
};

class exit_ : public ActionPrimitive<> {
  void operator ()();
};

struct log_msg : public ActionPrimitive<const std::string &,
                                        const std::vector<Data> > {
  void operator ()(const std::string &format,
                   const std::vector<Data> data_vector);
};

// The core does not register the primitives below: a target that needs one of
// them registers it with REGISTER_PRIMITIVE.

//! Reads a register. An out-of-bounds index is logged as an error and leaves
//! \p dst unchanged.
struct register_read
    : public ActionPrimitive<Field &, const RegisterArray &, const Data &> {
  void operator ()(Field &dst, const RegisterArray &src, const Data &idx);
};

//! Writes a register. An out-of-bounds index is logged as an error and has no
//! other effect.
struct register_write
    : public ActionPrimitive<RegisterArray &, const Data &, const Data &> {
  void operator ()(RegisterArray &dst, const Data &idx, const Data &src);
};

//! Sets \p dst to a random number between \p lo and \p hi, both included. The
//! bounds can have any width. If \p lo is greater than \p hi, an error is
//! logged and \p dst is left unchanged.
struct modify_field_rng_uniform
    : public ActionPrimitive<Data &, const Data &, const Data &> {
  void operator ()(Data &dst, const Data &lo, const Data &hi);
};

}  // namespace core

}  // namespace bm

#endif  // BM_BM_SIM_CORE_PRIMITIVES_H_
