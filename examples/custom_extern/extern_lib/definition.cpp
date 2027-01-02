// Copyright 2022 P4lang Authors
// SPDX-FileCopyrightText: 2022 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <bm/bm_sim/extern.h>

// Example custom extern function.
void custom_set(bm::Data & a, const bm::Data & b) {
	a.set(b);
}
BM_REGISTER_EXTERN_FUNCTION(custom_set, bm::Data &, const bm::Data &);

// Example custom extern object.
class CustomCounter : public bm::ExternType {
 public:
  BM_EXTERN_ATTRIBUTES {
    BM_EXTERN_ATTRIBUTE_ADD(init_count);
  }

  void init() override {
    reset();
  }

  void reset() {
    count = init_count;
  }

  // Not an extern method: called when the control plane resets the state of the
  // switch. Restores the initial count, which is a constructor argument in the
  // P4 program and need not be 0.
  void reset_state() override {
    reset();
  }

  void read(bm::Data &count) const {
    count = this->count;
  }

  void increment_by(const bm::Data &amount) {
    count.set(count.get<size_t>() + amount.get<size_t>());
  }

 private:
  bm::Data init_count{0};
  bm::Data count{0};
};
BM_REGISTER_EXTERN(CustomCounter);
BM_REGISTER_EXTERN_METHOD(CustomCounter, reset);
BM_REGISTER_EXTERN_METHOD(CustomCounter, read, bm::Data &);
BM_REGISTER_EXTERN_METHOD(CustomCounter, increment_by, const bm::Data &);
