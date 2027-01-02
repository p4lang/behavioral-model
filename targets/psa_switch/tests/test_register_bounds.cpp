// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <gtest/gtest.h>

#include <bm/bm_sim/actions.h>
#include <bm/bm_sim/packet.h>
#include <bm/bm_sim/phv.h>
#include <bm/bm_sim/phv_source.h>
#include <bm/bm_sim/stateful.h>

#include <memory>
#include <string>

extern int import_primitives();

using namespace bm;

namespace {

// Runs the register_read and register_write primitives of psa_switch, as
// p4c-bm2-psa emits them for Register.read() and Register.write().
class PSA_RegisterBoundsTest : public ::testing::Test {
 protected:
  static constexpr size_t kSize = 4;

  HeaderType meta_type{"meta_t", 0};
  PHVFactory phv_factory;
  std::unique_ptr<PHVSourceIface> phv_source{
      PHVSourceIface::make_phv_source()};
  std::unique_ptr<Packet> packet{nullptr};
  RegisterArray regs{"regs", 0, kSize, 32};

  void SetUp() override {
    import_primitives();
    meta_type.push_back_field("value", 32);
    phv_factory.push_back_header("meta", 0, meta_type, true);
    phv_source->set_phv_factory(0, &phv_factory);
    packet = std::unique_ptr<Packet>(new Packet(Packet::make_new(
        64, PacketBuffer(128), phv_source.get())));
  }

  Field &value() { return packet->get_phv()->get_field(0, 0); }

  // register_read(meta.value, regs, index)
  void read(const Data &index) {
    auto primitive =
        ActionOpcodesMap::get_instance()->get_primitive("register_read");
    ASSERT_NE(nullptr, primitive);
    ActionFn fn("read", 0, 0);
    fn.push_back_primitive(primitive.get());
    fn.parameter_push_back_field(0, 0);
    fn.parameter_push_back_register_array(&regs);
    fn.parameter_push_back_const(index);
    ActionFnEntry entry(&fn);
    entry(packet.get());
  }

  // register_write(regs, index, value)
  void write(const Data &index, unsigned int v) {
    auto primitive =
        ActionOpcodesMap::get_instance()->get_primitive("register_write");
    ASSERT_NE(nullptr, primitive);
    ActionFn fn("write", 0, 0);
    fn.push_back_primitive(primitive.get());
    fn.parameter_push_back_register_array(&regs);
    fn.parameter_push_back_const(index);
    fn.parameter_push_back_const(Data(v));
    ActionFnEntry entry(&fn);
    entry(packet.get());
  }
};

}  // namespace

TEST_F(PSA_RegisterBoundsTest, InBounds) {
  write(Data(2), 0xab);
  read(Data(2));
  EXPECT_EQ(0xabu, value().get<unsigned int>());
  read(Data(1));
  EXPECT_EQ(0u, value().get<unsigned int>());
}

// PSA v1.2 section 7.9: a read at an out-of-bounds index returns an
// unspecified value; psa_switch leaves the destination unchanged, in every
// build.
TEST_F(PSA_RegisterBoundsTest, ReadOutOfBounds) {
  for (size_t i = 0; i < kSize; i++) write(Data(i), 0x10 + i);
  value().set(0xdead);
  read(Data(size_t{kSize}));
  EXPECT_EQ(0xdeadu, value().get<unsigned int>());
  read(Data(1000000));
  EXPECT_EQ(0xdeadu, value().get<unsigned int>());
  read(Data(-1));
  EXPECT_EQ(0xdeadu, value().get<unsigned int>());
}

// PSA v1.2 section 7.9: a write at an out-of-bounds index has no effect, in
// every build.
TEST_F(PSA_RegisterBoundsTest, WriteOutOfBounds) {
  write(Data(size_t{kSize}), 0x55);
  write(Data(1000000), 0x55);
  write(Data(-1), 0x55);
  for (size_t i = 0; i < kSize; i++)
    EXPECT_EQ(0u, regs[i].get<unsigned int>()) << "index " << i;
}

// The low 32 or 64 bits of these indexes are in bounds, so the whole index has
// to be checked.
TEST_F(PSA_RegisterBoundsTest, WideIndex) {
  for (size_t i = 0; i < kSize; i++) write(Data(i), 0x10 + i);
  for (const char *index : {"0x100000000",             // 2^32
                            "0x10000000000000001"}) {  // 2^64 + 1
    value().set(0xdead);
    read(Data(index));
    EXPECT_EQ(0xdeadu, value().get<unsigned int>()) << "index " << index;
    write(Data(index), 0x55);
  }
  for (size_t i = 0; i < kSize; i++)
    EXPECT_EQ(0x10 + i, regs[i].get<unsigned int>()) << "index " << i;
}
