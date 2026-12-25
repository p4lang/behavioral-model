// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <gtest/gtest.h>

#include <bm/bm_sim/core/primitives.h>
#include <bm/bm_sim/packet.h>
#include <bm/bm_sim/phv.h>
#include <bm/bm_sim/phv_source.h>
#include <bm/bm_sim/stateful.h>

#include <memory>
#include <set>
#include <string>

using namespace bm;

class CorePrimitivesTest : public ::testing::Test {
 protected:
  PHVFactory phv_factory;
  std::unique_ptr<PHVSourceIface> phv_source{nullptr};

  CorePrimitivesTest()
      : phv_source(PHVSourceIface::make_phv_source()) { }

  void SetUp() override {
    phv_source->set_phv_factory(0, &phv_factory);
  }
};

TEST_F(CorePrimitivesTest, Exit) {
  auto primitive = ActionOpcodesMap::get_instance()->get_primitive("exit");
  ASSERT_NE(nullptr, primitive);

  ActionFn testActionFn("test_primitive", 0, 1);
  ActionFnEntry testActionFnEntry(&testActionFn);
  testActionFn.push_back_primitive(primitive.get());
  auto pkt = std::unique_ptr<Packet>(new Packet(
      Packet::make_new(phv_source.get())));
  EXPECT_FALSE(pkt->is_marked_for_exit());
  testActionFnEntry(pkt.get());
  EXPECT_TRUE(pkt->is_marked_for_exit());
}

class AssignPrimitivesTest : public CorePrimitivesTest {
 protected:
  std::unique_ptr<PHV> phv;

  HeaderType testHeaderType1, testHeaderType2;
  header_id_t testHeader10{0}, testHeader11{1};
  header_id_t testHeader20{2}, testHeader21{3};

  AssignPrimitivesTest()
      : testHeaderType1("test1_t", 0),
        testHeaderType2("test2_t", 1) {
    testHeaderType1.push_back_VL_field("VLf",
                                       4  /* max header bytes */,
                                       nullptr  /* field length expr */);
    testHeaderType1.push_back_field("f16", 16);
    testHeaderType2.push_back_field("f16", 16);
    phv_factory.push_back_header("test10", testHeader10, testHeaderType1);
    phv_factory.push_back_header("test11", testHeader11, testHeaderType1);
    phv_factory.push_back_header("test20", testHeader20, testHeaderType2);
    phv_factory.push_back_header("test21", testHeader21, testHeaderType2);
  }

  void SetUp() override {
    phv = phv_factory.create();
  }

  // virtual void TearDown() {}
};

TEST_F(AssignPrimitivesTest, Assign) {
  auto &f20 = phv->get_field(testHeader20, 0);
  Data src("0xaabb");
  auto primitive = ActionOpcodesMap::get_instance()->get_primitive("assign");
  ASSERT_NE(nullptr, primitive);
  auto assign = dynamic_cast<core::assign *>(primitive.get());
  ASSERT_NE(nullptr, assign);
  (*assign)(f20, src);
  EXPECT_EQ(src, f20);
}

TEST_F(AssignPrimitivesTest, AssignVL) {
  auto &hdr10 = phv->get_header(testHeader10);
  auto &hdr11 = phv->get_header(testHeader11);
  auto &f10 = hdr10.get_field(0);
  auto &f11 = hdr11.get_field(0);
  const std::string data("\xaa\xbb");
  // we need to append 16 bits for second field of the header (non VL field)
  std::string data_ = data + std::string("\x11\x11");
  hdr10.extract_VL(data_.data(), data.size() * 8);
  EXPECT_EQ(data.data(), f10.get_string());
  EXPECT_EQ(2 + 2, hdr10.get_nbytes_packet());
  EXPECT_EQ(2, hdr11.get_nbytes_packet());

  auto primitive = ActionOpcodesMap::get_instance()->get_primitive("assign_VL");
  ASSERT_NE(nullptr, primitive);
  auto assign_VL = dynamic_cast<core::assign_VL *>(primitive.get());
  ASSERT_NE(nullptr, assign_VL);

  (*assign_VL)(f11, f10);
  EXPECT_EQ(f10, f11);
  EXPECT_EQ(2 + 2, hdr10.get_nbytes_packet());
  EXPECT_EQ(2 + 2, hdr11.get_nbytes_packet());
}

TEST_F(AssignPrimitivesTest, AssignHeader) {
  auto primitive = ActionOpcodesMap::get_instance()->get_primitive(
      "assign_header");
  ASSERT_NE(nullptr, primitive);
  auto assign_header = dynamic_cast<core::assign_header *>(primitive.get());
  ASSERT_NE(nullptr, assign_header);

  // VL case
  {
    auto &hdr10 = phv->get_header(testHeader10);
    auto &hdr11 = phv->get_header(testHeader11);
    const std::string data("\xaa\xbb");
    // we need to append 16 bits for second field of the header (non VL field)
    std::string data_ = data + std::string("\x11\x11");
    hdr10.extract_VL(data_.data(), data.size() * 8);
    EXPECT_TRUE(hdr10.is_valid());
    (*assign_header)(hdr11, hdr10);
    EXPECT_TRUE(hdr11.is_valid());
    EXPECT_TRUE(hdr11.cmp(hdr10));
  }

  // non-VL case
  {
    auto &hdr20 = phv->get_header(testHeader20);
    auto &hdr21 = phv->get_header(testHeader21);
    const std::string data("\xaa\xbb");
    hdr20.extract(data.data(), *phv);
    EXPECT_TRUE(hdr20.is_valid());
    (*assign_header)(hdr21, hdr20);
    EXPECT_TRUE(hdr21.is_valid());
    EXPECT_TRUE(hdr21.cmp(hdr20));
  }
}

// assign_union is tested in test_header_unions

class AssignPrimitivesStackTest : public AssignPrimitivesTest {
 protected:
  header_id_t testHeader12{4}, testHeader13{5};
  header_stack_id_t testHeaderStack1{0}, testHeaderStack2{1};

  AssignPrimitivesStackTest() {
    phv_factory.push_back_header("test12", testHeader12, testHeaderType1);
    phv_factory.push_back_header("test13", testHeader13, testHeaderType1);
    phv_factory.push_back_header_stack(
        "testS1", testHeaderStack1, testHeaderType1,
        {testHeader10, testHeader11});
    phv_factory.push_back_header_stack(
        "testS2", testHeaderStack2, testHeaderType1,
        {testHeader12, testHeader13});
  }
};

TEST_F(AssignPrimitivesStackTest, AssignHeaderStack) {
  auto primitive = ActionOpcodesMap::get_instance()->get_primitive(
      "assign_header_stack");
  ASSERT_NE(nullptr, primitive);
  auto assign_header_stack = dynamic_cast<core::assign_header_stack *>(
      primitive.get());
  ASSERT_NE(nullptr, assign_header_stack);

  auto &stack1 = phv->get_header_stack(testHeaderStack1);
  auto &stack2 = phv->get_header_stack(testHeaderStack2);
  auto &hdr10 = phv->get_header(testHeader10);
  auto &hdr11 = phv->get_header(testHeader11);
  auto &hdr12 = phv->get_header(testHeader12);
  auto &hdr13 = phv->get_header(testHeader13);

  stack1.push_back();
  const std::string data("\xaa\xbb");
  // we need to append 16 bits for second field of the header (non VL field)
  std::string data_ = data + std::string("\x11\x11");
  hdr10.extract_VL(data_.data(), data.size() * 8);
  stack1.push_back();
  hdr11.mark_invalid();
  EXPECT_EQ(stack1.get_depth(), 2);  // next must be 2

  (*assign_header_stack)(stack2, stack1);
  EXPECT_TRUE(hdr12.is_valid());
  EXPECT_TRUE(hdr12.cmp(hdr10));
  EXPECT_FALSE(hdr13.is_valid());
  EXPECT_EQ(stack2.get_depth(), stack1.get_depth());  // "next" comparison
}

// no test for assign_union_stack for now: the action primitive is very similar
// to assign_header_stack and the test would need to be quite verbose (8 header
// instances, 4 unions, 2 union stacks)...

// The primitives that the core implements and the targets register.
class TargetPrimitivesTest : public CorePrimitivesTest {
 protected:
  static constexpr size_t kSize = 4;

  HeaderType meta_type{"meta_t", 0};
  std::unique_ptr<Packet> packet{nullptr};
  RegisterArray regs{"regs", 0, kSize, 32};

  void SetUp() override {
    meta_type.push_back_field("value", 256);
    phv_factory.push_back_header("meta", 0, meta_type, true);
    CorePrimitivesTest::SetUp();
    packet.reset(new Packet(Packet::make_new(phv_source.get())));
  }

  Field &value() { return packet->get_phv()->get_field(0, 0); }

  // meta.value = regs[index]
  void read(const Data &index) {
    core::register_read primitive;
    ActionFn fn("read", 0, 0);
    fn.push_back_primitive(&primitive);
    fn.parameter_push_back_field(0, 0);
    fn.parameter_push_back_register_array(&regs);
    fn.parameter_push_back_const(index);
    ActionFnEntry entry(&fn);
    entry(packet.get());
  }

  // regs[index] = v
  void write(const Data &index, unsigned int v) {
    core::register_write primitive;
    ActionFn fn("write", 0, 0);
    fn.push_back_primitive(&primitive);
    fn.parameter_push_back_register_array(&regs);
    fn.parameter_push_back_const(index);
    fn.parameter_push_back_const(Data(v));
    ActionFnEntry entry(&fn);
    entry(packet.get());
  }

  // meta.value = random number between lo and hi
  void random(const Data &lo, const Data &hi) {
    core::modify_field_rng_uniform primitive;
    ActionFn fn("random", 0, 0);
    fn.push_back_primitive(&primitive);
    fn.parameter_push_back_field(0, 0);
    fn.parameter_push_back_const(lo);
    fn.parameter_push_back_const(hi);
    ActionFnEntry entry(&fn);
    entry(packet.get());
  }
};

TEST_F(TargetPrimitivesTest, RegisterInBounds) {
  for (unsigned int i = 0; i < kSize; i++) write(Data(i), 0x10 + i);
  for (unsigned int i = 0; i < kSize; i++) {
    read(Data(i));
    EXPECT_EQ(0x10 + i, value().get_uint());
  }
}

TEST_F(TargetPrimitivesTest, RegisterOutOfBounds) {
  for (unsigned int i = 0; i < kSize; i++) regs[i].set(0x10 + i);
  // the low 32 bits of 0x100000000 and the low 64 bits of 0x10000000000000001
  // are valid indexes
  for (const Data &index : {Data(kSize), Data(-1), Data("0x100000000"),
                            Data("0x10000000000000001")}) {
    value().set(0xabcd);
    read(index);
    EXPECT_EQ(0xabcdu, value().get_uint()) << "index " << index;
    write(index, 0x55);
    for (unsigned int i = 0; i < kSize; i++)
      EXPECT_EQ(0x10 + i, regs[i].get_uint()) << "index " << index;
  }
}

TEST_F(TargetPrimitivesTest, RandomSingleValue) {
  for (const Data &v : {Data(0), Data(5), Data("0xffffffffffffffff"),
                        Data("0x10000000000000000"),
                        Data("0xfffffffffffffffffffffffffffffffe")}) {
    value().set(0xabcd);
    random(v, v);
    EXPECT_EQ(v, value());
  }
}

// Every value of a small range above 2^64 comes up.
TEST_F(TargetPrimitivesTest, RandomSmallRange) {
  const Data lo("0x10000000000000000"), hi("0x10000000000000003");
  std::set<std::string> values;
  for (int i = 0; i < 200; i++) {
    random(lo, hi);
    ASSERT_LE(lo, value());
    ASSERT_GE(hi, value());
    values.insert(value().get_string_repr());
  }
  EXPECT_EQ(4u, values.size());
}

// The range itself is wider than 64 bits.
TEST_F(TargetPrimitivesTest, RandomWideRange) {
  const Data lo("0x5"), hi("0x28000000000000000");
  // the results come from the lower, middle and upper part of the range
  const Data one("0x10000000000000000"), two("0x20000000000000000");
  int parts[3] = {0, 0, 0};
  for (int i = 0; i < 1000; i++) {
    random(lo, hi);
    ASSERT_LE(lo, value());
    ASSERT_GE(hi, value());
    parts[value() < one ? 0 : value() < two ? 1 : 2]++;
  }
  // expected: 400, 400 and 200
  EXPECT_LT(250, parts[0]);
  EXPECT_LT(250, parts[1]);
  EXPECT_LT(80, parts[2]);
}

// The range is wider than 128 bits.
TEST_F(TargetPrimitivesTest, RandomVeryWideRange) {
  const Data lo("0x5"), hi("0x3ffffffffffffffffffffffffffffffff");
  const Data two_128("0x100000000000000000000000000000000");
  bool high = false;
  for (int i = 0; i < 100; i++) {
    random(lo, hi);
    ASSERT_LE(lo, value());
    ASSERT_GE(hi, value());
    high = high || value() >= two_128;
  }
  EXPECT_TRUE(high);
}

TEST_F(TargetPrimitivesTest, RandomInvalidRange) {
  value().set(0xabcd);
  random(Data(6), Data(5));
  EXPECT_EQ(0xabcdu, value().get_uint());
  // the low 64 bits of the bounds are in order
  random(Data("0x10000000000000000"), Data(5));
  EXPECT_EQ(0xabcdu, value().get_uint());
}
