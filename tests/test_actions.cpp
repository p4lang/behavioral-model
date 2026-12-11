// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-2019 Barefoot Networks, Inc.
// Copyright 2019 VMware, Inc.
// SPDX-FileCopyrightText: 2019 VMware, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas
 *
 */

#include <gtest/gtest.h>

#include <bm/bm_sim/actions.h>
#include <bm/bm_sim/P4Objects.h>

#include <memory>
#include <thread>
#include <functional>

#include <cassert>
#include <string>

#include "register_protection.h"

using namespace bm;

// some primitive definitions for testing

class SetField : public ActionPrimitive<Field &, const Data &> {
  void operator ()(Field &f, const Data &d) override {
    f.set(d);
  }
};

REGISTER_PRIMITIVE(SetField);

// more general Set operation, which can take any writable Data type
class Set : public ActionPrimitive<Data &, const Data &> {
  void operator ()(Data &f, const Data &d) override {
    f.set(d);
  }
};

REGISTER_PRIMITIVE(Set);

class Add : public ActionPrimitive<Field &, const Data &, const Data &> {
  void operator ()(Field &f, const Data &d1, const Data &d2) override {
    f.add(d1, d2);
  }
};

REGISTER_PRIMITIVE(Add);

class RemoveHeader : public ActionPrimitive<Header &> {
  void operator ()(Header &hdr) override {
    hdr.mark_invalid();
  }
};

REGISTER_PRIMITIVE(RemoveHeader);

class CopyHeader : public ActionPrimitive<Header &, const Header &> {
  void operator ()(Header &dst, const Header &src) override {
    if (!src.is_valid()) return;
    dst.mark_valid();
    assert(dst.get_header_type_id() == src.get_header_type_id());
    for (size_t i = 0; i < dst.size(); i++) {
      dst[i].set(src[i]);
    }
  }
};

REGISTER_PRIMITIVE(CopyHeader);

/* this is an example of primitive that can be used to set known control
   registers, e.g. a drop() primitive that would set a drop metadata bit flag */
class CRSet : public ActionPrimitive<> {
  void operator ()() override {
    get_field("test1.f16").set(666);
  }
};

REGISTER_PRIMITIVE(CRSet);

/* this is an example of primitive which uses header stacks */
class Pop : public ActionPrimitive<HeaderStack &> {
  void operator ()(HeaderStack &stack) override {
    stack.pop_front();
  }
};

REGISTER_PRIMITIVE(Pop);

/* implementation of old primitive modify_field_with_hash_based_offset */
class ModifyFieldWithHashBasedOffset
  : public ActionPrimitive<Field &, const Data &,
                           const NamedCalculation &, const Data &> {
  void operator ()(Field &dst, const Data &base,
                   const NamedCalculation &hash,
                   const Data &size) override {
    uint64_t v =
      (hash.output(get_packet()) + base.get<uint64_t>()) % size.get<uint64_t>();
    dst.set(v);
  }
};

REGISTER_PRIMITIVE(ModifyFieldWithHashBasedOffset);

class ExecuteMeter
    : public ActionPrimitive<Field &, MeterArray &, const Data &> {
  void operator ()(Field &dst, MeterArray &meter_array,
                   const Data &idx) override {
    dst.set(meter_array.execute_meter(get_packet(), idx.get_uint()));
  }
};

REGISTER_PRIMITIVE(ExecuteMeter);

// illustrates how a packet general purpose register can be used in a primitive
class WritePacketRegister : public ActionPrimitive<const Data &> {
  void operator ()(const Data &v) override {
    get_packet().set_register(0, v.get<uint64_t>());
  }
};

REGISTER_PRIMITIVE(WritePacketRegister);

class _nop : public ActionPrimitive<> {
  void operator ()() override {}
};

REGISTER_PRIMITIVE(_nop);

class SaveStringIface {
 public:
  virtual std::string get_saved_string() const = 0;
};

class SaveString
    : public ActionPrimitive<const std::string &>, public SaveStringIface {
  void operator ()(const std::string &s) override {
    s_ = s;
  }

  std::string s_;

 public:
  std::string get_saved_string() const override { return s_; }
};

REGISTER_PRIMITIVE(SaveString);

class SaveCString
    : public ActionPrimitive<const char *>, public SaveStringIface {
  void operator ()(const char *s) override {
    s_ = s;
  }

  const char *s_;

 public:
  std::string get_saved_string() const override { return std::string(s_); }
};

REGISTER_PRIMITIVE(SaveCString);

class HeaderUnionAsParameter : public ActionPrimitive<const HeaderUnion &> {
  void operator ()(const HeaderUnion &hu) override {
    union_name = hu.get_name();
  }

  std::string union_name;

 public:
  std::string get_union_name() const { return union_name; }
};

REGISTER_PRIMITIVE(HeaderUnionAsParameter);

// Google Test fixture for actions tests
class ActionsTest : public ::testing::Test {
 protected:
  PHVFactory phv_factory;
  PHV *phv{nullptr};

  HeaderType testHeaderType;
  header_id_t testHeader1{0}, testHeader2{1};
  header_id_t testHeaderS0{2}, testHeaderS1{3};
  header_id_t testHeaderU0{4}, testHeaderU1{5};

  header_stack_id_t testHeaderStack{0};

  header_union_id_t testHeaderUnion{0};

  ActionFn testActionFn;
  ActionFnEntry testActionFnEntry;

  std::unique_ptr<PHVSourceIface> phv_source{nullptr};

  // pkt needs to be destroyed BEFORE phv_source, otherwise segfault
  // not a very clean design...
  std::unique_ptr<Packet> pkt{nullptr};

  ActionsTest()
      : testHeaderType("test_t", 0),
        testActionFn("test_action", 0, 1),
        testActionFnEntry(&testActionFn),
        phv_source(PHVSourceIface::make_phv_source()) {
    testHeaderType.push_back_field("f32", 32);
    testHeaderType.push_back_field("f48", 48);
    testHeaderType.push_back_field("f8", 8);
    testHeaderType.push_back_field("f16", 16);
    testHeaderType.push_back_field("f128", 128);

    phv_factory.push_back_header("test1", testHeader1, testHeaderType);
    phv_factory.push_back_header("test2", testHeader2, testHeaderType);

    phv_factory.push_back_header("testS0", testHeaderS0, testHeaderType);
    phv_factory.push_back_header("testS1", testHeaderS1, testHeaderType);
    phv_factory.push_back_header_stack("test_stack", testHeaderStack,
                                       testHeaderType,
                                       {testHeaderS0, testHeaderS1});

    phv_factory.push_back_header("testU0", testHeaderU0, testHeaderType);
    phv_factory.push_back_header("testU1", testHeaderU1, testHeaderType);
    phv_factory.push_back_header_union("test_union", testHeaderUnion,
                                       {testHeaderU0, testHeaderU1});
  }

  virtual void SetUp() {
    phv_source->set_phv_factory(0, &phv_factory);
    pkt = std::unique_ptr<Packet>(new Packet(
        Packet::make_new(phv_source.get())));
    phv = pkt->get_phv();
  }

  virtual void TearDown() { }
};

TEST_F(ActionsTest, NumParams) {
  ASSERT_EQ(1u, testActionFn.get_num_params());
}

TEST_F(ActionsTest, SetFromConst) {
  Data value(0xaba);
  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_const(value);

  Field &f = phv->get_field(testHeader1, 3);  // f16
  f.set(0);

  ASSERT_EQ(0u, f.get_uint());

  testActionFnEntry(pkt.get());

  ASSERT_EQ(0xabau, f.get_uint());
}

TEST_F(ActionsTest, SetFromActionData) {
  Data value(0xaba);
  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_action_data(0);
  testActionFnEntry.push_back_action_data(value);

  Field &f = phv->get_field(testHeader1, 3);  // f16
  f.set(0);

  ASSERT_EQ(0u, f.get_uint());

  testActionFnEntry(pkt.get());

  ASSERT_EQ(0xabau, f.get_uint());
}

TEST_F(ActionsTest, SetFromField) {
  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_field(testHeader1, 0);  // f32

  Field &src = phv->get_field(testHeader1, 0);  // 32
  src.set(0xaba);

  Field &dst = phv->get_field(testHeader1, 3);  // f16
  dst.set(0);

  ASSERT_EQ(0u, dst.get_uint());

  testActionFnEntry(pkt.get());

  ASSERT_EQ(0xabau, dst.get_uint());
}

TEST_F(ActionsTest, SetFromRegisterRef) {
  constexpr size_t register_size = 1024;
  constexpr int register_bw = 16;
  RegisterArray register_array("register_test", 0, register_size, register_bw);
  unsigned int value_i(0xaba);
  const unsigned int register_idx = 68;
  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_register_ref(&register_array, register_idx);

  Field &dst = phv->get_field(testHeader1, 3);  // f16
  dst.set(0);

  register_array.at(register_idx).set(value_i);

  ASSERT_EQ(0u, dst.get_uint());

  testActionFnEntry(pkt.get());

  ASSERT_EQ(value_i, dst.get_uint());
}

TEST_F(ActionsTest, SetFromRegisterGen) {
  constexpr size_t register_size = 1024;
  constexpr int register_bw = 16;
  RegisterArray register_array("register_test", 0, register_size, register_bw);

  // the register index is an expression
  std::unique_ptr<ArithExpression> expr_idx(new ArithExpression());
  expr_idx->push_back_load_field(testHeader1, 0);  // f32
  expr_idx->push_back_load_const(Data(1));
  expr_idx->push_back_op(ExprOpcode::ADD);
  expr_idx->build();

  const unsigned int register_idx = 68;
  Field &f_idx = phv->get_field(testHeader1, 0);  // f32
  f_idx.set(register_idx - 1);

  unsigned int value_i(0xaba);

  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_register_gen(&register_array,
                                                std::move(expr_idx));

  Field &dst = phv->get_field(testHeader1, 3);  // f16
  dst.set(0);

  register_array.at(register_idx).set(value_i);

  ASSERT_EQ(0u, dst.get_uint());

  testActionFnEntry(pkt.get());

  ASSERT_EQ(value_i, dst.get_uint());
}

TEST_F(ActionsTest, SetFromExpression) {
  std::unique_ptr<ArithExpression> expr(new ArithExpression());
  expr->push_back_load_field(testHeader1, 0);  // f32
  expr->push_back_load_const(Data(1));
  expr->push_back_op(ExprOpcode::ADD);
  expr->build();

  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_expression(std::move(expr));

  Field &f32 = phv->get_field(testHeader1, 0);
  f32.set(0xaba);

  Field &dst = phv->get_field(testHeader1, 3);  // f16
  dst.set(0);

  ASSERT_EQ(0u, dst.get_uint());

  testActionFnEntry(pkt.get());

  ASSERT_EQ(0xabbu, dst.get_uint());
}

TEST_F(ActionsTest, SetFromLastStackField) {
  HeaderStack &stack = phv->get_header_stack(testHeaderStack);
  ASSERT_EQ(1u, stack.push_back());

  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  // f32
  testActionFn.parameter_push_back_last_header_stack_field(testHeaderStack, 0);

  auto &src = phv->get_field(testHeaderS0, 0);
  auto &dst = phv->get_field(testHeader1, 3);
  dst.set(0);
  src.set(0xaba);

  testActionFnEntry(pkt.get());

  ASSERT_EQ(0xaba, dst.get<int>());
}

TEST_F(ActionsTest, SetFromConstStress) {
  Data value(0xaba);
  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_const(value);

  Field &f = phv->get_field(testHeader1, 3);  // f16

  for (int i = 0; i < 100000; i++) {
    f.set(0);
    ASSERT_EQ(0u, f.get_uint());
    testActionFnEntry(pkt.get());
    ASSERT_EQ(0xabau, f.get_uint());
  }
}

TEST_F(ActionsTest, Set) {
  unsigned int value_i(0xaba);
  Data value(value_i);
  Set primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_const(value);

  Field &f = phv->get_field(testHeader1, 3);  // f16

  f.set(0);
  ASSERT_EQ(0u, f.get_uint());
  testActionFnEntry(pkt.get());
  ASSERT_EQ(value_i, f.get_uint());
}

TEST_F(ActionsTest, SetRegisterRef) {
  constexpr size_t register_size = 1024;
  constexpr int register_bw = 16;
  RegisterArray register_array("register_test", 0, register_size, register_bw);
  unsigned int value_i(0xaba);
  Data value(value_i);
  const unsigned int register_idx = 68;
  Set primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_register_ref(&register_array, register_idx);
  testActionFn.parameter_push_back_const(value);

  testActionFnEntry(pkt.get());
  ASSERT_EQ(value_i, register_array.at(register_idx).get_uint());
}

TEST_F(ActionsTest, SetRegisterGen) {
  constexpr size_t register_size = 1024;
  constexpr int register_bw = 16;
  RegisterArray register_array("register_test", 0, register_size, register_bw);

  // the register index is an expression
  std::unique_ptr<ArithExpression> expr_idx(new ArithExpression());
  expr_idx->push_back_load_field(testHeader1, 0);  // f32
  expr_idx->push_back_load_const(Data(1));
  expr_idx->push_back_op(ExprOpcode::ADD);
  expr_idx->build();

  const unsigned int register_idx = 68;
  Field &f_idx = phv->get_field(testHeader1, 0);  // f32
  f_idx.set(register_idx - 1);

  unsigned int value_i(0xaba);
  Data value(value_i);

  Set primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_register_gen(&register_array,
                                                std::move(expr_idx));
  testActionFn.parameter_push_back_const(value);

  testActionFnEntry(pkt.get());
  ASSERT_EQ(value_i, register_array.at(register_idx).get_uint());
}

TEST_F(ActionsTest, CopyHeader) {
  Header &hdr1 = phv->get_header(testHeader1);
  ASSERT_FALSE(hdr1.is_valid());

  Header &hdr2 = phv->get_header(testHeader2);
  ASSERT_FALSE(hdr2.is_valid());

  for (unsigned int i = 0; i < hdr1.size(); i++) {
    hdr1[i].set(0);
  }

  for (unsigned int i = 0; i < hdr2.size(); i++) {
    hdr2[i].set(i + 1);
  }

  CopyHeader primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_header(testHeader1);
  testActionFn.parameter_push_back_header(testHeader2);

  testActionFnEntry(pkt.get());
  ASSERT_FALSE(hdr1.is_valid());
  ASSERT_FALSE(hdr2.is_valid());
  for (unsigned int i = 0; i < hdr2.size(); i++) {
    ASSERT_EQ(0u, hdr1[i].get_uint());
  }

  hdr2.mark_valid();
  testActionFnEntry(pkt.get());
  ASSERT_TRUE(hdr1.is_valid());
  for (unsigned int i = 0; i < hdr1.size(); i++) {
    if (hdr1[i].is_hidden()) break;
    ASSERT_EQ(i + 1, hdr1[i].get_uint());
  }
}

TEST_F(ActionsTest, CRSet) {
  CRSet primitive;
  testActionFn.push_back_primitive(&primitive);

  Field &f = phv->get_field(testHeader1, 3);  // f16
  f.set(0);

  ASSERT_EQ(0u, f.get_uint());

  testActionFnEntry(pkt.get());

  ASSERT_EQ(666u, f.get_uint());
}

TEST_F(ActionsTest, Pop) {
  Pop primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_header_stack(testHeaderStack);

  HeaderStack &stack = phv->get_header_stack(testHeaderStack);
  ASSERT_EQ(1u, stack.push_back());
  ASSERT_EQ(1u, stack.get_count());

  testActionFnEntry(pkt.get());
  ASSERT_EQ(0u, stack.get_count());
}

TEST_F(ActionsTest, ModifyFieldWithHashBasedOffset) {
  uint64_t base = 100;
  uint64_t size = 65536;  // 16 bits

  BufBuilder builder;
  builder.push_back_field(testHeader1, 0);
  builder.push_back_field(testHeader1, 4);
  NamedCalculation calculation("test_calculation", 0, builder, "xxh64");

  ModifyFieldWithHashBasedOffset primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader2, 3);  // f16
  testActionFn.parameter_push_back_const(Data(base));
  testActionFn.parameter_push_back_calculation(&calculation);
  testActionFn.parameter_push_back_const(Data(size));

  unsigned int expected = (base + calculation.output(*pkt)) % size;

  testActionFnEntry(pkt.get());
  ASSERT_EQ(expected, phv->get_field(testHeader2, 3).get_uint());
}

TEST_F(ActionsTest, ExecuteMeter) {
  using MeterErrorCode = MeterArray::MeterErrorCode;
  using color_t = MeterArray::color_t;
  MeterErrorCode rc;
  const color_t GREEN = 0;
  const color_t RED = 1;

  MeterArray meter_array(
      "meter_test", 0, MeterArray::MeterType::PACKETS, 1, 64);
  // 10 packets per second, burst size of 5
  MeterArray::rate_config_t rate = {0.00001, 5};
  rc = meter_array.set_rates({rate});
  ASSERT_EQ(MeterErrorCode::SUCCESS, rc);

  ExecuteMeter primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 0);  // f32
  testActionFn.parameter_push_back_meter_array(&meter_array);
  testActionFn.parameter_push_back_const(Data(16u));  // idx

  const Field &fdst = phv->get_field(testHeader1, 0);

  // send 5 packets very quickly, it is less than the burst size, so all packets
  // should be marked GREEN
  for (int i = 0; i < 5; i++) {
      testActionFnEntry(pkt.get());
      ASSERT_EQ(GREEN, fdst.get_uint());
  }
  // after the burst size, packets should be marked RED
  for (int i = 0; i < 5; i++) {
      testActionFnEntry(pkt.get());
      ASSERT_EQ(RED, fdst.get_uint());
  }
}

TEST_F(ActionsTest, WritePacketRegister) {
  const uint64_t v = 12345u;
  const size_t idx = 0u;

  WritePacketRegister primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_const(Data(v));

  pkt->set_register(idx, 0u);
  ASSERT_EQ(0u, pkt->get_register(idx));

  testActionFnEntry(pkt.get());

  ASSERT_EQ(v, pkt->get_register(idx));
}

TEST_F(ActionsTest, HeaderUnion) {
  HeaderUnionAsParameter primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_header_union(testHeaderUnion);

  testActionFnEntry(pkt.get());

  EXPECT_EQ("test_union", primitive.get_union_name());
}

TEST_F(ActionsTest, ExpressionHeader) {
  RemoveHeader primitive;
  testActionFn.push_back_primitive(&primitive);

  std::unique_ptr<Expression> expr(new Expression());
  expr->push_back_load_header(testHeader2);
  expr->build();
  testActionFn.parameter_push_back_expression(
      std::move(expr), ExprType::HEADER);

  auto &hdr2 = phv->get_header(testHeader2);
  hdr2.mark_valid();
  ASSERT_TRUE(hdr2.is_valid());

  testActionFnEntry(pkt.get());
  EXPECT_FALSE(hdr2.is_valid());
}

TEST_F(ActionsTest, ExpressionDataLV) {
  const uint64_t v = 12345u;

  Set primitive;
  testActionFn.push_back_primitive(&primitive);

  std::unique_ptr<Expression> expr(new Expression());
  expr->push_back_load_header_stack(testHeaderStack);
  expr->push_back_load_const(Data(1));  // testHeaderS1
  expr->push_back_op(ExprOpcode::DEREFERENCE_HEADER_STACK);
  expr->push_back_access_field(3);  // f16
  expr->build();
  testActionFn.parameter_push_back_expression(std::move(expr), ExprType::DATA);

  testActionFn.parameter_push_back_const(Data(v));

  const auto &f = phv->get_field(testHeaderS1, 3);  // testHeaderS1.f16
  ASSERT_NE(f.get<uint64_t>(), v);

  testActionFnEntry(pkt.get());
  EXPECT_EQ(f.get<uint64_t>(), v);
}

TEST_F(ActionsTest, Jump) {
  auto primitive_if = ActionOpcodesMap::get_instance()->get_primitive(
      "_jump_if_zero");
  ASSERT_NE(nullptr, primitive_if);
  auto primitive_else = ActionOpcodesMap::get_instance()->get_primitive(
      "_jump");
  ASSERT_NE(nullptr, primitive_else);
  Set primitive_set;

  // this implements the following code:
  // if (hdr1.f8)           0
  //   hdr1.f32 = 0xaa;     1
  // else                   2
  //   hdr1.f32 = 0xbb;     3
  testActionFn.push_back_primitive(primitive_if.get());
  testActionFn.parameter_push_back_field(testHeader1, 2);  // f8
  testActionFn.parameter_push_back_const(Data(3));
  testActionFn.push_back_primitive(&primitive_set);
  testActionFn.parameter_push_back_field(testHeader1, 0);  // f32
  testActionFn.parameter_push_back_const(Data(0xaa));
  testActionFn.push_back_primitive(primitive_else.get());
  testActionFn.parameter_push_back_const(Data(4));
  testActionFn.push_back_primitive(&primitive_set);
  testActionFn.parameter_push_back_field(testHeader1, 0);  // f32
  testActionFn.parameter_push_back_const(Data(0xbb));

  auto &f8 = phv->get_field(testHeader1, 2);
  auto &f32 = phv->get_field(testHeader1, 0);

  f8.set(0);
  testActionFnEntry(pkt.get());
  EXPECT_EQ(0xbb, f32.get<int>());

  f8.set(1);
  testActionFnEntry(pkt.get());
  EXPECT_EQ(0xaa, f32.get<int>());
}

template <typename Primitive>
class ActionsStringParamTest : public ActionsTest {
 protected:
  Primitive primitive;
};

using SaveStringTypes = ::testing::Types<SaveString, SaveCString>;
TYPED_TEST_SUITE(ActionsStringParamTest, SaveStringTypes);

TYPED_TEST(ActionsStringParamTest, Basic) {
  const std::string testString("testString");
  this->testActionFn.push_back_primitive(&this->primitive);
  this->testActionFn.parameter_push_back_string(testString);
  this->testActionFnEntry(this->pkt.get());
  ASSERT_EQ(testString, this->primitive.get_saved_string());
}

TEST_F(ActionsTest, TwoPrimitives) {
  SetField primitive;
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader1, 3);  // f16
  testActionFn.parameter_push_back_field(testHeader1, 0);  // f32
  testActionFn.push_back_primitive(&primitive);
  testActionFn.parameter_push_back_field(testHeader2, 3);  // f16
  testActionFn.parameter_push_back_field(testHeader2, 0);  // f32

  Field &src1 = phv->get_field(testHeader1, 0);  // 32
  Field &src2 = phv->get_field(testHeader2, 0);  // 32
  src1.set(0xaba); src2.set(0xaba);

  Field &dst1 = phv->get_field(testHeader1, 3);  // f16
  Field &dst2 = phv->get_field(testHeader2, 3);  // f16
  dst1.set(0); dst2.set(0);

  ASSERT_EQ(0u, dst1.get_uint());
  ASSERT_EQ(0u, dst2.get_uint());

  testActionFnEntry(pkt.get());

  ASSERT_EQ(0xabau, dst1.get_uint());
  ASSERT_EQ(0xabau, dst2.get_uint());
}

extern bool WITH_VALGRIND;  // defined in main.cpp

// added this test after I found a race condition when the same action primitive
// is executed by 2 different threads
TEST_F(ActionsTest, ConcurrentPrimitiveExecution) {
  uint64_t base = 100;
  uint64_t size = 65536;  // 16 bits

  BufBuilder builder;
  builder.push_back_field(testHeader1, 0);
  builder.push_back_field(testHeader1, 4);
  NamedCalculation calculation("test_calculation", 0, builder, "xxh64");

  auto primitive = ActionOpcodesMap::get_instance()->get_primitive(
      "ModifyFieldWithHashBasedOffset");

  testActionFn.push_back_primitive(primitive.get());
  testActionFn.parameter_push_back_field(testHeader2, 3);  // f16
  testActionFn.parameter_push_back_const(Data(base));
  testActionFn.parameter_push_back_calculation(&calculation);
  testActionFn.parameter_push_back_const(Data(size));

  unsigned int expected = (base + calculation.output(*pkt)) % size;

  auto action_loop = [this, expected](size_t iters, ActionFnEntry &entry) {
    for (size_t i = 0; i < iters; i++) {
      auto pkt = std::unique_ptr<Packet>(new Packet(
          Packet::make_new(phv_source.get())));
      entry(pkt.get());
      ASSERT_EQ(expected, pkt->get_phv()->get_field(testHeader2, 3).get_uint());
    }
  };

  const size_t iterations = WITH_VALGRIND ? 50000u : 1000000u;

  std::thread t1(action_loop, iterations, std::ref(testActionFnEntry));
  std::thread t2(action_loop, iterations, std::ref(testActionFnEntry));
  t1.join(); t2.join();
}

// added this test after I found a deadlock when an action function accessing a
// register was executed by 2 different threads (the std::unique_lock was
// accessed by the 2 threads...)
// the register tests below were not enough to detect this because they use 2
// different action functions
TEST_F(ActionsTest, ConcurrentRegisterPrimitiveExecution) {
  constexpr size_t register_size = 256;
  constexpr int register_bw = 128;
  RegisterArray register_array("register_test", 0, register_size, register_bw);

  auto primitive = ActionOpcodesMap::get_instance()->get_primitive("Set");

  testActionFn.push_back_primitive(primitive.get());
  testActionFn.parameter_push_back_register_ref(&register_array, 12);
  testActionFn.parameter_push_back_const(Data(0xabababab));

  auto action_loop = [this](size_t iters, ActionFnEntry &entry) {
    for (size_t i = 0; i < iters; i++) {
      auto pkt = std::unique_ptr<Packet>(new Packet(
          Packet::make_new(phv_source.get())));
      entry(pkt.get());
    }
  };

  const size_t iterations = WITH_VALGRIND ? 50000u : 1000000u;

  std::thread t1(action_loop, iterations, std::ref(testActionFnEntry));
  std::thread t2(action_loop, iterations, std::ref(testActionFnEntry));
  t1.join(); t2.join();
}

TEST_F(ActionsTest, UniquePrimitivesForEachP4Objects) {
  // NOLINTNEXTLINE(whitespace/line_length)
  std::istringstream first_is("{\"actions\":[{\"name\":\"nop\",\"id\":2,\"runtime_data\":[],\"primitives\":[{\"op\":\"_nop\",\"parameters\":[]}]}]}");
  std::stringstream first_os;
  P4Objects first_objects(first_os);
  LookupStructureFactory first_factory;
  ASSERT_EQ(0, first_objects.init_objects(&first_is, &first_factory));

  // NOLINTNEXTLINE(whitespace/line_length)
  std::istringstream second_is("{\"actions\":[{\"name\":\"nop\",\"id\":2,\"runtime_data\":[],\"primitives\":[{\"op\":\"_nop\",\"parameters\":[]}]}]}");
  std::stringstream second_os;
  P4Objects second_objects(second_os);
  LookupStructureFactory second_factory;
  ASSERT_EQ(0, second_objects.init_objects(&second_is, &second_factory));

  // check primitives are unique across p4objects instances
  ASSERT_NE(first_objects.get_primitive(std::string("_nop")),
            second_objects.get_primitive(std::string("_nop")));

  // check only one copy of a primitive for one p4objects instance
  ASSERT_EQ(first_objects.get_primitive(std::string("_nop")),
            first_objects.get_primitive(std::string("_nop")));
}

class ActionsTestRegisterProtection : public ActionsTest {
 protected:
  static constexpr size_t register_size = 1024;
  static constexpr int register_bw = 16;

  RegisterArray register_array_1;
  ActionFn testActionFn_2;
  ActionFnEntry testActionFnEntry_2;

  ActionsTestRegisterProtection()
      : ActionsTest(),
        register_array_1("register_test_1", 0, register_size, register_bw),
        testActionFn_2("test_action_2", 1, 0),
        testActionFnEntry_2(&testActionFn_2) { }

  void configure_one_action(ActionFn *action_fn,
                            RegisterArray *register_array,
                            RegisterArrayWait *primitive) {
    action_fn->push_back_primitive(primitive);
    action_fn->parameter_push_back_register_array(register_array);
  }
};

TEST_F(ActionsTestRegisterProtection, Sequential) {
  RegisterProtectionGate first_gate, second_gate;
  RegisterArrayWait first(&first_gate), second(&second_gate);
  RegisterLockProbe probe(register_array_1);
  configure_one_action(&testActionFn, &register_array_1, &first);
  configure_one_action(&testActionFn_2, &register_array_1, &second);
  EXPECT_TRUE(probe.can_acquire());
  auto pkt_2 = std::unique_ptr<Packet>(new Packet(
      Packet::make_new(phv_source.get())));

  RegisterProtectionWorkers workers({&first_gate, &second_gate});
  workers.start([this] { testActionFnEntry(pkt.get()); });
  const bool first_entered = first_gate.wait_for_entries(1);
  EXPECT_TRUE(first_entered) << "First action did not enter its primitive";
  if (first_entered) {
    // The primitive has entered; only the action's register lock can prevent
    // this independent probe from acquiring the array mutex.
    EXPECT_FALSE(probe.can_acquire()) << "Action did not hold register lock";
    workers.start([this, &pkt_2] { testActionFnEntry_2(pkt_2.get()); });
  }
  first_gate.release();
  workers.join_first();  // no other action can mask the second lock probe
  const bool second_entered = second_gate.wait_for_entries(1);
  EXPECT_TRUE(second_entered) << "Second action did not enter its primitive";
  if (second_entered) {
    EXPECT_FALSE(probe.can_acquire()) << "Second action did not hold lock";
  }
  second_gate.release();
  workers.join();
  EXPECT_FALSE(workers.had_exception());
  EXPECT_TRUE(probe.can_acquire());
  EXPECT_EQ(1u, register_array_1.at(0).get_uint());
}

TEST_F(ActionsTestRegisterProtection, Parallel) {
  RegisterArray register_array_2("register_test_2", 1,
                                 register_size, register_bw);
  RegisterProtectionGate gate;
  RegisterArrayWait first(&gate), second(&gate);
  configure_one_action(&testActionFn, &register_array_1, &first);
  configure_one_action(&testActionFn_2, &register_array_2, &second);
  auto pkt_2 = std::unique_ptr<Packet>(new Packet(
      Packet::make_new(phv_source.get())));

  RegisterProtectionWorkers workers({&gate});
  workers.start([this] { testActionFnEntry(pkt.get()); });
  workers.start([this, &pkt_2] { testActionFnEntry_2(pkt_2.get()); });
  // Both must enter before either leaves. A global lock prevents progress;
  // the bounded wait diagnoses that regression without stranding workers.
  EXPECT_TRUE(gate.wait_for_entries(2))
      << "Independent register arrays did not execute concurrently";
  gate.release();
  workers.join();
  EXPECT_FALSE(workers.had_exception());
  EXPECT_EQ(1u, register_array_1.at(0).get_uint());
  EXPECT_EQ(1u, register_array_2.at(0).get_uint());
}

TEST_F(ActionsTestRegisterProtection, SequentialAdvanced) {
  RegisterArray register_array_2("register_test_2", 1,
                                 register_size, register_bw);
  RegisterProtectionGate first_gate, second_gate;
  RegisterArrayWait first(&first_gate);
  RegisterSetWait second(&second_gate);
  RegisterLockProbe source_probe(register_array_1);
  RegisterLockProbe destination_probe(register_array_2);
  configure_one_action(&testActionFn, &register_array_1, &first);

  // array_2[array_1[3] + 1] = 0xab must lock both arrays, even though
  // array_1 is referenced only by the generated-index expression.
  std::unique_ptr<ArithExpression> expr_idx(new ArithExpression());
  expr_idx->push_back_load_const(Data(1));
  expr_idx->push_back_load_register_ref(&register_array_1, 3);
  expr_idx->push_back_op(ExprOpcode::ADD);
  expr_idx->build();

  testActionFn_2.push_back_primitive(&second);
  testActionFn_2.parameter_push_back_register_gen(&register_array_2,
                                                  std::move(expr_idx));
  testActionFn_2.parameter_push_back_const(Data(0xab));

  register_array_1.at(3).set(1);
  register_array_2.at(2).set(0);
  EXPECT_TRUE(source_probe.can_acquire());
  EXPECT_TRUE(destination_probe.can_acquire());
  auto pkt_2 = std::unique_ptr<Packet>(new Packet(
      Packet::make_new(phv_source.get())));

  RegisterProtectionWorkers workers({&first_gate, &second_gate});
  workers.start([this] { testActionFnEntry(pkt.get()); });
  const bool first_entered = first_gate.wait_for_entries(1);
  EXPECT_TRUE(first_entered) << "First action did not enter its primitive";
  if (first_entered) {
    EXPECT_FALSE(source_probe.can_acquire())
        << "First action did not hold source register lock";
  }
  // Explicit register locking and generated-index access must use the same
  // mutex. The second action may proceed once both holders release it.
  first_gate.release();
  {
    auto lock = register_array_1.unique_lock();
    workers.start([this, &pkt_2] { testActionFnEntry_2(pkt_2.get()); });
    EXPECT_EQ(1u, register_array_1.at(3).get_uint());
  }
  const bool second_entered = second_gate.wait_for_entries(1);
  EXPECT_TRUE(second_entered) << "Indexed action did not enter its primitive";
  if (second_entered) {
    EXPECT_FALSE(source_probe.can_acquire())
        << "Indexed action did not hold source register lock";
    EXPECT_FALSE(destination_probe.can_acquire())
        << "Indexed action did not hold destination register lock";
  }
  second_gate.release();
  workers.join();
  EXPECT_FALSE(workers.had_exception());
  ASSERT_EQ(0xabu, register_array_2.at(2).get_uint());
  EXPECT_TRUE(source_probe.can_acquire());
  EXPECT_TRUE(destination_probe.can_acquire());
}
