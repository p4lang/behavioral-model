// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <gtest/gtest.h>

#include <bm/bm_sim/actions.h>
#include <bm/bm_sim/packet.h>
#include <bm/bm_sim/phv.h>
#include <bm/bm_sim/phv_source.h>

#include <memory>
#include <string>
#include <vector>

#include "externs/psa_meter.h"

using namespace bm;

namespace {

// PSA_MeterColor_t values (psa.p4)
constexpr unsigned int RED = 0;
constexpr unsigned int GREEN = 1;
constexpr unsigned int YELLOW = 2;

// Calls the color-aware Meter.execute(index, color) of psa_switch through the
// "_Meter_execute_color_aware" extern method primitive.
class PSA_MeterColorAwareTest : public ::testing::Test {
 protected:
  HeaderType meta_type{"meta_t", 0};
  PHVFactory phv_factory;
  std::unique_ptr<PHVSourceIface> phv_source{
      PHVSourceIface::make_phv_source()};
  std::unique_ptr<Packet> packet{nullptr};
  psa::PSA_Meter meter;

  void SetUp() override {
    meta_type.push_back_field("color", 32);
    phv_factory.push_back_header("meta", 0, meta_type, true);
    phv_source->set_phv_factory(0, &phv_factory);
    packet = std::unique_ptr<Packet>(new Packet(Packet::make_new(
        64, PacketBuffer(128), phv_source.get())));

    meter._register_attributes();
    meter._set_attribute<Data>("n_meters", Data(4));
    meter._set_attribute<std::string>("type", "packets");
    meter._set_attribute<Data>("rate_count", Data(2));
    meter._set_name_and_id("test_meter", 0);
    meter.init();
  }

  Field &color() { return packet->get_phv()->get_field(0, 0); }

  // meta.color = meter.execute(index, pre_color)
  unsigned int execute(size_t index, unsigned int pre_color) {
    auto primitive = ActionOpcodesMap::get_instance()->get_primitive(
        "_Meter_execute_color_aware");
    EXPECT_NE(nullptr, primitive);
    if (!primitive) return 0xff;
    ActionFn fn("execute", 0, 0);
    fn.push_back_primitive(primitive.get());
    fn.parameter_push_back_extern_instance(&meter);
    fn.parameter_push_back_const(Data(index));
    fn.parameter_push_back_const(Data(pre_color));
    fn.parameter_push_back_field(0, 0);
    ActionFnEntry entry(&fn);
    entry(packet.get());
    return color().get<unsigned int>();
  }

  // rates as {committed, peak}, in packets per microsecond
  void set_rates(size_t index, double rate, size_t burst) {
    std::vector<Meter::rate_config_t> rates = {
        Meter::rate_config_t::make(rate, burst),
        Meter::rate_config_t::make(rate, burst)};
    ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
              meter.get_meter(index).set_rates(rates));
  }
};

}  // namespace

// A meter that is not configured does not change the color of the packet.
TEST_F(PSA_MeterColorAwareTest, Unconfigured) {
  EXPECT_EQ(GREEN, execute(0, GREEN));
  EXPECT_EQ(YELLOW, execute(0, YELLOW));
  EXPECT_EQ(RED, execute(0, RED));
}

// A meter with tokens to spare keeps the pre-color.
TEST_F(PSA_MeterColorAwareTest, KeepsPreColor) {
  set_rates(1, 1000.0, 1000);
  EXPECT_EQ(GREEN, execute(1, GREEN));
  EXPECT_EQ(YELLOW, execute(1, YELLOW));
  EXPECT_EQ(RED, execute(1, RED));
}

// A meter that runs out of tokens marks the packet RED, whatever the
// pre-color (RFC 2698).
TEST_F(PSA_MeterColorAwareTest, ExhaustedMeterGivesRed) {
  // one token in each bucket and (almost) no refill
  set_rates(2, 1e-9, 1);
  EXPECT_EQ(GREEN, execute(2, GREEN));  // uses the tokens
  EXPECT_EQ(RED, execute(2, GREEN));
  EXPECT_EQ(RED, execute(2, YELLOW));
}

// A RED packet takes no tokens, and a YELLOW packet takes tokens from the
// peak bucket only (RFC 2698).
TEST_F(PSA_MeterColorAwareTest, PreColorTokens) {
  // committed bucket of 1 token, peak bucket of 2, (almost) no refill
  std::vector<Meter::rate_config_t> rates = {
      Meter::rate_config_t::make(1e-9, 1), Meter::rate_config_t::make(1e-9, 2)};
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            meter.get_meter(0).set_rates(rates));
  ASSERT_EQ(Meter::MeterErrorCode::SUCCESS,
            meter.get_meter(1).set_rates(rates));

  EXPECT_EQ(RED, execute(0, RED));
  EXPECT_EQ(GREEN, execute(0, GREEN));

  EXPECT_EQ(YELLOW, execute(1, YELLOW));
  EXPECT_EQ(GREEN, execute(1, GREEN));
  EXPECT_EQ(RED, execute(1, GREEN));  // the peak bucket is empty
}

TEST_F(PSA_MeterColorAwareTest, OutOfBoundsIndex) {
  color().set(0xab);
  execute(10, GREEN);
  EXPECT_EQ(0xabu, color().get<unsigned int>());
}
