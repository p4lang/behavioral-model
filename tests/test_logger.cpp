// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <bm/bm_sim/logger.h>
#include <bm/bm_sim/options_parse.h>
#include <bm/bm_sim/source_info.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

using bm::Logger;

namespace fs = std::filesystem;

namespace {

// Logs one message for each level that bmv2 uses, and returns the short names
// of the levels which were logged
std::string logged_levels(Logger::LogLevel level) {
  std::ostringstream os;
  Logger::set_logger_ostream(os);
  Logger::set_log_level(level);
  Logger::get()->trace("msg");
  Logger::get()->debug("msg");
  Logger::get()->info("msg");
  Logger::get()->warn("msg");
  Logger::get()->error("msg");
  Logger::get()->critical("msg");
  Logger::unset_logger();

  std::string levels;
  std::istringstream is(os.str());
  for (std::string line; std::getline(is, line);) {
    std::smatch m;
    if (std::regex_search(line, m, std::regex(R"(\[bmv2\] \[(.)\])")))
      levels += m[1];
  }
  return levels;
}

std::string read_file(const fs::path &path) {
  std::ifstream is(path);
  return std::string(std::istreambuf_iterator<char>(is), {});
}

}  // namespace

TEST(Logger, Pattern) {
  std::ostringstream os;
  Logger::set_logger_ostream(os);
  Logger::get()->error("port {} is {}", 3, "down");
  Logger::unset_logger();
  const std::regex expected(
      R"(\[\d\d:\d\d:\d\d\.\d{3}\] \[bmv2\] \[E\] \[thread \d+\] )"
      R"(port 3 is down\n)");
  EXPECT_TRUE(std::regex_match(os.str(), expected)) << os.str();
}

TEST(Logger, LogLevel) {
  using LogLevel = Logger::LogLevel;
  EXPECT_EQ("TDIWEC", logged_levels(LogLevel::TRACE));
  EXPECT_EQ("DIWEC", logged_levels(LogLevel::DEBUG));
  EXPECT_EQ("IWEC", logged_levels(LogLevel::INFO));
  EXPECT_EQ("WEC", logged_levels(LogLevel::NOTICE));
  EXPECT_EQ("WEC", logged_levels(LogLevel::WARN));
  EXPECT_EQ("EC", logged_levels(LogLevel::ERROR));
  EXPECT_EQ("C", logged_levels(LogLevel::CRITICAL));
  EXPECT_EQ("", logged_levels(LogLevel::ALERT));
  EXPECT_EQ("", logged_levels(LogLevel::EMERG));
  EXPECT_EQ("", logged_levels(LogLevel::OFF));
}

#if defined(BM_LOG_DEBUG_ON) && defined(BM_LOG_TRACE_ON)

namespace {

// Has the methods that the BMLOG_*_PKT macros call
struct TestPacket {
  std::string get_unique_id() const {
    id_calls++;
    return "7.1";
  }
  int get_context() const { return 2; }

  mutable int id_calls{0};
};

}  // namespace

class LoggerMacrosTest : public ::testing::Test {
 protected:
  void SetUp() override {
    Logger::set_logger_ostream(os);
    Logger::get()->set_pattern("%L %v");
  }

  void TearDown() override { Logger::unset_logger(); }

  // Logs with each macro, and returns the output
  std::string log_all(Logger::LogLevel level) {
    const bm::SourceInfo source_info("prog.p4", 12, 3, "x = 1");
    const bm::SourceInfo *no_source_info = nullptr;
    auto arg = [this]() { return ++arg_calls; };
    Logger::set_log_level(level);
    BMLOG_DEBUG("debug {}", arg());
    BMLOG_DEBUG_PKT(pkt, "debug pkt {}", arg());
    BMLOG_TRACE("trace {}", arg());
    BMLOG_TRACE_PKT(pkt, "trace pkt {}", arg());
    BMLOG_TRACE_SI_PKT(pkt, (&source_info), "trace si {}", arg());
    BMLOG_TRACE_SI_PKT(pkt, no_source_info, "trace si {}", arg());
    return os.str();
  }

  std::ostringstream os;
  TestPacket pkt;
  int arg_calls{0};
};

TEST_F(LoggerMacrosTest, Trace) {
  EXPECT_EQ("D debug 1\n"
            "D [7.1] [cxt 2] debug pkt 2\n"
            "T trace 3\n"
            "T [7.1] [cxt 2] trace pkt 4\n"
            "T [7.1] [cxt 2] prog.p4(12) trace si 5\n"
            "T [7.1] [cxt 2] trace si 6\n",
            log_all(Logger::LogLevel::TRACE));
  EXPECT_EQ(6, arg_calls);
  EXPECT_EQ(4, pkt.id_calls);
}

// The arguments of messages below the log level are not evaluated
TEST_F(LoggerMacrosTest, Debug) {
  EXPECT_EQ("D debug 1\n"
            "D [7.1] [cxt 2] debug pkt 2\n",
            log_all(Logger::LogLevel::DEBUG));
  EXPECT_EQ(2, arg_calls);
  EXPECT_EQ(1, pkt.id_calls);
}

TEST_F(LoggerMacrosTest, Info) {
  EXPECT_EQ("", log_all(Logger::LogLevel::INFO));
  EXPECT_EQ(0, arg_calls);
  EXPECT_EQ(0, pkt.id_calls);
}

// The backtrace of spdlog also has the messages below the log level
TEST_F(LoggerMacrosTest, Backtrace) {
  Logger::get()->enable_backtrace(6);
  EXPECT_EQ("", log_all(Logger::LogLevel::INFO));
  Logger::get()->dump_backtrace();
  EXPECT_NE(std::string::npos, os.str().find("D debug 1\n"));
  EXPECT_NE(std::string::npos, os.str().find("T trace 3\n"));
}

#endif  // BM_LOG_DEBUG_ON && BM_LOG_TRACE_ON

class LoggerFileTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir = fs::temp_directory_path() /
        fs::path("bm_test_logger_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directory(dir);
  }

  void TearDown() override {
    Logger::unset_logger();
    fs::remove_all(dir);
  }

  fs::path dir;
};

// The logger adds the extension ".txt" to the file name
TEST_F(LoggerFileTest, FileName) {
  Logger::set_logger_file((dir / "switch.log").string(), true);
  Logger::get()->error("msg");
  // "force_flush" is set, so the message is already in the file
  EXPECT_NE(std::string::npos, read_file(dir / "switch.log.txt").find("msg"));
  EXPECT_FALSE(fs::exists(dir / "switch.log"));
}

TEST_F(LoggerFileTest, Append) {
  for (const char *msg : {"first", "second"}) {
    Logger::set_logger_file((dir / "log").string());
    Logger::get()->error(msg);
    Logger::unset_logger();
  }
  const auto content = read_file(dir / "log.txt");
  EXPECT_NE(std::string::npos, content.find("first"));
  EXPECT_NE(std::string::npos, content.find("second"));
}

TEST_F(LoggerFileTest, Rotation) {
  // every message is longer than half of the maximum size, so that each file
  // has one message
  Logger::set_logger_file((dir / "log").string(), true, 100, 2);
  for (int i = 0; i < 4; i++)
    Logger::get()->error("msg {} {}", i, std::string(50, 'x'));
  EXPECT_NE(std::string::npos, read_file(dir / "log.txt").find("msg 3"));
  EXPECT_NE(std::string::npos, read_file(dir / "log.1.txt").find("msg 2"));
  EXPECT_NE(std::string::npos, read_file(dir / "log.2.txt").find("msg 1"));
  EXPECT_FALSE(fs::exists(dir / "log.3.txt"));
}

// spdlog limits the number of rotated files, so the options parser checks
// --log-file-max-files
TEST(LoggerDeathTest, MaxFilesOption) {
  auto parse = [](const std::string &max_files) {
    std::vector<std::string> args = {"bmv2", "--no-p4", "--log-file", "log",
                                     "--log-file-max-files", max_files};
    std::vector<char *> argv;
    for (auto &arg : args) argv.push_back(arg.data());
    bm::OptionsParser parser;
    parser.parse(static_cast<int>(argv.size()), argv.data(), nullptr,
                 std::cerr);
    return parser.log_max_files;
  };
  EXPECT_EQ(200000u, parse("200000"));
  EXPECT_EXIT(parse("200001"), ::testing::ExitedWithCode(1),
              "--log-file-max-files must be at most 200000");
}
