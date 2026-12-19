// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <bm/bm_sim/logger.h>

#include <bm/spdlog/sinks/null_sink.h>
#include <bm/spdlog/sinks/ostream_sink.h>
#include <bm/spdlog/sinks/rotating_file_sink.h>
#include <bm/spdlog/sinks/stdout_sinks.h>

#include <iosfwd>
#include <memory>
#include <string>

namespace bm {

spdlog::logger *Logger::logger = nullptr;

void
Logger::drop_logger() {
  spdlog::drop("bmv2");
  logger = nullptr;
}

void
Logger::set_logger_console() {
  drop_logger();
  auto logger_ = spdlog::stdout_logger_mt("bmv2");
  logger = logger_.get();
  set_pattern();
  logger_->set_level(to_spd_level(LogLevel::DEBUG));
}

void
Logger::set_logger_file(const std::string &filename, bool force_flush,
                        size_t max_size, size_t max_files) {
  drop_logger();
  auto logger_ = spdlog::rotating_logger_mt("bmv2", filename + ".txt",
                                            max_size, max_files);
  if (force_flush) logger_->flush_on(spdlog::level::trace);
  logger = logger_.get();
  set_pattern();
  logger_->set_level(to_spd_level(LogLevel::DEBUG));
}

void
Logger::set_logger_ostream(std::ostream &os) {
  drop_logger();
  auto sink = std::make_shared<spdlog::sinks::ostream_sink_mt>(os);
  auto logger_ = std::make_shared<spdlog::logger>("bmv2", sink);
  spdlog::register_logger(logger_);
  logger = logger_.get();
  set_pattern();
  logger_->set_level(to_spd_level(LogLevel::DEBUG));
}

void
Logger::set_pattern() {
  if (logger != nullptr) {
    logger->set_pattern("[%H:%M:%S.%e] [%n] [%L] [thread %t] %v");
  }
}

void
Logger::unset_logger() {
  drop_logger();
  init_logger();
}

spdlog::logger *
Logger::init_logger() {
  if (logger != nullptr) return logger;
  auto existing = spdlog::get("bmv2");
  if (existing) {
    logger = existing.get();
    return logger;
  }
  auto null_sink = std::make_shared<spdlog::sinks::null_sink_mt>();
  auto null_logger = std::make_shared<spdlog::logger>("bmv2", null_sink);
  spdlog::register_logger(null_logger);
  logger = null_logger.get();
  return logger;
}

void
Logger::set_log_level(LogLevel level) {
  spdlog::logger *logger = get();
  if (logger != nullptr) {
    logger->set_level(to_spd_level(level));
  }
}

spdlog::level::level_enum
Logger::to_spd_level(LogLevel level) {
  namespace spdL = spdlog::level;
  switch (level) {
    case LogLevel::TRACE: return spdL::trace;
    case LogLevel::DEBUG: return spdL::debug;
    case LogLevel::INFO: return spdL::info;
    // spdlog has no "notice" level: the next higher level is "warn"
    case LogLevel::NOTICE: return spdL::warn;
    case LogLevel::WARN: return spdL::warn;
    case LogLevel::ERROR: return spdL::err;
    case LogLevel::CRITICAL: return spdL::critical;
    // spdlog has no level above "critical"
    case LogLevel::ALERT: return spdL::off;
    case LogLevel::EMERG: return spdL::off;
    case LogLevel::OFF: return spdL::off;
    default: return spdL::off;
  }
}

}  // namespace bm
