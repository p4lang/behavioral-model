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

//! @file logger.h
//! Provides logging facilities for bmv2 and targets written using bmv2 We
//! currently used the <a href="https://github.com/gabime/spdlog">spdlog</a> as
//! the logging backend so this module is just a wrapper around the spdlog
//! framework.
//!
//! The preferred way to log messages is using the logging macros:
//!   - BMLOG_DEBUG(), or BMLOG_DEBUG_PKT() for messages regarding a specific
//! packet
//!   - BMLOG_TRACE(), or BMLOG_TRACE_PKT() for messages regarding a specific
//! packet

#ifndef BM_BM_SIM_LOGGER_H_
#define BM_BM_SIM_LOGGER_H_

#include <bm/config.h>
#include <bm/spdlog/spdlog.h>

#include <iosfwd>
#include <string>

namespace bm {

//! Provides logging for bmv2.
//!
//! Log messages follow the following pattern:
//! `<time> bmv2 <msg level> <thread id> <MSG>`
//!
//! Usage:
//! @code
//! Logger::get()->info("Hi");
//! Logger::get()->debug("This is bmv2 amd my name is {}", name_str);
//! Logger::get()->error("An error? never!");
//! @endcode
//! However, the preferred way to log messages is using the logging macros:
//!   - BMLOG_DEBUG(), or BMLOG_DEBUG_PKT() for messages regarding a specific
//! packet
//!   - BMLOG_TRACE(), or BMLOG_TRACE_PKT() for messages regarding a specific
//! packet
//!
//! To log an object of a class that only has an `operator<<`, such as Data,
//! include `bm/spdlog/fmt/ostr.h` and use `fmt::streamed(obj)`.
class Logger {
 public:
  //! Different log levels
  enum class LogLevel {
    TRACE, DEBUG, INFO, NOTICE, WARN, ERROR, CRITICAL, ALERT, EMERG, OFF
  };

 public:
  //! Get an instance of the logger. It actually returns a pointer to a spdlog
  //! logger instance.
  //! Usage:
  //! @code
  //! Logger::get()->info("Hi");
  //! Logger::get()->debug("This is bmv2 amd my name is {}", name_str);
  //! Logger::get()->error("An error? never!");
  //! @endcode
  //!
  //! See the <a href="https://github.com/gabime/spdlog">spdlog</a>
  //! documentation for more advanced usage.
  static spdlog::logger *get() {
    if (logger == nullptr) {
      return init_logger();
    }
    return logger;
  }

  //! Returns true if the given level meets the log level, or if the backtrace
  //! of spdlog is enabled, which also keeps messages below the log level.
  //! BMLOG_DEBUG and BMLOG_TRACE check this before they evaluate their
  //! arguments, which can be costly to build (e.g. a table entry as a string).
  static bool should_log(spdlog::level::level_enum level) {
    const auto *l = get();
    return l->should_log(level) || l->should_backtrace();
  }

  //! Set the log level. Messages with a lesser level will not be logged.
  static void set_log_level(LogLevel level);

  //! Log all messages to stdout.
  static void set_logger_console();

  //! Log all messages to the file `<filename>.txt`. If \p force_flush is true,
  //! the logger will flush to disk after every log message. \p max_size is the
  //! maximum size of a single log file in bytes before rotation. \p max_files
  //! is the number of rotated backup files to keep.
  static void set_logger_file(const std::string &filename,
                              bool force_flush = false,
                              size_t max_size = 1024 * 1024 * 5,
                              size_t max_files = 3);

  //! Log all messages to the given output stream. Mostly used for testing.
  // NOLINTNEXTLINE(runtime/references)
  static void set_logger_ostream(std::ostream &os);

  static void unset_logger();

 private:
  static void drop_logger();

  static spdlog::logger *init_logger();

  static spdlog::level::level_enum to_spd_level(LogLevel level);

  static void set_pattern();

 private:
  static spdlog::logger *logger;
};

}  // namespace bm

#ifdef BM_LOG_DEBUG_ON
//! Preferred way (because can be disabled at compile time) to log a debug
//! message. Is enabled by preprocessor BM_LOG_DEBUG_ON. The arguments are only
//! evaluated if the logger accepts debug messages.
#define BMLOG_DEBUG(...)                          \
  (bm::Logger::should_log(::spdlog::level::debug) \
       ? bm::Logger::get()->debug(__VA_ARGS__)    \
       : static_cast<void>(0));
#else
#define BMLOG_DEBUG(...)
#endif

#ifdef BM_LOG_TRACE_ON
//! Preferred way (because can be disabled at compile time) to log a trace
//! message. Is enabled by preprocessor BM_LOG_TRACE_ON. The arguments are only
//! evaluated if the logger accepts trace messages.
#define BMLOG_TRACE(...)                          \
  (bm::Logger::should_log(::spdlog::level::trace) \
       ? bm::Logger::get()->trace(__VA_ARGS__)    \
       : static_cast<void>(0));
#else
#define BMLOG_TRACE(...)
#endif

//! Same as for BMLOG_DEBUG but for messages regarding a specific packet. Will
//! automatically print the packet id and packet context, along with your
//! message.
#define BMLOG_DEBUG_PKT(pkt, s, ...)                     \
  BMLOG_DEBUG("[{}] [cxt {}] " s, (pkt).get_unique_id(), \
              (pkt).get_context(), ##__VA_ARGS__)
//! Same as for BMLOG_TRACE but for messages regarding a specific packet. Will
//! automatically print the packet id and packet context, along with your
//! message.
#define BMLOG_TRACE_PKT(pkt, s, ...)                     \
  BMLOG_TRACE("[{}] [cxt {}] " s, (pkt).get_unique_id(), \
              (pkt).get_context(), ##__VA_ARGS__)
//! Same as BMLOG_TRACE_PKT except it takes a pointer to a SourceInfo
//! object, and if non-NULL, include its data in the output.
#define BMLOG_TRACE_SI_PKT(pkt, source_info, s, ...)       \
  BMLOG_TRACE("[{}] [cxt {}] {}" s, (pkt).get_unique_id(), \
              (pkt).get_context(),                         \
              (source_info == nullptr) ? ""                \
                : (source_info->to_string() + " "),        \
              ##__VA_ARGS__)

#define BMLOG_ERROR(...) bm::Logger::get()->error(__VA_ARGS__)

#define BMLOG_ERROR_PKT(pkt, s, ...)                                    \
  bm::Logger::get()->error("[{}] [cxt {}] " s, (pkt).get_unique_id(),   \
                           (pkt).get_context(), ##__VA_ARGS__)

#endif  // BM_BM_SIM_LOGGER_H_
