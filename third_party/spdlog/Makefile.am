# SPDX-FileCopyrightText: 2015 Antonin Bas
#
# SPDX-License-Identifier: Apache-2.0

EXTRA_DIST = README.md

# Install the license notices with the headers. Upstream spdlog also installs
# the one of fmt with the bundled fmt headers.
spdloglicensedir = $(includedir)/bm/spdlog
dist_spdloglicense_DATA = LICENSE
fmtlicensedir = $(includedir)/bm/spdlog/fmt/bundled
dist_fmtlicense_DATA = bm/spdlog/fmt/bundled/fmt.license.rst

nobase_include_HEADERS =\
bm/spdlog/async.h \
bm/spdlog/async_logger-inl.h \
bm/spdlog/async_logger.h \
bm/spdlog/cfg/argv.h \
bm/spdlog/cfg/env.h \
bm/spdlog/cfg/helpers-inl.h \
bm/spdlog/cfg/helpers.h \
bm/spdlog/common-inl.h \
bm/spdlog/common.h \
bm/spdlog/details/backtracer-inl.h \
bm/spdlog/details/backtracer.h \
bm/spdlog/details/circular_q.h \
bm/spdlog/details/console_globals.h \
bm/spdlog/details/file_helper-inl.h \
bm/spdlog/details/file_helper.h \
bm/spdlog/details/fmt_helper.h \
bm/spdlog/details/log_msg-inl.h \
bm/spdlog/details/log_msg.h \
bm/spdlog/details/log_msg_buffer-inl.h \
bm/spdlog/details/log_msg_buffer.h \
bm/spdlog/details/mpmc_blocking_q.h \
bm/spdlog/details/null_mutex.h \
bm/spdlog/details/os-inl.h \
bm/spdlog/details/os.h \
bm/spdlog/details/periodic_worker-inl.h \
bm/spdlog/details/periodic_worker.h \
bm/spdlog/details/registry-inl.h \
bm/spdlog/details/registry.h \
bm/spdlog/details/synchronous_factory.h \
bm/spdlog/details/tcp_client-windows.h \
bm/spdlog/details/tcp_client.h \
bm/spdlog/details/thread_pool-inl.h \
bm/spdlog/details/thread_pool.h \
bm/spdlog/details/udp_client-windows.h \
bm/spdlog/details/udp_client.h \
bm/spdlog/details/windows_include.h \
bm/spdlog/fmt/bin_to_hex.h \
bm/spdlog/fmt/bundled/args.h \
bm/spdlog/fmt/bundled/base.h \
bm/spdlog/fmt/bundled/chrono.h \
bm/spdlog/fmt/bundled/color.h \
bm/spdlog/fmt/bundled/compile.h \
bm/spdlog/fmt/bundled/core.h \
bm/spdlog/fmt/bundled/format-inl.h \
bm/spdlog/fmt/bundled/format.h \
bm/spdlog/fmt/bundled/os.h \
bm/spdlog/fmt/bundled/ostream.h \
bm/spdlog/fmt/bundled/printf.h \
bm/spdlog/fmt/bundled/ranges.h \
bm/spdlog/fmt/bundled/std.h \
bm/spdlog/fmt/bundled/xchar.h \
bm/spdlog/fmt/chrono.h \
bm/spdlog/fmt/compile.h \
bm/spdlog/fmt/fmt.h \
bm/spdlog/fmt/ostr.h \
bm/spdlog/fmt/ranges.h \
bm/spdlog/fmt/std.h \
bm/spdlog/fmt/xchar.h \
bm/spdlog/formatter.h \
bm/spdlog/fwd.h \
bm/spdlog/logger-inl.h \
bm/spdlog/logger.h \
bm/spdlog/mdc.h \
bm/spdlog/pattern_formatter-inl.h \
bm/spdlog/pattern_formatter.h \
bm/spdlog/sinks/android_sink.h \
bm/spdlog/sinks/ansicolor_sink-inl.h \
bm/spdlog/sinks/ansicolor_sink.h \
bm/spdlog/sinks/base_sink-inl.h \
bm/spdlog/sinks/base_sink.h \
bm/spdlog/sinks/basic_file_sink-inl.h \
bm/spdlog/sinks/basic_file_sink.h \
bm/spdlog/sinks/callback_sink.h \
bm/spdlog/sinks/daily_file_sink.h \
bm/spdlog/sinks/dist_sink.h \
bm/spdlog/sinks/dup_filter_sink.h \
bm/spdlog/sinks/hourly_file_sink.h \
bm/spdlog/sinks/kafka_sink.h \
bm/spdlog/sinks/mongo_sink.h \
bm/spdlog/sinks/msvc_sink.h \
bm/spdlog/sinks/null_sink.h \
bm/spdlog/sinks/ostream_sink.h \
bm/spdlog/sinks/qt_sinks.h \
bm/spdlog/sinks/ringbuffer_sink.h \
bm/spdlog/sinks/rotating_file_sink-inl.h \
bm/spdlog/sinks/rotating_file_sink.h \
bm/spdlog/sinks/sink-inl.h \
bm/spdlog/sinks/sink.h \
bm/spdlog/sinks/stdout_color_sinks-inl.h \
bm/spdlog/sinks/stdout_color_sinks.h \
bm/spdlog/sinks/stdout_sinks-inl.h \
bm/spdlog/sinks/stdout_sinks.h \
bm/spdlog/sinks/syslog_sink.h \
bm/spdlog/sinks/systemd_sink.h \
bm/spdlog/sinks/tcp_sink.h \
bm/spdlog/sinks/udp_sink.h \
bm/spdlog/sinks/win_eventlog_sink.h \
bm/spdlog/sinks/wincolor_sink-inl.h \
bm/spdlog/sinks/wincolor_sink.h \
bm/spdlog/spdlog-inl.h \
bm/spdlog/spdlog.h \
bm/spdlog/stopwatch.h \
bm/spdlog/tweakme.h \
bm/spdlog/version.h
