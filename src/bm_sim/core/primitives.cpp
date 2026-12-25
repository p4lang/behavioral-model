// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <bm/bm_sim/core/primitives.h>
#include <bm/bm_sim/logger.h>
#include <bm/bm_sim/packet.h>
#include <bm/bm_sim/source_info.h>
#include <bm/spdlog/fmt/ostr.h>

#include <cstdlib>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace bm {

namespace core {

REGISTER_PRIMITIVE(assign);

REGISTER_PRIMITIVE(assign_VL);

REGISTER_PRIMITIVE(assign_header);

REGISTER_PRIMITIVE(assign_union);

REGISTER_PRIMITIVE(assign_header_stack);

REGISTER_PRIMITIVE(assign_union_stack);

REGISTER_PRIMITIVE(push);

REGISTER_PRIMITIVE(pop);

REGISTER_PRIMITIVE_W_NAME("assume", assume_);

REGISTER_PRIMITIVE_W_NAME("assert", assert_);

REGISTER_PRIMITIVE_W_NAME("exit", exit_);

REGISTER_PRIMITIVE(log_msg);

void
assign_header::operator ()(Header &dst, const Header &src) {
  if (!src.is_valid()) {
    dst.mark_invalid();
    return;
  }
  dst.mark_valid();
  assert(dst.get_header_type_id() == src.get_header_type_id());
  for (unsigned int i = 0; i < dst.size(); i++) {
    if (dst[i].is_VL())
      dst[i].assign_VL(src[i]);
    else
      dst[i].set(src[i]);
  }
}

void
assign_union::operator ()(HeaderUnion &dst, const HeaderUnion &src) {
  assert(dst.get_num_headers() == src.get_num_headers());
  // Copy only the valid member: assigning an invalid member afterwards would
  // invalidate the entire destination union. This also handles self-assignment.
  for (size_t i = 0; i < src.get_num_headers(); i++) {
    if (src.at(i).is_valid()) {
      assign_header()(dst.at(i), src.at(i));
      return;
    }
  }
  if (auto *valid_header = dst.get_valid_header())
    valid_header->mark_invalid();
}

void
assign_header_stack::operator ()(HeaderStack &dst, const HeaderStack &src) {
  assert(dst.get_depth() == src.get_depth());
  dst.next = src.next;
  for (size_t i = 0; i < dst.get_depth(); i++)
    assign_header()(dst.at(i), src.at(i));
}

void
assign_union_stack::operator ()(HeaderUnionStack &dst,
                                const HeaderUnionStack &src) {
  assert(dst.get_depth() == src.get_depth());
  dst.next = src.next;
  for (size_t i = 0; i < dst.get_depth(); i++)
    assign_union()(dst.at(i), src.at(i));
}

void
push::operator ()(StackIface &stack, const Data &num) {
  stack.push_front(num.get<size_t>());
}

void
pop::operator ()(StackIface &stack, const Data &num) {
  stack.pop_front(num.get<size_t>());
}

void
abort_message(const char *error_msg, const SourceInfo *source_info) {
  if (source_info) {
    BMLOG_ERROR("{}: {} failed, file {}, line {}",
      error_msg, source_info->get_source_fragment(),
      source_info->get_filename(),
      source_info->get_line());
  } else {
    BMLOG_ERROR("{}", error_msg);
  }
  std::abort();
}

#define _BM_COND_ABORT(expr, source_info, error_msg) \
    ((expr) ? abort_message(error_msg, source_info) : (void)0)

void
assert_::operator ()(const Data &src) {
  _BM_COND_ABORT(src.test_eq(0), call_source_info, "Assert error");
}

void
assume_::operator ()(const Data &src) {
  _BM_COND_ABORT(src.test_eq(0), call_source_info, "Assume error");
}

void
exit_::operator ()() {
  get_packet().mark_for_exit();
}

void
log_msg::operator ()(const std::string &format,
                     const std::vector<Data> data_vector) {
  std::string str = format;
  std::string::size_type open = 0;  // position of the opened bracket
  std::string::size_type end = 0;  // position of the matching closed bracket
  unsigned int counter = 0;  // number occurrences of '{}' in string format
  std::string::size_type tmp;

  while ((open = str.find('{', open+1)) != std::string::npos) {
    if (str[open-1] == '\\')
      continue;
    tmp = open;
    while ((end = str.find('}', tmp)) != std::string::npos) {
      if (str[end-1] == '\\') {
        tmp = end+1;
      } else {
        break;
      }
    }
    // TODO(antonin): we could avoid all runtime errors by validation the call
    // to log_msg at runtime.
    if (end == std::string::npos) {
      std::string context = (call_source_info != nullptr) ?
          call_source_info->to_string() : "[no source available]";
      bm::Logger::get()->error(
          "No matching \"}}\" in call to log_msg(): {}.", context);
      std::exit(1);
    } else {
      if (counter < data_vector.size()) {
        str.replace(open, end - open + 1,
                    data_vector[counter].get_string_repr());
        open += data_vector[counter++].get_string_repr().size();
      } else {
        counter++;
        open += end - open;
      }
    }
  }

  if (counter != data_vector.size()) {
    std::string context = (call_source_info != nullptr) ?
        call_source_info->to_string() : "[no source available]";
    bm::Logger::get()->error(
        "Not enough arguments for format string in call to log_msg(). "
        "Format string expected ({}) argument(s) but go ({}): {}.",
        counter, data_vector.size(), context);
    std::exit(1);
  }

  tmp = 0;
  while ((tmp = str.find("\\{", tmp)) != std::string::npos) {
    str.erase(tmp, 1);
  }
  tmp = 0;
  while ((tmp = str.find("\\}", tmp)) != std::string::npos) {
    str.erase(tmp, 1);
  }

  bm::Logger::get()->info(str);
}

namespace {

// Checks the whole index before get<size_t>(), which keeps only the low bits of
// a wider index.
bool index_in_range(const Data &index, size_t size) {
  return index.sign() >= 0 && index < Data(size);
}

bool fits_uint64(const Data &v) {
  static const Data max(std::numeric_limits<uint64_t>::max());
  return v.sign() >= 0 && v <= max;
}

// Returns a random number between lo and hi, both included.
uint64_t random_uint64(uint64_t lo, uint64_t hi) {
  using engine = std::default_random_engine;
  using hash = std::hash<std::thread::id>;
  static thread_local engine generator(hash()(std::this_thread::get_id()));
  return std::uniform_int_distribution<uint64_t>(lo, hi)(generator);
}

// Returns a random number between 0 and max, both included.
Data random_up_to(const Data &max) {
  if (fits_uint64(max)) return Data(random_uint64(0, max.get_uint64()));

  // Draw the bits above the low 64 bits, then the low 64 bits, and try again if
  // the result is greater than max (less than half of the time).
  Data high_max;
  high_max.shift_right(max, 64u);
  Data result;
  do {
    result.shift_left(random_up_to(high_max), 64u);
    result.add(result, Data(random_uint64(
        0, std::numeric_limits<uint64_t>::max())));
  } while (result > max);
  return result;
}

}  // namespace

void
register_read::operator ()(Field &dst, const RegisterArray &src,
                           const Data &idx) {
  if (!index_in_range(idx, src.size())) {
    BMLOG_ERROR_PKT(get_packet(),
                    "Attempted to read register '{}' with size {}"
                    " at out-of-bounds index {}."
                    "  Dest field was not updated.",
                    src.get_name(), src.size(), idx.get_string_repr());
    return;
  }
  auto i = idx.get<size_t>();
  dst.set(src[i]);
  BMLOG_TRACE_PKT(get_packet(),
                  "Read register '{}' at index {} read value {}",
                  src.get_name(), i, fmt::streamed(src[i]));
}

void
register_write::operator ()(RegisterArray &dst, const Data &idx,
                            const Data &src) {
  if (!index_in_range(idx, dst.size())) {
    BMLOG_ERROR_PKT(get_packet(),
                    "Attempted to write register '{}' with size {}"
                    " at out-of-bounds index {}."
                    "  No register array elements were updated.",
                    dst.get_name(), dst.size(), idx.get_string_repr());
    return;
  }
  auto i = idx.get<size_t>();
  dst[i].set(src);
  BMLOG_TRACE_PKT(get_packet(),
                  "Wrote register '{}' at index {} with value {}",
                  dst.get_name(), i, fmt::streamed(dst[i]));
}

void
modify_field_rng_uniform::operator ()(Data &dst, const Data &lo,
                                      const Data &hi) {
  // fast path for the usual bounds
  if (fits_uint64(lo) && fits_uint64(hi) && lo <= hi) {
    dst.set(random_uint64(lo.get_uint64(), hi.get_uint64()));
    return;
  }

  Data range;
  range.sub(hi, lo);
  if (range.sign() < 0) {
    BMLOG_ERROR_PKT(get_packet(),
                    "Attempted to draw a random number between {} and {}."
                    "  Dest field was not updated.",
                    lo.get_string_repr(), hi.get_string_repr());
    return;
  }
  Data result;
  result.add(lo, random_up_to(range));
  dst.set(result);
}

// dummy method to prevent the removal of global variables (generated by
// REGISTER_PRIMITIVE) by the linker; we call it in the ActionOpcodesMap
// constructor in actions.cpp
int
_bm_core_primitives_import() { return 0; }

}  // namespace core

}  // namespace bm
