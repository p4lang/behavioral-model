// SPDX-FileCopyrightText: 2026 Contributors to the p4lang project
//
// SPDX-License-Identifier: Apache-2.0

#ifndef TESTS_REGISTER_LOCK_TEST_H_
#define TESTS_REGISTER_LOCK_TEST_H_

#include <bm/bm_sim/stateful.h>

#include <future>
#include <mutex>

struct RegisterLockProbeResult {
  bool write_seen{false};
  bool mutex_available{false};
};

// RegisterArray retains the callback, so keep result and protected_array
// alive until writes to written are complete.
inline void check_on_write(bm::RegisterArray &written,
                           const bm::RegisterArray &protected_array,
                           RegisterLockProbeResult *result) {
  auto lock = protected_array.unique_lock();
  auto *mutex = lock.mutex();
  lock.unlock();

  written.register_notifier([mutex, result](size_t) {
    result->write_seen = true;
    // Probe from another thread because the notifier runs synchronously in
    // the writer's lock scope. A successful try_lock proves the mutex was
    // available; failure can be spurious, so it is only evidence of a lock.
    auto acquired = std::async(std::launch::async, [mutex] {
      return std::unique_lock<std::mutex>(*mutex, std::try_to_lock)
          .owns_lock();
    });
    // This wait has no lock dependency: the worker only performs try_lock().
    // Completion still depends on the worker being scheduled.
    result->mutex_available = acquired.get();
  });
}

#endif  // TESTS_REGISTER_LOCK_TEST_H_
