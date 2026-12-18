// SPDX-FileCopyrightText: 2026 Contributors to the p4lang project
//
// SPDX-License-Identifier: Apache-2.0

#ifndef TESTS_REGISTER_PROTECTION_H_
#define TESTS_REGISTER_PROTECTION_H_

#include <bm/bm_sim/actions.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <initializer_list>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

// The gate does not acquire a register lock: only production code may do so.
class RegisterProtectionGate {
 public:
  void enter() {
    std::unique_lock<std::mutex> lock(mutex);
    ++entered;
    changed.notify_all();
    changed.wait(lock, [this] { return released; });
  }

  bool wait_for_entries(size_t count) {
    std::unique_lock<std::mutex> lock(mutex);
    return changed.wait_for(lock, std::chrono::seconds(5),
                            [this, count] { return entered >= count; });
  }

  void release() {
    std::unique_lock<std::mutex> lock(mutex);
    released = true;
    changed.notify_all();
  }

 private:
  std::mutex mutex;
  std::condition_variable changed;
  size_t entered{0};
  bool released{false};
};

// unique_lock() exposes the array's mutex. Capture it before starting workers
// so probes never block while an action holds the lock.
class RegisterLockProbe {
 public:
  explicit RegisterLockProbe(const bm::RegisterArray &array) {
    auto lock = array.unique_lock();
    mutex = lock.mutex();
  }

  bool can_acquire() const {
    // try_lock is allowed to fail spuriously. A single failure is not evidence
    // of ownership; a success conclusively shows that the lock was not held.
    for (int i = 0; i < 1000; ++i) {
      std::unique_lock<std::mutex> lock(*mutex, std::try_to_lock);
      if (lock.owns_lock()) return true;
    }
    return false;
  }

 private:
  std::mutex *mutex;
};

class RegisterArrayWait : public bm::ActionPrimitive<bm::RegisterArray &> {
 public:
  explicit RegisterArrayWait(RegisterProtectionGate *gate) : gate(gate) { }

  void operator()(bm::RegisterArray &array) override {
    array.at(0).set(1);
    gate->enter();
  }

 private:
  RegisterProtectionGate *gate;
};

class RegisterSetWait
    : public bm::ActionPrimitive<bm::Data &, const bm::Data &> {
 public:
  explicit RegisterSetWait(RegisterProtectionGate *gate) : gate(gate) { }

  void operator()(bm::Data &dst, const bm::Data &src) override {
    dst.set(src);
    gate->enter();
  }

 private:
  RegisterProtectionGate *gate;
};

// Release every test-controlled wait before joining, including on an assertion
// failure or an exception while starting a later worker.
class RegisterProtectionWorkers {
 public:
  RegisterProtectionWorkers(
      std::initializer_list<RegisterProtectionGate *> gates)
      : gates(gates) { }

  ~RegisterProtectionWorkers() {
    for (auto gate : gates) gate->release();
    join();
  }

  template <typename F>
  void start(F &&fn) {
    threads.emplace_back([this, fn = std::forward<F>(fn)]() mutable {
      try {
        fn();
      } catch (...) {
        worker_threw.store(true);
      }
    });
  }

  void join() {
    for (auto &thread : threads)
      if (thread.joinable()) thread.join();
  }

  void join_first() {
    if (!threads.empty() && threads.front().joinable())
      threads.front().join();
  }

  bool had_exception() const { return worker_threw.load(); }

 private:
  std::vector<RegisterProtectionGate *> gates;
  std::vector<std::thread> threads;
  std::atomic<bool> worker_threw{false};
};

#endif  // TESTS_REGISTER_PROTECTION_H_
