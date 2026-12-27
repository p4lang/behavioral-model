// SPDX-FileCopyrightText: 2013 Barefoot Networks, Inc.
// Copyright 2013-present Barefoot Networks, Inc.
//
// SPDX-License-Identifier: Apache-2.0

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <gtest/gtest.h>

#include <bm/bm_sim/queueing.h>

#include <thread>
#include <memory>
#include <array>
#include <vector>
#include <algorithm>  // for std::count, std::max

using std::unique_ptr;

using std::thread;

using bm::QueueingLogic;
using bm::QueueingLogicRL;
using bm::QueueingLogicPriRL;

struct WorkerMapper {
  WorkerMapper(size_t nb_workers)
      : nb_workers(nb_workers) { }

  size_t operator()(size_t queue_id) const {
    return queue_id % nb_workers;
  }

  size_t nb_workers;
};

struct RndInput {
  size_t queue_id;
  int v;
};

template <class QType>
class QueueingTest : public ::testing::Test {
 protected:
  static constexpr size_t nb_queues = 3u;
  static constexpr size_t nb_workers = 2u;
  static constexpr size_t capacity = 128u;
  static constexpr size_t iterations = 200000;
  // QueueingLogic<T, WorkerMapper> queue;
  QType queue;
  std::vector<RndInput> values;

  QueueingTest()
      : queue(nb_workers, capacity, WorkerMapper(nb_workers)),
        values(iterations) { }

  virtual void SetUp() {
    for (size_t i = 0; i < iterations; i++) {
      values[i] = {rand() % nb_queues, rand()};
    }
  }

 public:
  void produce();

  // virtual void TearDown() {}
};

using QEm = std::unique_ptr<int>;

template <typename QType>
void QueueingTest<QType>::produce() {
  for (size_t i = 0; i < iterations; i++) {
    queue.push_front(values[i].queue_id,
                     unique_ptr<int>(new int(values[i].v)));
  }
}

namespace {

template <typename Q>
void produce_if_dropping(Q &queue, size_t iterations,
                         const std::vector<RndInput> &values) {
  for (size_t i = 0; i < iterations; i++) {
    size_t queue_id = values[i].queue_id;
    // this is to avoid drops
    // kind of makes me question if using type parameterization is really useful
    // for this
    while (!queue.push_front(queue_id, unique_ptr<int>(new int(values[i].v)))) {
      // originally, I just had an empty loop, but Valgrind was running forever
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
}

}  // namespace

template <>
void QueueingTest<QueueingLogicRL<QEm, WorkerMapper> >::produce() {
  produce_if_dropping(queue, iterations, values);
}

template <>
void QueueingTest<QueueingLogicPriRL<QEm, WorkerMapper> >::produce() {
  produce_if_dropping(queue, iterations, values);
}

using testing::Types;

using QueueingTypes = Types<QueueingLogic<QEm, WorkerMapper>,
                            QueueingLogicRL<QEm, WorkerMapper>,
                            QueueingLogicPriRL<QEm, WorkerMapper> >;

TYPED_TEST_SUITE(QueueingTest, QueueingTypes);

TYPED_TEST(QueueingTest, ProducerConsummer) {
  thread producer_thread(&QueueingTest<TypeParam>::produce, this);

  WorkerMapper mapper(this->nb_workers);

  for (size_t i = 0; i < this->iterations; i++) {
    size_t queue_id;
    size_t expected_queue_id = this->values[i].queue_id;
    unique_ptr<int> v;
    size_t worker_id = mapper(expected_queue_id);
    this->queue.pop_back(worker_id, &queue_id, &v);
    ASSERT_EQ(expected_queue_id, queue_id);
    ASSERT_EQ(this->values[i].v, *v);
  }

  producer_thread.join();
}


class QueueingRLTest : public ::testing::Test {
 protected:
  using T = std::unique_ptr<int>;
  static constexpr size_t nb_queues = 1u;
  static constexpr size_t nb_workers = 1u;
  static constexpr size_t capacity = 1024u;
  static constexpr size_t iterations = 512u;
  static constexpr uint64_t pps = 100u;
  QueueingLogicRL<T, WorkerMapper> queue;
  std::vector<RndInput> values;

  static_assert(capacity >= iterations,
                "for RL test, capacity needs to be greater or equal to # pkts");

  QueueingRLTest()
      : queue(nb_workers, capacity, WorkerMapper(nb_workers)),
        values(iterations) { }

  virtual void SetUp() {
    for (size_t i = 0; i < iterations; i++) {
      values[i] = {rand() % nb_queues, rand()};
    }

    queue.set_rate(0u, pps);
  }

 public:
  void produce() {
    for (size_t i = 0; i < iterations; i++) {
      queue.push_front(values[i].queue_id,
                       unique_ptr<int>(new int(values[i].v)));
    }
  }

  // virtual void TearDown() {}
};

TEST_F(QueueingRLTest, RateLimiter) {
  thread producer_thread(&QueueingRLTest::produce, this);

  using std::chrono::duration_cast;
  using std::chrono::milliseconds;
  using clock = std::chrono::high_resolution_clock;

  std::vector<int> times;
  times.reserve(iterations);

  auto start = clock::now();

  for (size_t i = 0; i < iterations; i++) {
    size_t queue_id;
    unique_ptr<int> v;
    this->queue.pop_back(0u, &queue_id, &v);
    ASSERT_EQ(0u, queue_id);
    ASSERT_EQ(values[i].v, *v);

    auto now = clock::now();
    times.push_back(duration_cast<milliseconds>(now - start).count());
  }

  producer_thread.join();

  int elapsed = times.back();
  int expected = (iterations * 1000) / pps;

  ASSERT_GT(elapsed, expected * 0.9);
  ASSERT_LT(elapsed, expected * 1.1);

  // TODO(antonin): better check of times vector?
}

struct RndInputPri {
  size_t queue_id;
  int v;
  size_t priority;
};

#ifndef SKIP_UNDETERMINISTIC_TESTS

class QueueingPriRLTest : public ::testing::Test {
 protected:
  using T = std::unique_ptr<int>;
  static constexpr size_t nb_queues = 1u;
  static constexpr size_t nb_workers = 1u;
  static constexpr size_t nb_priorities = 2u;
  static constexpr size_t capacity = 200u;
  static constexpr size_t iterations = 1000u;
  static constexpr uint64_t consummer_pps = 50u;
  static constexpr uint64_t producer_pps = 100u;
  QueueingLogicPriRL<T, WorkerMapper> queue;
  std::vector<RndInputPri> values;

  QueueingPriRLTest()
      : queue(nb_workers, capacity, WorkerMapper(nb_workers),
              nb_priorities),
        values(iterations) { }


  virtual void SetUp() {
    for (size_t i = 0; i < iterations; i++) {
      values[i] = {rand() % nb_queues, rand(), rand() % nb_priorities};
    }
  }

  std::vector<size_t> receive_all() {
    using std::chrono::duration;

    std::vector<size_t> priorities;
    priorities.reserve(iterations);

    while (priorities.size() < capacity || queue.size(0u) > 0) {
      size_t queue_id, priority;
      unique_ptr<int> v;
      this->queue.pop_back(0u, &queue_id, &priority, &v);
      std::this_thread::sleep_for(duration<double>(1. / consummer_pps));
      priorities.push_back(priority);
    }

    return priorities;
  }

 public:
  void produce() {
    using std::chrono::duration;
    for (size_t i = 0; i < iterations; i++) {
      queue.push_front(values[i].queue_id, values[i].priority,
                       unique_ptr<int>(new int(values[i].v)));
      std::this_thread::sleep_for(duration<double>(1. / producer_pps));
    }
  }

  // virtual void TearDown() {}
};

TEST_F(QueueingPriRLTest, Pri) {
  thread producer_thread(&QueueingPriRLTest::produce, this);

  auto priorities = receive_all();

  producer_thread.join();

  size_t priority_0 = std::count(priorities.begin(), priorities.end(), 0);
  size_t priority_1 = priorities.size() - priority_0;

  // if removed, g++ complains that capacity was not defined
  const size_t c = capacity;

  // we have to receive at least capacity P0 elements (they are buffered and
  // dequeued at the end...)
  ASSERT_LT(c, priority_0);

  // most elements should be P1
  // was originally 10%, but replaced it with 20% as the test would fail from
  // time to time
  ASSERT_GT(0.2, (priority_0 - c) / static_cast<double>(priority_1));
}

TEST_F(QueueingPriRLTest, PriRateLimiter) {
  static constexpr size_t rate_pps = consummer_pps / 2u;
  queue.set_rate(0u, rate_pps);

  thread producer_thread(&QueueingPriRLTest::produce, this);

  auto priorities = receive_all();

  producer_thread.join();

  size_t priority_0 = std::count(priorities.begin(), priorities.end(), 0);
  size_t priority_1 = priorities.size() - priority_0;

  size_t diff;
  if (priority_0 < priority_1)
    diff = priority_1 - priority_0;
  else
    diff = priority_0 - priority_1;

  // was originally 10%, but replaced it with 20% as the test would fail from
  // time to time (on slower machines?)
  ASSERT_LT(diff, std::max(priority_0, priority_1) * 0.2);
}

TEST(QueueingPriRLPortRateTest, TwoPortsSharedWorker) {
  using clock = std::chrono::steady_clock;
  using std::chrono::duration_cast;
  using std::chrono::milliseconds;

  QueueingLogicPriRL<std::unique_ptr<int>, WorkerMapper> queue(
      1u, 64u, WorkerMapper(1u), 2u);

  // Port 0 is very slow (8 kbps => 1000 B takes 1 s); port 1 is unlimited.
  queue.set_port_rate(0u, 8000u);

  ASSERT_EQ(1, queue.push_front(0u, 0u, unique_ptr<int>(new int(10))));
  ASSERT_EQ(1, queue.push_front(0u, 0u, unique_ptr<int>(new int(11))));
  for (int i = 0; i < 5; i++) {
    ASSERT_EQ(1, queue.push_front(1u, 0u, unique_ptr<int>(new int(20 + i))));
  }

  size_t qid = 0, pri = 0;
  unique_ptr<int> v;
  queue.pop_back(0u, &qid, &pri, &v);
  ASSERT_EQ(0u, qid);
  ASSERT_EQ(10, *v);
  queue.charge_port(0u, 1000u);

  auto start = clock::now();
  for (int i = 0; i < 5; i++) {
    queue.pop_back(0u, &qid, &pri, &v);
    ASSERT_EQ(1u, qid);
    ASSERT_EQ(20 + i, *v);
  }
  auto elapsed = duration_cast<milliseconds>(clock::now() - start).count();
  ASSERT_LT(elapsed, 200);

  // Clear rate so the remaining port 0 element drains immediately.
  queue.set_port_rate(0u, 0u);
  queue.pop_back(0u, &qid, &pri, &v);
  ASSERT_EQ(0u, qid);
  ASSERT_EQ(11, *v);
}

TEST(QueueingPriRLPortRateTest, MixedSizesAndPriority) {
  using clock = std::chrono::steady_clock;
  using std::chrono::duration_cast;
  using std::chrono::milliseconds;

  QueueingLogicPriRL<std::unique_ptr<int>, WorkerMapper> queue(
      1u, 64u, WorkerMapper(1u), 2u);

  // 800 kbps = 100,000 B/s (100 B/ms).
  queue.set_port_rate(0u, 800000u);

  // Enqueue low-priority 500 B items and high-priority 1500 B items.
  for (int i = 0; i < 10; i++) {
    ASSERT_EQ(1, queue.push_front(0u, 0u, unique_ptr<int>(new int(500))));
  }
  for (int i = 0; i < 10; i++) {
    ASSERT_EQ(1, queue.push_front(0u, 1u, unique_ptr<int>(new int(1500))));
  }

  // First 10 pops should all be priority 1 (1500 B each), then 10 of priority 0
  // (500 B each). Total charged before final pop: 10*1500 + 9*500 = 19,500 B
  // => expected ~195 ms.
  auto start = clock::now();
  for (int i = 0; i < 20; i++) {
    size_t qid = 0, pri = 0;
    unique_ptr<int> v;
    queue.pop_back(0u, &qid, &pri, &v);
    ASSERT_EQ(0u, qid);
    ASSERT_EQ(i < 10 ? 1u : 0u, pri);
    queue.charge_port(qid, static_cast<size_t>(*v));
  }
  auto elapsed = duration_cast<milliseconds>(clock::now() - start).count();
  ASSERT_GT(elapsed, 150);
  ASSERT_LT(elapsed, 400);
}

TEST(QueueingPriRLPortRateTest, RateChangeWakesWorker) {
  using clock = std::chrono::steady_clock;
  using std::chrono::duration_cast;
  using std::chrono::milliseconds;

  QueueingLogicPriRL<std::unique_ptr<int>, WorkerMapper> queue(
      1u, 64u, WorkerMapper(1u), 2u);

  // 800 bps = 100 B/s => 1000 B would wait 10 s.
  queue.set_port_rate(0u, 800u);
  ASSERT_EQ(1, queue.push_front(0u, 0u, unique_ptr<int>(new int(1))));
  ASSERT_EQ(1, queue.push_front(0u, 0u, unique_ptr<int>(new int(2))));

  size_t qid = 0, pri = 0;
  unique_ptr<int> v;
  queue.pop_back(0u, &qid, &pri, &v);
  queue.charge_port(0u, 1000u);

  auto start = clock::now();
  thread consumer([&]() {
    size_t c_qid = 0, c_pri = 0;
    unique_ptr<int> c_v;
    queue.pop_back(0u, &c_qid, &c_pri, &c_v);
    ASSERT_EQ(0u, c_qid);
    ASSERT_EQ(2, *c_v);
  });

  std::this_thread::sleep_for(milliseconds(50));
  queue.set_port_rate(0u, 0u);
  consumer.join();

  auto elapsed = duration_cast<milliseconds>(clock::now() - start).count();
  ASSERT_LT(elapsed, 500);
}

#endif  // SKIP_UNDETERMINISTIC_TESTS
