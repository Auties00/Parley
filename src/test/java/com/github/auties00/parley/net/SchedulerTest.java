package com.github.auties00.parley.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The public schedulers: the deterministic one a test drives by hand and the thread-backed one stacks share.
@DisplayName("Scheduler")
class SchedulerTest {
    @Nested
    @DisplayName("deterministic")
    class Deterministic {
        @Test
        @DisplayName("runs tasks at their due times, in due then scheduling order, reading the due time")
        void dueOrder() {
            var scheduler = Scheduler.deterministic();
            var start = scheduler.nanos();
            var seen = new ArrayList<String>();
            scheduler.schedule(30, () -> seen.add("c@" + (scheduler.nanos() - start)));
            scheduler.schedule(10, () -> seen.add("a@" + (scheduler.nanos() - start)));
            scheduler.schedule(10, () -> seen.add("b@" + (scheduler.nanos() - start)));
            scheduler.schedule(-5, () -> seen.add("now@" + (scheduler.nanos() - start)));
            assertEquals(List.of(), seen, "nothing runs before the clock is advanced");
            assertEquals(1, scheduler.runDue());
            assertEquals(3, scheduler.advance(Duration.ofNanos(100)));
            assertEquals(List.of("now@0", "a@10", "b@10", "c@30"), seen);
            assertEquals(start + 100, scheduler.nanos());
        }

        @Test
        @DisplayName("runs within one advance the tasks that tasks schedule inside it")
        void chained() {
            var scheduler = Scheduler.deterministic();
            var runs = new AtomicInteger();
            Runnable[] tick = new Runnable[1];
            tick[0] = () -> {
                runs.incrementAndGet();
                scheduler.schedule(Duration.ofMillis(20).toNanos(), tick[0]);
            };
            scheduler.schedule(Duration.ofMillis(20).toNanos(), tick[0]);
            scheduler.advance(Duration.ofMillis(100));
            assertEquals(5, runs.get());
            assertEquals(1, scheduler.pendingTasks());
            scheduler.runNext();
            assertEquals(6, runs.get());
        }

        @Test
        @DisplayName("never runs a cancelled task and does not count it as pending")
        void cancel() {
            var scheduler = Scheduler.deterministic();
            var ran = new AtomicInteger();
            var handle = scheduler.schedule(10, ran::incrementAndGet);
            handle.cancel();
            handle.cancel();
            assertEquals(0, scheduler.pendingTasks());
            assertTrue(scheduler.nextDueNanos().isEmpty());
            scheduler.advance(Duration.ofSeconds(1));
            assertEquals(0, ran.get());
        }

        @Test
        @DisplayName("reports a task cancelled while it runs as not stopped, and one cancelled while queued as stopped")
        void cancelReportsTheOutcome() {
            var scheduler = Scheduler.deterministic();
            var handles = new Scheduler.Scheduled[2];
            var whileRunning = new java.util.concurrent.atomic.AtomicReference<Boolean>();
            var whileQueued = new java.util.concurrent.atomic.AtomicReference<Boolean>();
            var later = new AtomicInteger();
            handles[0] = scheduler.schedule(10, () -> {
                // cancelled from another thread while it runs, and its follower while that is still queued
                var canceller = Thread.ofPlatform().start(() -> {
                    whileRunning.set(handles[0].cancel());
                    whileQueued.set(handles[1].cancel());
                });
                try {
                    canceller.join();
                } catch (InterruptedException exception) {
                    throw new AssertionError(exception);
                }
            });
            handles[1] = scheduler.schedule(10, later::incrementAndGet);
            assertEquals(1, scheduler.advance(Duration.ofNanos(10)));
            assertFalse(whileRunning.get(), "a running task was reported cancelled");
            assertTrue(whileQueued.get(), "a queued task was not reported cancelled");
            assertEquals(0, later.get(), "a task reported cancelled ran");
            assertFalse(handles[1].cancel(), "a second cancel reported a stop");
            assertFalse(handles[0].cancel(), "a cancel of a task that ran reported a stop");
            assertEquals(0, scheduler.pendingTasks());
        }

        @Test
        @DisplayName("never runs a task whose cancel from another thread reported it stopped, however the two race")
        void cancelRacesTheRun() throws Exception {
            var scheduler = Scheduler.deterministic();
            for (var round = 0; round < 20_000; round++) {
                var ran = new AtomicInteger();
                var handle = scheduler.schedule(1, ran::incrementAndGet);
                var ready = new java.util.concurrent.atomic.AtomicBoolean();
                var go = new java.util.concurrent.atomic.AtomicBoolean();
                var cancelled = new java.util.concurrent.atomic.AtomicBoolean();
                // both threads spin, so they meet within nanoseconds; the delays sweep the cancel across the run
                var cancelDelay = (round * 7) % 61;
                var advanceDelay = round % 64;
                var canceller = Thread.ofPlatform().start(() -> {
                    ready.set(true);
                    while (!go.get()) {
                        Thread.onSpinWait();
                    }
                    for (var spin = 0; spin < cancelDelay; spin++) {
                        Thread.onSpinWait();
                    }
                    cancelled.set(handle.cancel());
                });
                while (!ready.get()) {
                    Thread.onSpinWait();
                }
                go.set(true);
                for (var spin = 0; spin < advanceDelay; spin++) {
                    Thread.onSpinWait();
                }
                scheduler.advance(Duration.ofNanos(1));
                canceller.join();
                assertTrue(cancelled.get() != (ran.get() == 1),
                        "round " + round + ": cancelled " + cancelled.get() + ", ran " + ran.get());
            }
            assertEquals(0, scheduler.pendingTasks());
        }

        @Test
        @DisplayName("runs every due task when one throws, then rethrows the first failure with the rest suppressed")
        void failures() {
            var scheduler = Scheduler.deterministic();
            var ran = new AtomicInteger();
            scheduler.schedule(1, () -> {
                throw new IllegalStateException("first");
            });
            scheduler.schedule(2, ran::incrementAndGet);
            scheduler.schedule(3, () -> {
                throw new IllegalArgumentException("second");
            });
            var failure = assertThrows(IllegalStateException.class, () -> scheduler.advance(Duration.ofNanos(5)));
            assertEquals("first", failure.getMessage());
            assertEquals(1, failure.getSuppressed().length);
            assertEquals(1, ran.get());
            assertEquals(0, scheduler.pendingTasks());
        }

        @Test
        @DisplayName("refuses to be advanced from one of its own tasks")
        void reentrant() {
            var scheduler = Scheduler.deterministic();
            var refused = new AtomicInteger();
            scheduler.schedule(0, () -> {
                try {
                    scheduler.advance(Duration.ofSeconds(1));
                } catch (IllegalStateException expected) {
                    refused.incrementAndGet();
                }
                try {
                    scheduler.runDue();
                } catch (IllegalStateException expected) {
                    refused.incrementAndGet();
                }
            });
            scheduler.runDue();
            assertEquals(2, refused.get());
        }

        @Test
        @DisplayName("takes tasks from many threads at once and runs them one at a time")
        void concurrentSchedule() throws InterruptedException {
            var scheduler = Scheduler.deterministic();
            var running = new AtomicInteger();
            var overlaps = new AtomicInteger();
            var ran = new AtomicInteger();
            var threads = new ArrayList<Thread>();
            for (var thread = 0; thread < 8; thread++) {
                threads.add(Thread.ofPlatform().start(() -> {
                    for (var task = 0; task < 500; task++) {
                        scheduler.schedule(task % 7, () -> {
                            if (running.incrementAndGet() > 1) {
                                overlaps.incrementAndGet();
                            }
                            ran.incrementAndGet();
                            running.decrementAndGet();
                        });
                    }
                }));
            }
            var advancers = new ArrayList<Thread>();
            for (var advancer = 0; advancer < 2; advancer++) {
                advancers.add(Thread.ofPlatform().start(() -> {
                    for (var step = 0; step < 200; step++) {
                        scheduler.advance(Duration.ofNanos(1));
                    }
                }));
            }
            for (var thread : threads) {
                thread.join();
            }
            for (var advancer : advancers) {
                advancer.join();
            }
            scheduler.advance(Duration.ofNanos(10));
            assertEquals(4000, ran.get());
            assertEquals(0, overlaps.get());
        }

        @Test
        @DisplayName("gives a runtime without a clock of its own the scheduler's clock")
        void runtimeClock() {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            assertSame(scheduler.clock(), runtime.clock());
            assertSame(scheduler, runtime.scheduler().orElseThrow());
            MonotonicClock own = () -> 42;
            var explicit = ParleyRuntime.builder().clock(own).scheduler(scheduler).build();
            assertSame(own, explicit.clock());
            assertSame(scheduler, runtime.toBuilder().build().scheduler().orElseThrow());
            assertTrue(ParleyRuntime.defaults().scheduler().isEmpty());
        }

        @Test
        @DisplayName("saturates a due time past the end of the clock instead of wrapping it")
        void hugeDelay() {
            var scheduler = Scheduler.deterministic();
            var ran = new AtomicInteger();
            scheduler.schedule(Long.MAX_VALUE, ran::incrementAndGet);
            scheduler.advance(Duration.ofDays(365));
            assertEquals(0, ran.get());
            assertEquals(Long.MAX_VALUE, scheduler.nextDueNanos().orElseThrow());
        }

        @Test
        @DisplayName("runs a task given its due time at that time, however far the clock moved since it was computed")
        void scheduleAt() {
            var scheduler = Scheduler.deterministic();
            var ran = new ArrayList<String>();
            var computed = scheduler.nanos() + 100;
            // another thread moves the clock between the caller's reading and the scheduling
            scheduler.advance(Duration.ofNanos(60));
            scheduler.scheduleAt(computed, () -> ran.add("at " + scheduler.nanos()));
            scheduler.schedule(40, () -> ran.add("delay"));
            scheduler.advance(Duration.ofNanos(40));
            assertEquals(List.of("at " + computed, "delay"), ran);
        }

        @Test
        @DisplayName("runs a task due before it was scheduled at the next runDue, behind the tasks already due")
        void scheduleAtPast() {
            var scheduler = Scheduler.deterministic();
            var order = new ArrayList<Integer>();
            var start = scheduler.nanos();
            scheduler.schedule(0, () -> order.add(1));
            scheduler.scheduleAt(start - 1_000, () -> order.add(2));
            assertEquals(start, scheduler.nextDueNanos().orElseThrow());
            assertEquals(2, scheduler.runDue());
            assertEquals(List.of(1, 2), order);
            assertEquals(start, scheduler.nanos());
        }
    }

    @Nested
    @DisplayName("thread")
    class OnThread {
        @Test
        @DisplayName("runs tasks on its one thread, in due order, and drops the rest when closed")
        void runsAndCloses() throws InterruptedException {
            var thread = new AtomicLong();
            var order = Collections.synchronizedList(new ArrayList<Integer>());
            var done = new CountDownLatch(3);
            try (var scheduler = Scheduler.ofThread(Thread.ofVirtual().factory())) {
                scheduler.schedule(TimeUnit.MILLISECONDS.toNanos(30), () -> {
                    order.add(3);
                    done.countDown();
                });
                scheduler.schedule(TimeUnit.MILLISECONDS.toNanos(10), () -> {
                    thread.set(Thread.currentThread().threadId());
                    order.add(1);
                    done.countDown();
                });
                scheduler.schedule(0, () -> {
                    throw new IllegalStateException("a failing task stops nothing");
                });
                scheduler.schedule(TimeUnit.MILLISECONDS.toNanos(20), () -> {
                    assertTrue(scheduler.isSchedulerThread());
                    order.add(2);
                    done.countDown();
                });
                assertTrue(done.await(5, TimeUnit.SECONDS));
                assertEquals(List.of(1, 2, 3), order);
                assertFalse(scheduler.isSchedulerThread());
                var late = new AtomicInteger();
                scheduler.schedule(TimeUnit.HOURS.toNanos(1), late::incrementAndGet);
                scheduler.close();
                assertTrue(scheduler.awaitTermination(Duration.ofSeconds(5)));
                scheduler.schedule(0, late::incrementAndGet);
                assertEquals(0, late.get());
                assertEquals(0, scheduler.pendingTasks());
            }
        }

        @Test
        @DisplayName("never runs a task whose cancel from another thread reported it stopped")
        void cancelRacesTheRun() throws Exception {
            try (var scheduler = Scheduler.ofThread(Thread.ofPlatform().daemon(true).factory())) {
                for (var round = 0; round < 1_000; round++) {
                    var ran = new java.util.concurrent.CountDownLatch(1);
                    var handle = scheduler.schedule(0, ran::countDown);
                    var cancelled = handle.cancel();
                    if (cancelled) {
                        assertFalse(ran.await(2, TimeUnit.MILLISECONDS), "round " + round + ": a stopped task ran");
                    } else {
                        assertTrue(ran.await(5, TimeUnit.SECONDS), "round " + round + ": a started task never ran");
                    }
                }
                var dropped = scheduler.schedule(TimeUnit.HOURS.toNanos(1), () -> {
                });
                scheduler.close();
                assertFalse(dropped.cancel(), "a task its closed scheduler dropped was reported stopped");
                assertFalse(scheduler.schedule(0, () -> {
                }).cancel(), "a task scheduled after the close was reported stopped");
            }
        }

        @Test
        @DisplayName("keeps no growing tail of tasks cancelled long before their due time")
        void purgesCancelled() {
            try (var scheduler = Scheduler.ofThread(Thread.ofVirtual().factory())) {
                for (var task = 0; task < 10_000; task++) {
                    scheduler.schedule(TimeUnit.HOURS.toNanos(1), () -> {
                    }).cancel();
                }
                assertTrue(scheduler.pendingTasks() <= 200, "dead tasks piled up: " + scheduler.pendingTasks());
            }
        }

        @Test
        @DisplayName("keeps running its tasks after its thread is interrupted, so no layer's timer stops")
        void survivesInterrupt() throws InterruptedException {
            var started = new java.util.concurrent.atomic.AtomicReference<Thread>();
            try (var scheduler = Scheduler.ofThread(task -> {
                var thread = Thread.ofPlatform().daemon(true).unstarted(task);
                started.set(thread);
                return thread;
            })) {
                var first = new CountDownLatch(1);
                scheduler.schedule(0, first::countDown);
                assertTrue(first.await(5, TimeUnit.SECONDS));
                // interrupted while it waits for the next task, and again while it runs one
                started.get().interrupt();
                var interruptedTask = new CountDownLatch(1);
                scheduler.schedule(TimeUnit.MILLISECONDS.toNanos(20), () -> {
                    Thread.currentThread().interrupt();
                    interruptedTask.countDown();
                });
                assertTrue(interruptedTask.await(5, TimeUnit.SECONDS),
                        "a task scheduled after the interrupt never ran");
                started.get().interrupt();
                var after = new CountDownLatch(1);
                scheduler.schedule(TimeUnit.MILLISECONDS.toNanos(20), after::countDown);
                assertTrue(after.await(5, TimeUnit.SECONDS), "the scheduler stopped after its thread was interrupted");
                assertTrue(started.get().isAlive());
            }
        }

        @Test
        @DisplayName("runs a task given its due time at that time, and one already due at once")
        void scheduleAt() throws InterruptedException {
            try (var scheduler = Scheduler.ofThread(Thread.ofVirtual().factory())) {
                var start = System.nanoTime();
                var at = new AtomicLong();
                var done = new CountDownLatch(2);
                scheduler.scheduleAt(start + TimeUnit.MILLISECONDS.toNanos(30), () -> {
                    at.set(System.nanoTime());
                    done.countDown();
                });
                scheduler.scheduleAt(start - TimeUnit.HOURS.toNanos(1), done::countDown);
                assertTrue(done.await(5, TimeUnit.SECONDS));
                assertTrue(at.get() - start >= TimeUnit.MILLISECONDS.toNanos(30), "the task ran before its due time");
            }
        }

        @Test
        @DisplayName("fails to start when the factory refuses its thread")
        void refusedThread() {
            assertThrows(IllegalStateException.class, () -> Scheduler.ofThread(_ -> null));
        }
    }
}
