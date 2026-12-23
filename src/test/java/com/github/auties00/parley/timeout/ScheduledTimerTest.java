package com.github.auties00.parley.timeout;

import com.github.auties00.parley.net.CustomScheduler;
import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.Scheduler;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The layer-side helpers over a shared scheduler: a scope that cancels a layer's tasks without stopping the
/// scheduler, and the re-armable timer that stands in for a layer's timer thread.
@DisplayName("TaskScope and ScheduledTimer")
class ScheduledTimerTest {
    @Test
    @DisplayName("closing a scope cancels its tasks and ignores later ones, leaving other scopes running")
    void scopeClose() {
        var scheduler = Scheduler.deterministic();
        var first = new TaskScope(scheduler);
        var second = new TaskScope(scheduler);
        var firstRan = new AtomicInteger();
        var secondRan = new AtomicInteger();
        first.schedule(10, firstRan::incrementAndGet);
        second.schedule(10, secondRan::incrementAndGet);
        first.close();
        first.schedule(0, firstRan::incrementAndGet);
        assertEquals(1, scheduler.pendingTasks());
        scheduler.advance(Duration.ofSeconds(1));
        assertEquals(0, firstRan.get());
        assertEquals(1, secondRan.get());
    }

    @Test
    @DisplayName("a scope tells whether the calling thread runs one of its tasks")
    void inTask() {
        var scheduler = Scheduler.deterministic();
        var scope = new TaskScope(scheduler);
        var inside = new AtomicReference<Boolean>();
        scope.schedule(0, () -> inside.set(scope.inTask()));
        scheduler.runDue();
        assertTrue(inside.get());
        assertFalse(scope.inTask());
    }

    @Test
    @DisplayName("awaitIdle waits for the scope's task running on another thread")
    void awaitIdle() throws InterruptedException {
        try (var scheduler = Scheduler.ofThread(Thread.ofVirtual().factory())) {
            var scope = new TaskScope(scheduler);
            var started = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var finished = new AtomicInteger();
            scope.schedule(0, () -> {
                started.countDown();
                try {
                    release.await();
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
                finished.incrementAndGet();
            });
            assertTrue(started.await(5, TimeUnit.SECONDS));
            Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(50);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
                release.countDown();
            });
            scope.close();
            scope.awaitIdle(System.nanoTime() + TimeUnit.SECONDS.toNanos(5));
            assertEquals(1, finished.get());
        }
    }

    @Test
    @DisplayName("a timer armed many times runs its body once, at the earliest time it was armed for")
    void coalesces() {
        var scheduler = Scheduler.deterministic();
        var scope = new TaskScope(scheduler);
        var runs = new ArrayList<Long>();
        var start = scheduler.nanos();
        var timer = new ScheduledTimer(scope, scheduler.clock(), () -> runs.add(scheduler.nanos() - start));
        timer.wakeAt(start + 50);
        timer.wakeAt(start + 80);
        timer.wakeAt(start + 30);
        timer.wakeAt(start + 40);
        timer.wakeAt(Long.MAX_VALUE);
        assertEquals(1, scheduler.pendingTasks());
        scheduler.advance(Duration.ofNanos(100));
        assertEquals(java.util.List.of(30L), runs);
        for (var i = 0; i < 1000; i++) {
            timer.wake();
        }
        assertEquals(1, scheduler.pendingTasks());
        scheduler.runDue();
        assertEquals(2, runs.size());
    }

    @Test
    @DisplayName("a body re-arms its timer, and a cancelled timer stays silent until armed again")
    void rearmAndCancel() {
        var scheduler = Scheduler.deterministic();
        var scope = new TaskScope(scheduler);
        var runs = new AtomicInteger();
        var holder = new ScheduledTimer[1];
        holder[0] = new ScheduledTimer(scope, scheduler.clock(), () -> {
            if (runs.incrementAndGet() < 3) {
                holder[0].wakeAt(scheduler.nanos() + 10);
            }
        });
        holder[0].wake();
        scheduler.advance(Duration.ofNanos(100));
        assertEquals(3, runs.get());
        holder[0].wakeAt(scheduler.nanos() + 10);
        holder[0].cancel();
        scheduler.advance(Duration.ofNanos(100));
        assertEquals(3, runs.get());
        holder[0].wake();
        scheduler.runDue();
        assertEquals(4, runs.get());
    }

    @Test
    @DisplayName("an arming raced from many threads never loses the earliest deadline")
    void racingArms() throws InterruptedException {
        var scheduler = Scheduler.deterministic();
        var scope = new TaskScope(scheduler);
        var runs = new AtomicInteger();
        var timer = new ScheduledTimer(scope, scheduler.clock(), runs::incrementAndGet);
        var start = scheduler.nanos();
        var threads = new ArrayList<Thread>();
        for (var thread = 0; thread < 8; thread++) {
            var offset = 1000 - thread * 100;
            threads.add(Thread.ofPlatform().start(() -> {
                for (var i = 0; i < 1000; i++) {
                    timer.wakeAt(start + offset + (i % 50));
                }
            }));
        }
        for (var thread : threads) {
            thread.join();
        }
        assertEquals(1, scheduler.pendingTasks());
        assertEquals(start + 300, scheduler.nextDueNanos().orElseThrow());
        scheduler.advance(Duration.ofSeconds(1));
        assertEquals(1, runs.get());
    }

    @Test
    @DisplayName("runs at its deadline when the clock moves between the reading of the deadline and the scheduling")
    void clockMovesWhileArming() {
        var inner = Scheduler.deterministic();
        var advanceBy = new AtomicLong();
        var scheduler = new AdvancingScheduler(inner, advanceBy);
        var runs = new AtomicInteger();
        var timer = new ScheduledTimer(new TaskScope(scheduler), scheduler.clock(), runs::incrementAndGet);
        var due = inner.nanos() + 1_000;
        advanceBy.set(1_000);
        timer.wakeAt(due);
        assertEquals(due, inner.nanos());
        assertEquals(1, inner.runDue(), "the arming was pushed past its deadline");
        assertEquals(1, runs.get());
    }

    /// A scheduler over a deterministic one that, once armed, advances the clock while it takes the next task, as
    /// another thread advancing it between the caller's reading and the scheduling would.
    private static final class AdvancingScheduler implements CustomScheduler {
        private final DeterministicScheduler inner;
        private final AtomicLong advanceBy;

        AdvancingScheduler(DeterministicScheduler inner, AtomicLong advanceBy) {
            this.inner = inner;
            this.advanceBy = advanceBy;
        }

        @Override
        public MonotonicClock clock() {
            return inner.clock();
        }

        @Override
        public Scheduled schedule(long delayNanos, Runnable task) {
            advance();
            return inner.schedule(delayNanos, task);
        }

        @Override
        public Scheduled scheduleAt(long dueNanos, Runnable task) {
            advance();
            return inner.scheduleAt(dueNanos, task);
        }

        private void advance() {
            var nanos = advanceBy.getAndSet(0);
            if (nanos > 0) {
                inner.advance(Duration.ofNanos(nanos));
            }
        }
    }

    /// A scheduler that only records its tasks, which the test runs by hand, and can be made to refuse them or to act
    /// while a task is being scheduled.
    private static final class RecordingScheduler implements CustomScheduler {
        final List<Runnable> tasks = new ArrayList<>();
        volatile java.util.function.Consumer<Runnable> whileScheduling = _ -> {
        };
        volatile RuntimeException refusal;

        @Override
        public MonotonicClock clock() {
            return () -> 7;
        }

        @Override
        public Scheduled schedule(long delayNanos, Runnable task) {
            if (refusal != null) {
                throw refusal;
            }
            tasks.add(task);
            whileScheduling.accept(task);
            return () -> tasks.remove(task);
        }
    }

    @Test
    @DisplayName("a scope reports its cancels, ignores what is scheduled or runs after its close, and survives a "
            + "scheduler that refuses or closes it mid-schedule")
    void scopeEdges() {
        var scheduler = new RecordingScheduler();
        var scope = new TaskScope(scheduler);
        assertEquals(7, scope.clock().nanos());
        assertNull(scope.currentTask(), "a thread that runs no task of the scope has no current task");
        var ran = new AtomicInteger();

        var handle = scope.schedule(0, ran::incrementAndGet);
        var cancelledTask = scheduler.tasks.getFirst();
        assertTrue(handle.cancel());
        assertFalse(handle.cancel(), "a second cancel reported a stop");
        cancelledTask.run();
        assertEquals(0, ran.get(), "a cancelled task ran when its scheduler ran it anyway");

        // a task cancelled from within the scheduler's own schedule call, before the scope holds its handle
        scheduler.whileScheduling = task -> assertTrue(((Scheduler.Scheduled) task).cancel());
        scope.schedule(0, ran::incrementAndGet);
        scheduler.whileScheduling = _ -> {
        };

        var failure = new IllegalStateException("refused");
        scheduler.refusal = failure;
        assertSame(failure, assertThrows(IllegalStateException.class, () -> scope.schedule(0, ran::incrementAndGet)));
        scheduler.refusal = null;

        // the scope closes while the scheduler takes a task, which is then cancelled as soon as it has a handle
        scheduler.tasks.clear();
        scheduler.whileScheduling = _ -> scope.close();
        scope.schedule(0, ran::incrementAndGet);
        assertEquals(List.of(), scheduler.tasks, "a task scheduled across the close stayed on the scheduler");
        scope.close();
        assertFalse(scope.schedule(0, ran::incrementAndGet).cancel(), "a task after the close was reported stopped");

        var late = new RecordingScheduler();
        var closing = new TaskScope(late);
        closing.schedule(0, ran::incrementAndGet);
        var closedTask = late.tasks.getFirst();
        closing.close();
        closedTask.run();
        assertEquals(0, ran.get(), "a task run after its scope closed ran");
    }

    @Test
    @DisplayName("awaitIdle gives up at its deadline while a task of the scope still runs")
    void awaitIdleDeadline() throws InterruptedException {
        try (var scheduler = Scheduler.ofThread(Thread.ofVirtual().factory())) {
            var scope = new TaskScope(scheduler);
            var started = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            scope.schedule(0, () -> {
                started.countDown();
                try {
                    release.await();
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            });
            assertTrue(started.await(5, TimeUnit.SECONDS));
            var before = System.nanoTime();
            scope.awaitIdle(before + TimeUnit.MILLISECONDS.toNanos(50));
            assertTrue(System.nanoTime() - before >= TimeUnit.MILLISECONDS.toNanos(50));
            release.countDown();
        }
    }

    @Test
    @DisplayName("a timer cancelled before it was ever armed stays silent")
    void cancelUnarmed() {
        var scheduler = Scheduler.deterministic();
        var runs = new AtomicInteger();
        var timer = new ScheduledTimer(new TaskScope(scheduler), scheduler.clock(), runs::incrementAndGet);
        timer.cancel();
        scheduler.advance(Duration.ofSeconds(1));
        assertEquals(0, runs.get());
        assertEquals(0, scheduler.pendingTasks());
    }

    @Test
    @DisplayName("a run that started before an earlier re-arming, too late for its cancel, does nothing: the new "
            + "arming runs the body once and a later arming queues no second task")
    void staleRun() throws Exception {
        var scheduler = new RecordingScheduler();
        var scope = new TaskScope(scheduler);
        var runs = new AtomicInteger();
        var timer = new ScheduledTimer(scope, scheduler.clock(), runs::incrementAndGet);
        timer.wakeAt(100);
        var first = scheduler.tasks.getFirst();
        // the timer's own lock: held here, it stops the first run after its scope took it and before it checks
        // which arming it belongs to, and, being reentrant, still lets this thread re-arm the timer
        var field = ScheduledTimer.class.getDeclaredField("lock");
        field.setAccessible(true);
        var timerLock = field.get(timer);
        Thread runner;
        synchronized (timerLock) {
            runner = Thread.ofPlatform().start(first);
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (runner.getState() != Thread.State.BLOCKED) {
                assertTrue(System.nanoTime() < deadline, "the first run never reached the timer");
                Thread.onSpinWait();
            }
            timer.wakeAt(50);
        }
        runner.join();
        assertEquals(0, runs.get(), "the run of a replaced arming ran the body");
        scheduler.tasks.remove(first);
        assertEquals(1, scheduler.tasks.size(), "the earlier arming queued no task");
        timer.wakeAt(80);
        assertEquals(1, scheduler.tasks.size(), "an arming later than the pending one queued a second task");
        scheduler.tasks.removeFirst().run();
        assertEquals(1, runs.get(), "the arming that replaced the stale run did not run the body once");
        assertEquals(List.of(), scheduler.tasks);
    }
}
