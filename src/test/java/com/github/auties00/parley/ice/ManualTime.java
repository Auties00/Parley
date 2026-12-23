package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.Scheduler;

import java.time.Duration;
import java.util.PriorityQueue;
import java.util.concurrent.atomic.AtomicLong;

/// Simulated time for ICE tests: a clock that moves only when [#advance(Duration)] is called, and schedulers whose
/// tasks run, in due order, on the thread that advances it.
final class ManualTime implements MonotonicClock {
    /// The current time.
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    /// The pending tasks of every scheduler.
    private final PriorityQueue<Task> queue = new PriorityQueue<>();

    /// The schedule order, which breaks ties.
    private long sequence;

    @Override
    public long nanos() {
        return now.get();
    }

    /// {@return a scheduler whose tasks run when time advances}
    IceScheduler scheduler() {
        return new IceScheduler() {
            private volatile boolean closed;

            @Override
            public Scheduler.Scheduled schedule(long delayNanos, Runnable task) {
                return enqueue(false, delayNanos, task);
            }

            @Override
            public Scheduler.Scheduled scheduleAt(long dueNanos, Runnable task) {
                return enqueue(true, dueNanos, task);
            }

            private Scheduler.Scheduled enqueue(boolean absolute, long time, Runnable task) {
                synchronized (queue) {
                    if (closed) {
                        return () -> false;
                    }
                    var current = now.get();
                    var due = absolute ? Math.max(time, current) : current + Math.max(0, time);
                    var entry = new Task(due, sequence++, task);
                    queue.add(entry);
                    return () -> {
                        synchronized (queue) {
                            var cancelled = !entry.cancelled && queue.contains(entry);
                            entry.cancelled = true;
                            return cancelled;
                        }
                    };
                }
            }

            @Override
            public void close() {
                closed = true;
            }
        };
    }

    /// Moves time forward, running every task that falls due on the way, at its due time.
    ///
    /// @param duration how far to move
    void advance(Duration duration) {
        var target = now.get() + duration.toNanos();
        while (true) {
            Task next;
            synchronized (queue) {
                next = queue.peek();
                if (next == null || next.due > target) {
                    break;
                }
                queue.poll();
            }
            now.set(Math.max(now.get(), next.due));
            if (!next.cancelled) {
                next.task.run();
            }
        }
        now.set(target);
    }

    /// Moves time forward in steps, pausing in real time between them so reader threads can deliver datagrams.
    ///
    /// @param duration how far to move
    /// @param step     the step
    void advanceSlowly(Duration duration, Duration step) throws InterruptedException {
        var steps = duration.toNanos() / step.toNanos();
        for (var i = 0; i < steps; i++) {
            advance(step);
            Thread.sleep(2);
        }
    }

    /// A scheduled task.
    private static final class Task implements Comparable<Task> {
        private final long due;
        private final long order;
        private final Runnable task;
        private volatile boolean cancelled;

        Task(long due, long order, Runnable task) {
            this.due = due;
            this.order = order;
            this.task = task;
        }

        @Override
        public int compareTo(Task other) {
            var byDue = Long.compare(due, other.due);
            return byDue != 0 ? byDue : Long.compare(order, other.order);
        }
    }
}
