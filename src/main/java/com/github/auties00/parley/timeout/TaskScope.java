package com.github.auties00.parley.timeout;

import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.Scheduler;

import java.time.Duration;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Objects;
import java.util.Set;

/// The tasks one layer schedules on a [Scheduler] it shares with others: closing the scope cancels them without
/// closing the scheduler, and lets the layer wait for the one that runs.
///
/// Each task runs under the [LogContext] the scope was created in, as a task on a thread of the layer's own would.
/// A task scheduled after [#close()] never runs, and none starts once `close` returned.
public final class TaskScope implements AutoCloseable {
    /// The handle returned for a task scheduled after [#close()].
    private static final Scheduler.Scheduled IGNORED = () -> false;

    /// The scheduler the tasks run on.
    private final Scheduler scheduler;

    /// The diagnostic context the tasks run in.
    private final LogContext logContext = LogContext.current();

    /// Guards [#pending], [#closed], [#running] and [#current].
    private final Object lock = new Object();

    /// The tasks scheduled and not yet started or cancelled; guarded by [#lock].
    private final Set<Entry> pending = Collections.newSetFromMap(new IdentityHashMap<>());

    /// Whether [#close()] ran; guarded by [#lock].
    private boolean closed;

    /// The thread running a task of this scope, or `null`; guarded by [#lock].
    private Thread running;

    /// The task [#running] runs, or `null`; guarded by [#lock].
    private Entry current;

    /// Creates a scope over `scheduler`.
    ///
    /// @param scheduler the shared scheduler
    public TaskScope(Scheduler scheduler) {
        this.scheduler = Objects.requireNonNull(scheduler, "scheduler cannot be null");
    }

    /// {@return the clock of the scheduler}
    public MonotonicClock clock() {
        return scheduler.clock();
    }

    /// Schedules a task of this scope.
    ///
    /// @param delayNanos the delay, in nanoseconds of the scheduler's clock
    /// @param task       the task
    /// @return the handle that cancels it
    public Scheduler.Scheduled schedule(long delayNanos, Runnable task) {
        return enqueue(null, delayNanos, task);
    }

    /// Schedules a task of this scope to run when `clock` reaches `dueNanos`.
    ///
    /// On the scheduler's own [clock][Scheduler#clock()] the task is queued at `dueNanos` through
    /// [Scheduler#scheduleAt(long,Runnable)], so a clock that moves while the caller computes the deadline never
    /// delays it. Any other clock is a time base of its own, and the due time is translated into a delay through a
    /// reading of it.
    ///
    /// @param clock    the clock `dueNanos` is a time of, the layer's
    /// @param dueNanos the due time on `clock`; a time at or before now runs the task as soon as the scheduler can
    /// @param task     the task
    /// @return the handle that cancels it
    public Scheduler.Scheduled scheduleAt(MonotonicClock clock, long dueNanos, Runnable task) {
        return enqueue(Objects.requireNonNull(clock, "clock cannot be null"), dueNanos, task);
    }

    /// Schedules a task of this scope at `time` on `clock`, or `time` after now when `clock` is `null`.
    private Scheduler.Scheduled enqueue(MonotonicClock clock, long time, Runnable task) {
        var entry = new Entry(task);
        synchronized (lock) {
            if (closed) {
                return IGNORED;
            }
            pending.add(entry);
        }
        Scheduler.Scheduled handle;
        try {
            if (clock == null) {
                handle = scheduler.schedule(time, entry);
            } else if (clock == scheduler.clock()) {
                handle = scheduler.scheduleAt(time, entry);
            } else {
                handle = scheduler.schedule(time - clock.nanos(), entry);
            }
        } catch (RuntimeException exception) {
            synchronized (lock) {
                pending.remove(entry);
            }
            throw exception;
        }
        synchronized (lock) {
            entry.handle = handle;
            if (closed) {
                handle.cancel();
            }
        }
        return entry;
    }

    /// {@return whether the calling thread runs a task of this scope}
    public boolean inTask() {
        synchronized (lock) {
            return running == Thread.currentThread();
        }
    }

    /// {@return the handle of the task of this scope the calling thread runs, the one [#schedule(long,Runnable)]
    /// returned for it, or `null` when the thread runs none}
    ///
    /// A task that is scheduled again and again with the same [Runnable] tells its runs apart with it, without
    /// allocating a closure per run.
    Scheduler.Scheduled currentTask() {
        synchronized (lock) {
            return running == Thread.currentThread() ? current : null;
        }
    }

    /// Cancels every pending task; later ones are ignored. Calling it again has no effect.
    @Override
    public void close() {
        Entry[] cancelled;
        synchronized (lock) {
            if (closed) {
                return;
            }
            closed = true;
            cancelled = pending.toArray(Entry[]::new);
            pending.clear();
        }
        for (var entry : cancelled) {
            var handle = entry.handle;
            if (handle != null) {
                handle.cancel();
            }
        }
    }

    /// Waits until no task of this scope runs on another thread, at most until `deadline`, a value of
    /// [System#nanoTime()]; returns at once on the thread that runs one.
    ///
    /// @param deadline the time the wait ends at the latest
    /// @throws InterruptedException if the calling thread is interrupted while it waits
    public void awaitIdle(long deadline) throws InterruptedException {
        synchronized (lock) {
            while (running != null && running != Thread.currentThread()) {
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    return;
                }
                var millis = Math.max(1, Duration.ofNanos(left).toMillis());
                lock.wait(millis);
            }
        }
    }

    /// A task of the scope, its own handle.
    private final class Entry implements Runnable, Scheduler.Scheduled {
        /// The task.
        private final Runnable task;

        /// The scheduler's handle, set once the scheduler returned it; guarded by [#lock].
        private Scheduler.Scheduled handle;

        /// Creates an entry.
        private Entry(Runnable task) {
            this.task = task;
        }

        @Override
        public void run() {
            synchronized (lock) {
                if (closed || !pending.remove(this)) {
                    return;
                }
                running = Thread.currentThread();
                current = this;
            }
            try {
                logContext.run(task);
            } finally {
                synchronized (lock) {
                    running = null;
                    current = null;
                    lock.notifyAll();
                }
            }
        }

        /// {@inheritDoc}
        ///
        /// The task is stopped once it leaves the scope's pending tasks, whatever the scheduler's handle reports.
        @Override
        public boolean cancel() {
            Scheduler.Scheduled scheduled;
            synchronized (lock) {
                if (!pending.remove(this)) {
                    return false;
                }
                scheduled = handle;
            }
            if (scheduled != null) {
                scheduled.cancel();
            }
            return true;
        }
    }
}
