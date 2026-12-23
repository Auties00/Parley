package com.github.auties00.parley.net;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;

import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.Objects;
import java.util.PriorityQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/// A [Scheduler] that runs its tasks on one thread of its own, waiting on real time for the next due time on its
/// clock.
///
/// It is the scheduler that lets several layers, or several stacks, share one timer thread instead of starting one
/// each. The thread starts with the scheduler and ends with [#close()].
///
/// A task that throws a [RuntimeException] is logged at `WARNING` and skipped; the next task runs as usual.
///
/// # Lifecycle
///
/// Only [#close()] stops the scheduler. An interrupt of its thread, by a task that leaves its interrupt status set or
/// by an executor that shuts its threads down, is cleared and the thread goes on running the tasks, so the timers of
/// the layers sharing it never stop unseen. Once closed, the scheduler runs nothing: a task scheduled after
/// [#close()] is dropped, its handle's [cancel][Scheduler.Scheduled#cancel()] returning `false`, and the first such
/// task is logged at `WARNING`, since the layer that scheduled it was not closed before the scheduler as it should
/// be and its timers no longer run.
///
/// # Threading
///
/// Safe for use by several threads at once. [#schedule(long,Runnable)] and [#scheduleAt(long,Runnable)] take a lock
/// for a few instructions and never wait for a running task.
public final class ThreadScheduler implements Scheduler, AutoCloseable {
    /// The logger of the scheduler.
    private static final System.Logger LOGGER = ContextLogger.of(ThreadScheduler.class);

    /// The handle returned for a task scheduled after [#close()].
    private static final Scheduled IGNORED = () -> false;

    /// The diagnostic context of the scheduler, captured when it is created.
    private final LogContext logContext = LogContext.current();

    /// The lock guarding the queue.
    private final ReentrantLock lock = new ReentrantLock();

    /// Signalled when the queue's head changes or the scheduler closes.
    private final Condition changed = lock.newCondition();

    /// The pending tasks by due time; guarded by [#lock].
    private final PriorityQueue<ScheduledTask> queue = new PriorityQueue<>(ScheduledTask.WRAPPING_ORDER);

    /// The tasks cancelled while queued, which the queue is purged of once they are half of it, so a layer that
    /// re-arms its timer earlier and earlier leaves no growing tail of dead tasks behind.
    private final AtomicInteger cancelledQueued = new AtomicInteger();

    /// Whether a task scheduled after [#close()] was logged.
    private final AtomicBoolean warnedClosed = new AtomicBoolean();

    /// The clock due times are read on.
    private final MonotonicClock clock;

    /// The thread that runs the tasks.
    private final Thread thread;

    /// The sequence number of the next task, which breaks ties in scheduling order; guarded by [#lock].
    private long sequence;

    /// Whether [#close()] ran; guarded by [#lock].
    private boolean closed;

    /// Creates the scheduler and starts its thread.
    ///
    /// @param clock         the clock due times are read on
    /// @param threadFactory the factory of the thread
    /// @throws IllegalStateException if `threadFactory` refuses the thread
    ThreadScheduler(MonotonicClock clock, ThreadFactory threadFactory) {
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
        Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
        var thread = threadFactory.newThread(logContext.bind(this::run));
        if (thread == null) {
            throw new IllegalStateException("the thread factory refused the scheduler thread");
        }
        this.thread = thread;
        thread.start();
    }

    @Override
    public MonotonicClock clock() {
        return clock;
    }

    /// {@inheritDoc}
    ///
    /// A task scheduled after [#close()] never runs; the first one is logged at `WARNING`.
    @Override
    public Scheduled schedule(long delayNanos, Runnable task) {
        return enqueue(false, delayNanos, task);
    }

    /// {@inheritDoc}
    ///
    /// The due time is queued as given, so it does not depend on when the caller read the clock; a time the clock
    /// already passed is due now. A task scheduled after [#close()] never runs; the first one is logged at
    /// `WARNING`.
    @Override
    public Scheduled scheduleAt(long dueNanos, Runnable task) {
        return enqueue(true, dueNanos, task);
    }

    /// Queues a task due at `time`, or `time` after now on the clock when `absolute` is not set.
    private Scheduled enqueue(boolean absolute, long time, Runnable task) {
        Objects.requireNonNull(task, "task cannot be null");
        lock.lock();
        try {
            if (closed) {
                if (warnedClosed.compareAndSet(false, true) && LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "a task was scheduled on a closed scheduler and will never run: close "
                            + "the layers that use a scheduler before the scheduler");
                }
                return IGNORED;
            }
            var now = clock.nanos();
            // a time already passed is due now, behind the tasks queued for now before it
            var due = absolute ? (time - now < 0 ? now : time) : now + Math.max(0, time);
            var entry = new ScheduledTask(due, sequence++, task, cancelledQueued);
            queue.add(entry);
            purgeCancelled();
            if (queue.peek() == entry) {
                changed.signalAll();
            }
            return entry;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the tasks waiting to run, cancelled ones whose due time has not come included}
    public int pendingTasks() {
        lock.lock();
        try {
            return queue.size();
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the calling thread is the scheduler's own}
    public boolean isSchedulerThread() {
        return Thread.currentThread() == thread;
    }

    /// Drops every pending task and stops the thread once the task it runs, if any, returns. Calling it again has no
    /// effect.
    @Override
    public void close() {
        lock.lock();
        try {
            closed = true;
            for (var task : queue) {
                task.drop();
            }
            queue.clear();
            cancelledQueued.set(0);
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /// Waits, after [#close()], for the thread to end.
    ///
    /// @param timeout the longest time to wait
    /// @return whether the thread ended, at once when called on the thread itself
    /// @throws InterruptedException if the calling thread is interrupted while it waits
    public boolean awaitTermination(Duration timeout) throws InterruptedException {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        if (isSchedulerThread()) {
            return true;
        }
        return thread.join(timeout);
    }

    /// Drops the cancelled tasks from the queue once they are half of it and more than a few; the caller holds
    /// [#lock].
    private void purgeCancelled() {
        var cancelled = cancelledQueued.get();
        if (cancelled > 64 && cancelled * 2 > queue.size()) {
            ScheduledTask.purge(queue, cancelledQueued);
        }
    }

    /// Runs due tasks until the scheduler closes.
    private void run() {
        while (true) {
            ScheduledTask next;
            lock.lock();
            try {
                while (true) {
                    if (closed) {
                        return;
                    }
                    var head = queue.peek();
                    if (head == null) {
                        awaitChange(-1);
                        continue;
                    }
                    if (head.isCancelled()) {
                        queue.poll();
                        cancelledQueued.decrementAndGet();
                        continue;
                    }
                    var wait = head.due - clock.nanos();
                    if (wait > 0) {
                        awaitChange(wait);
                        continue;
                    }
                    queue.poll();
                    // a cancel from another thread may still win until this claim; once it is made, the task runs
                    if (head.claim()) {
                        next = head;
                        break;
                    }
                }
            } finally {
                lock.unlock();
            }
            try {
                next.task.run();
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "a scheduled task failed", exception);
                }
            }
            // a task may leave its interrupt status set, which would end the next wait at once
            Thread.interrupted();
        }
    }

    /// Waits for the queue to change or the scheduler to close, at most `nanos` when it is positive; the caller holds
    /// [#lock]. An interrupt ends the wait like a change: only [#close()] stops the scheduler.
    private void awaitChange(long nanos) {
        try {
            if (nanos < 0) {
                changed.await();
            } else {
                changed.awaitNanos(nanos);
            }
        } catch (InterruptedException exception) {
            // the status is cleared; the loop reads the queue and the close flag again
        }
    }

    @Override
    public String toString() {
        return "ThreadScheduler[" + thread.getName() + "]";
    }
}
