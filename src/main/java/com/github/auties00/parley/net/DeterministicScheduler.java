package com.github.auties00.parley.net;

import java.time.Duration;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.PriorityQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

/// A [Scheduler] for simulations and tests: its clock moves only when the caller advances it, and the due tasks run
/// on the thread that does, so the timers of every layer given it fire at exact, repeatable times.
///
/// {@snippet lang = java :
/// var scheduler = Scheduler.deterministic();
/// var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
/// var session = RtpSession.builder(transport).runtime(runtime).build();
/// scheduler.advance(Duration.ofSeconds(5)); // every report and retry due in those five seconds runs, in order
/// }
///
/// [#advance(Duration)] moves the clock to the due time of each task on the way before it runs it, so a task reads
/// the time it was due at, and the tasks it schedules within the interval run within the same call. [#runDue()] runs
/// what is due without moving the clock. The receive path is not simulated: a packet read by a socket still arrives
/// on the socket's thread, stamped with this clock, so a test over real sockets advances time in steps and lets the
/// packets arrive between them. Nor is every deadline: a DTLS handshake times out on real time as well as on this
/// clock, as `DtlsTransport.handshake` says, so a test that leaves the clock standing for longer than the handshake
/// timeout fails the handshake.
///
/// # Failures
///
/// A task that throws does not stop the others: the call that ran it runs every other due task and then rethrows
/// the first failure, with the later ones [suppressed][Throwable#addSuppressed(Throwable)]. An [Error] is rethrown
/// the same way.
///
/// # Threading
///
/// Safe for use by several threads at once: [#schedule(long,Runnable)] and [#scheduleAt(long,Runnable)] may be called
/// from any thread, and two threads that advance the clock at once take turns, so tasks still run one at a time. A
/// task given its due time through [#scheduleAt(long,Runnable)] runs at the advance that reaches it however the
/// clock moved while the caller computed it; one due before the scheduling, because another thread advanced past
/// it, runs at the next [#runDue()] or advance. A task must not advance the clock itself: [#advance(Duration)],
/// [#advanceTo(long)], [#runDue()] and [#runNext()] throw [IllegalStateException] when called from a task.
public final class DeterministicScheduler implements Scheduler {
    /// Guards [#queue], [#sequence] and [#now].
    private final Object queueLock = new Object();

    /// Held while tasks run, so they run one at a time.
    private final ReentrantLock runLock = new ReentrantLock();

    /// The pending tasks by due time; guarded by [#queueLock].
    private final PriorityQueue<ScheduledTask> queue = new PriorityQueue<>(ScheduledTask.ABSOLUTE_ORDER);

    /// The tasks cancelled while queued, which the queue is purged of once they are half of it, so a layer that
    /// re-arms its timer earlier and earlier leaves no growing tail of dead tasks behind.
    private final AtomicInteger cancelledQueued = new AtomicInteger();

    /// The clock the scheduler exposes, reading [#now].
    private final MonotonicClock clock = this::nanos;

    /// The current time; written under [#queueLock], read without it.
    private volatile long now;

    /// The sequence number of the next task; guarded by [#queueLock].
    private long sequence;

    /// The tasks run so far; guarded by [#runLock].
    private long ran;

    /// Creates a scheduler whose clock starts at `startNanos`.
    DeterministicScheduler(long startNanos) {
        this.now = startNanos;
    }

    /// {@return a scheduler whose clock starts at `startNanos`}
    ///
    /// @param startNanos the first reading of the clock
    public static DeterministicScheduler startingAt(long startNanos) {
        return new DeterministicScheduler(startNanos);
    }

    /// {@return the manual clock: it reads the current time and moves only through this scheduler}
    @Override
    public MonotonicClock clock() {
        return clock;
    }

    /// {@return the current time of the clock, in nanoseconds}
    public long nanos() {
        return now;
    }

    @Override
    public Scheduled schedule(long delayNanos, Runnable task) {
        return enqueue(false, delayNanos, task);
    }

    /// {@inheritDoc}
    ///
    /// The due time is queued under the lock that moves the clock, so an advance either runs the task or finds it
    /// not yet queued, and never delays it; a time the clock already passed is due now.
    @Override
    public Scheduled scheduleAt(long dueNanos, Runnable task) {
        return enqueue(true, dueNanos, task);
    }

    /// Queues a task due at `time`, or `time` after now when `absolute` is not set.
    private Scheduled enqueue(boolean absolute, long time, Runnable task) {
        Objects.requireNonNull(task, "task cannot be null");
        synchronized (queueLock) {
            long due;
            if (absolute) {
                // a time already passed is due now, behind the tasks queued for now before it
                due = Math.max(time, now);
            } else {
                var delay = Math.max(0, time);
                due = delay > Long.MAX_VALUE - now ? Long.MAX_VALUE : now + delay;
            }
            var entry = new ScheduledTask(due, sequence++, task, cancelledQueued);
            queue.add(entry);
            purgeCancelled();
            return entry;
        }
    }

    /// Runs every task due at the current time, those the tasks schedule for it included, without moving the clock.
    ///
    /// @return the tasks that ran
    /// @throws IllegalStateException if called from a task of this scheduler
    /// @throws RuntimeException      the first failure of a task that ran, after every due task ran
    public int runDue() {
        return runUntil(now, false);
    }

    /// Moves the clock forward by `duration`, running each task that falls due on the way at its due time.
    ///
    /// @param duration how far to move, zero or more
    /// @return the tasks that ran
    /// @throws IllegalArgumentException if `duration` is negative
    /// @throws IllegalStateException    if called from a task of this scheduler
    /// @throws RuntimeException         the first failure of a task that ran, after every due task ran
    public int advance(Duration duration) {
        Objects.requireNonNull(duration, "duration cannot be null");
        if (duration.isNegative()) {
            throw new IllegalArgumentException("duration cannot be negative: " + duration);
        }
        var nanos = duration.toNanos();
        var current = now;
        return runUntil(nanos > Long.MAX_VALUE - current ? Long.MAX_VALUE : current + nanos, true);
    }

    /// Moves the clock forward to `targetNanos`, running each task that falls due on the way at its due time; a
    /// target in the past only runs what is due now.
    ///
    /// @param targetNanos the time to move to
    /// @return the tasks that ran
    /// @throws IllegalStateException if called from a task of this scheduler
    /// @throws RuntimeException      the first failure of a task that ran, after every due task ran
    public int advanceTo(long targetNanos) {
        return runUntil(Math.max(targetNanos, now), true);
    }

    /// Moves the clock to the due time of the earliest pending task, unless it is due already, and runs every task
    /// due then.
    ///
    /// @return the tasks that ran, `0` when none is pending
    /// @throws IllegalStateException if called from a task of this scheduler
    /// @throws RuntimeException      the first failure of a task that ran, after every due task ran
    public int runNext() {
        var next = nextDueNanos();
        if (next.isEmpty()) {
            return 0;
        }
        return runUntil(Math.max(next.getAsLong(), now), true);
    }

    /// {@return the due time of the earliest pending task, or empty when none is pending}
    public OptionalLong nextDueNanos() {
        synchronized (queueLock) {
            dropCancelled();
            var head = queue.peek();
            return head == null ? OptionalLong.empty() : OptionalLong.of(head.due);
        }
    }

    /// {@return the tasks that are scheduled and not cancelled}
    public int pendingTasks() {
        synchronized (queueLock) {
            var count = 0;
            for (var task : queue) {
                if (task.isQueued()) {
                    count++;
                }
            }
            return count;
        }
    }

    /// {@return the tasks run since the scheduler was created}
    public long tasksRun() {
        runLock.lock();
        try {
            return ran;
        } finally {
            runLock.unlock();
        }
    }

    /// Runs the tasks due up to `target` in due order, moving the clock to each one's due time when `move` is set,
    /// and to `target` once none is left.
    private int runUntil(long target, boolean move) {
        if (runLock.isHeldByCurrentThread()) {
            throw new IllegalStateException("a task cannot advance the scheduler that runs it");
        }
        runLock.lock();
        try {
            var count = 0;
            RuntimeException failure = null;
            Error error = null;
            while (true) {
                ScheduledTask next;
                synchronized (queueLock) {
                    dropCancelled();
                    next = queue.peek();
                    if (next == null || next.due > target) {
                        if (move && target > now) {
                            now = target;
                        }
                        break;
                    }
                    queue.poll();
                    // a cancel from another thread may still win until this claim; once it is made, the task runs
                    if (!next.claim()) {
                        continue;
                    }
                    if (move && next.due > now) {
                        now = next.due;
                    }
                }
                count++;
                ran++;
                try {
                    next.task.run();
                } catch (RuntimeException exception) {
                    if (failure == null && error == null) {
                        failure = exception;
                    } else {
                        (error != null ? error : failure).addSuppressed(exception);
                    }
                } catch (Error exception) {
                    if (error == null) {
                        error = exception;
                        if (failure != null) {
                            error.addSuppressed(failure);
                        }
                    } else {
                        error.addSuppressed(exception);
                    }
                }
            }
            if (error != null) {
                throw error;
            }
            if (failure != null) {
                throw failure;
            }
            return count;
        } finally {
            runLock.unlock();
        }
    }

    /// Removes the cancelled tasks at the head of the queue; the caller holds [#queueLock].
    private void dropCancelled() {
        while (!queue.isEmpty() && queue.peek().isCancelled()) {
            queue.poll();
            cancelledQueued.decrementAndGet();
        }
    }

    /// Drops the cancelled tasks from the queue once they are half of it and more than a few; the caller holds
    /// [#queueLock].
    private void purgeCancelled() {
        var cancelled = cancelledQueued.get();
        if (cancelled > 64 && cancelled * 2 > queue.size()) {
            ScheduledTask.purge(queue, cancelledQueued);
        }
    }

    @Override
    public String toString() {
        return "DeterministicScheduler[now=" + now + ", pending=" + pendingTasks() + "]";
    }
}
