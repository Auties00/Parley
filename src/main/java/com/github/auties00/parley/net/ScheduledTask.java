package com.github.auties00.parley.net;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.util.Collection;
import java.util.Comparator;
import java.util.concurrent.atomic.AtomicInteger;

/// A task queued on a [ThreadScheduler] or a [DeterministicScheduler], its own [Scheduler.Scheduled] handle.
///
/// Whether the task runs is decided by one compare-and-set on its state: the scheduler [claims][#claim()] it as it
/// takes it off the queue to run it, and [#cancel()] claims it to stop it, so exactly one of the two wins and a task
/// is never both cancelled and run.
final class ScheduledTask implements Scheduler.Scheduled {
    /// The order of a queue whose due times are absolute: earlier due time first, then scheduling order.
    static final Comparator<ScheduledTask> ABSOLUTE_ORDER = (first, second) -> {
        var byDue = Long.compare(first.due, second.due);
        return byDue != 0 ? byDue : Long.compare(first.sequence, second.sequence);
    };

    /// The order of a queue whose due times are readings of a clock that may wrap, as [System#nanoTime()] may:
    /// compared by their difference, then scheduling order.
    static final Comparator<ScheduledTask> WRAPPING_ORDER = (first, second) -> {
        var byDue = Long.compare(first.due - second.due, 0);
        return byDue != 0 ? byDue : Long.compare(first.sequence, second.sequence);
    };

    /// Queued, neither started nor cancelled.
    private static final int QUEUED = 0;

    /// Taken off the queue to run.
    private static final int STARTED = 1;

    /// Cancelled while queued.
    private static final int CANCELLED = 2;

    /// Dropped with the rest of the queue when its scheduler closed.
    private static final int DROPPED = 3;

    /// The handle of [#state].
    private static final VarHandle STATE;

    static {
        try {
            STATE = MethodHandles.lookup().findVarHandle(ScheduledTask.class, "state", int.class);
        } catch (ReflectiveOperationException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    /// The due time.
    final long due;

    /// The scheduling order.
    final long sequence;

    /// The task.
    final Runnable task;

    /// The scheduler's count of the tasks cancelled while queued.
    private final AtomicInteger cancelledQueued;

    /// One of [#QUEUED], [#STARTED], [#CANCELLED] and [#DROPPED]; read and written through [#STATE].
    @SuppressWarnings("unused")
    private volatile int state;

    /// Creates a queued task.
    ///
    /// @param due             the due time
    /// @param sequence        the scheduling order
    /// @param task            the task
    /// @param cancelledQueued the scheduler's count of the tasks cancelled while queued, which a cancel increments
    ScheduledTask(long due, long sequence, Runnable task, AtomicInteger cancelledQueued) {
        this.due = due;
        this.sequence = sequence;
        this.task = task;
        this.cancelledQueued = cancelledQueued;
    }

    @Override
    public boolean cancel() {
        if (!STATE.compareAndSet(this, QUEUED, CANCELLED)) {
            return false;
        }
        cancelledQueued.incrementAndGet();
        return true;
    }

    /// Claims the task to run it, once the scheduler took it off its queue.
    ///
    /// @return whether it runs: `false` when it was cancelled first, and the scheduler then counts one cancelled task
    ///         less
    boolean claim() {
        if (STATE.compareAndSet(this, QUEUED, STARTED)) {
            return true;
        }
        cancelledQueued.decrementAndGet();
        return false;
    }

    /// Drops the task with the queue of a scheduler that closed, so a later cancel reports that it stopped nothing.
    void drop() {
        STATE.compareAndSet(this, QUEUED, DROPPED);
    }

    /// {@return whether the task was cancelled while queued}
    boolean isCancelled() {
        return state == CANCELLED;
    }

    /// {@return whether the task is queued, neither started nor cancelled}
    boolean isQueued() {
        return state == QUEUED;
    }

    /// Removes the cancelled tasks of a queue and takes them off the scheduler's count; the caller holds the queue's
    /// lock.
    ///
    /// @param queue           the queue
    /// @param cancelledQueued the scheduler's count of the tasks cancelled while queued
    static void purge(Collection<ScheduledTask> queue, AtomicInteger cancelledQueued) {
        var removed = new int[1];
        queue.removeIf(queued -> {
            if (queued.isCancelled()) {
                removed[0]++;
                return true;
            }
            return false;
        });
        cancelledQueued.addAndGet(-removed[0]);
    }
}
