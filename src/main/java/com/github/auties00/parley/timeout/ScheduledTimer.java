package com.github.auties00.parley.timeout;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.Scheduler;

import java.util.Objects;

/// One re-armable timer of a layer on a shared [Scheduler]: the layer's body runs once per arming, at the earliest
/// time it was armed for, and the body arms it again for its next deadline.
///
/// It stands in for a layer's own timer thread, which loops "work, then wait until the next deadline or a signal":
/// [#wakeAt(long)] is the deadline, [#wake()] the signal. Arming it for a time later than the one it is armed for
/// changes nothing, so a burst of signals costs one scheduled task. The body runs on the scheduler, never two runs at
/// once, and a run that started before a re-arming ends before the next one starts.
public final class ScheduledTimer {
    /// No pending run.
    private static final long NONE = Long.MAX_VALUE;

    /// The scope the runs are scheduled in.
    private final TaskScope scope;

    /// The clock deadlines are read on.
    private final MonotonicClock clock;

    /// The body.
    private final Runnable body;

    /// The task every arming schedules, one for the life of the timer, so arming allocates no closure.
    private final Runnable fire = this::fire;

    /// Guards [#due] and [#handle].
    private final Object lock = new Object();

    /// The time the pending run is due, [#NONE] without one; guarded by [#lock].
    private long due = NONE;

    /// The pending run, or `null`; guarded by [#lock]. A run whose handle is not this one, cancelled too late to stop
    /// it, does nothing, so it never clears the arming that replaced it.
    private Scheduler.Scheduled handle;

    /// Creates a timer, not armed.
    ///
    /// @param scope the scope of the layer
    /// @param clock the clock deadlines are given on, the layer's
    /// @param body  the work of one run, which arms the timer again when it has more to do
    public ScheduledTimer(TaskScope scope, MonotonicClock clock, Runnable body) {
        this.scope = Objects.requireNonNull(scope, "scope cannot be null");
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
        this.body = Objects.requireNonNull(body, "body cannot be null");
    }

    /// Arms the timer so the body runs at `dueNanos` at the latest; a deadline at or before now runs it as soon as
    /// the scheduler can, and [Long#MAX_VALUE] leaves the timer as it is.
    ///
    /// @param dueNanos the deadline on the layer's clock
    public void wakeAt(long dueNanos) {
        if (dueNanos == NONE) {
            return;
        }
        synchronized (lock) {
            if (handle != null && dueNanos >= due) {
                return;
            }
            if (handle != null) {
                handle.cancel();
            }
            due = dueNanos;
            handle = scope.scheduleAt(clock, dueNanos, fire);
        }
    }

    /// Arms the timer to run the body as soon as the scheduler can.
    public void wake() {
        wakeAt(clock.nanos());
    }

    /// Cancels the pending run, if any.
    public void cancel() {
        synchronized (lock) {
            if (handle != null) {
                handle.cancel();
                handle = null;
                due = NONE;
            }
        }
    }

    /// Runs the body for the arming whose task runs now, clearing it first so the body can arm the timer again.
    private void fire() {
        // the task running is never null here: the timer schedules this method only as a task of its scope
        var running = scope.currentTask();
        synchronized (lock) {
            if (running != handle) {
                return;
            }
            handle = null;
            due = NONE;
        }
        body.run();
    }
}
