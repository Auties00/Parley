package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.net.ThreadScheduler;
import com.github.auties00.parley.timeout.TaskScope;

import java.time.Duration;

/// The timer of an ICE agent: check pacing, retransmissions, nomination, consent and liveness all run as tasks on it.
///
/// Tasks run one at a time, in due order, never on the caller of [#schedule(long,Runnable)] or
/// [#scheduleAt(long,Runnable)], so a task can take the agent's lock without a reentrancy hazard. The production timer runs them on a [Scheduler], one the runtime shares
/// or a [ThreadScheduler] of the agent's own; tests use a timer driven by a hand-advanced clock.
interface IceScheduler extends AutoCloseable {
    /// Schedules a task.
    ///
    /// @param delayNanos the delay from now, in nanoseconds of the scheduler's clock; `0` or less runs it as soon as
    ///                   possible
    /// @param task       the task
    /// @return a handle that cancels the task
    Scheduler.Scheduled schedule(long delayNanos, Runnable task);

    /// Schedules a task at a time of the agent's clock.
    ///
    /// A deadline the agent keeps as a time is scheduled here rather than as a delay, so a clock another thread moves
    /// while the agent computes it never pushes the task past it.
    ///
    /// @param dueNanos the due time on the agent's clock; a time at or before now runs it as soon as possible
    /// @param task     the task
    /// @return a handle that cancels the task
    Scheduler.Scheduled scheduleAt(long dueNanos, Runnable task);

    /// Cancels every task and stops the scheduler; later schedules are ignored.
    @Override
    void close();

    /// Waits, after [#close()], for the task running to return and the scheduler's thread to end, at most until
    /// `deadline`, a value of [System#nanoTime()]; returns at once when called on that thread.
    ///
    /// @implSpec The default implementation returns at once, for a scheduler without a thread of its own.
    /// @param deadline the time the wait ends at the latest
    /// @throws InterruptedException if the calling thread is interrupted while it waits
    default void awaitTermination(long deadline) throws InterruptedException {
    }

    /// The agent's tasks on a [Scheduler]: closing it cancels them, and closes the scheduler too when the agent owns
    /// it.
    final class OnScheduler implements IceScheduler {
        /// The agent's tasks on the scheduler.
        private final TaskScope scope;

        /// The agent's clock, the one due times are given on.
        private final MonotonicClock clock;

        /// The scheduler the agent started for itself, closed with it, or `null` for a shared one.
        private final ThreadScheduler owned;

        /// Creates the agent's scope on a scheduler it shares with other layers, which outlives it.
        ///
        /// @param clock the agent's clock
        OnScheduler(Scheduler scheduler, MonotonicClock clock) {
            this(scheduler, clock, null);
        }

        /// Creates the agent's scope on `scheduler`, closing `owned` with it unless it is `null`.
        private OnScheduler(Scheduler scheduler, MonotonicClock clock, ThreadScheduler owned) {
            this.scope = new TaskScope(scheduler);
            this.clock = clock;
            this.owned = owned;
        }

        /// {@return the agent's tasks on a scheduler of its own, whose thread ends when the agent closes}
        ///
        /// @param scheduler the agent's own scheduler, reading the agent's clock
        static OnScheduler owning(ThreadScheduler scheduler) {
            return new OnScheduler(scheduler, scheduler.clock(), scheduler);
        }

        @Override
        public Scheduler.Scheduled schedule(long delayNanos, Runnable task) {
            return scope.schedule(delayNanos, task);
        }

        @Override
        public Scheduler.Scheduled scheduleAt(long dueNanos, Runnable task) {
            return scope.scheduleAt(clock, dueNanos, task);
        }

        @Override
        public void close() {
            scope.close();
            if (owned != null) {
                owned.close();
            }
        }

        @Override
        public void awaitTermination(long deadline) throws InterruptedException {
            scope.awaitIdle(deadline);
            if (owned != null) {
                owned.awaitTermination(Duration.ofNanos(Math.max(0, deadline - System.nanoTime())));
            }
        }
    }
}
