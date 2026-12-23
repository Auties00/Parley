package com.github.auties00.parley.net;

import java.util.concurrent.ThreadFactory;

/// Runs the timers of the layers given one [ParleyRuntime]: each task runs once, when the scheduler's clock reaches
/// its due time or later.
///
/// A layer without a scheduler runs its timers on threads of its own, as it always has. A runtime given one through
/// [ParleyRuntime.Builder#scheduler(Scheduler)] hands it to the layers it is passed to, and those run their timers as
/// tasks on it instead, so the timers of a whole stack share one thread, or, under a [DeterministicScheduler], run
/// only when a test moves time forward. The layers that honour it, and the threads the others keep, are listed in
/// the `net` package documentation; a DTLS handshake times out on real time as well, whatever the scheduler, as
/// `DtlsTransport.handshake` says.
///
/// The built-in schedulers are a [ThreadScheduler], which runs the tasks on one thread of its own, and a
/// [DeterministicScheduler], which runs them on the thread that advances its manual clock. A [CustomScheduler] runs
/// them however the application decides, on an event loop of its own for instance.
///
/// {@snippet lang = java :
/// try (var timers = Scheduler.ofThread(Thread.ofPlatform().daemon(true).factory())) {
///     var runtime = ParleyRuntime.builder()
///             .scheduler(timers)
///             .build();
///     var agent = IceAgent.builder().runtime(runtime).build();
///     var dtls = DtlsTransport.over(agent, DtlsConfig.of(certificate).withRuntime(runtime));
///     // the agent's checks and the DTLS retransmissions now share the timers' thread
/// }
/// }
///
/// # Contract
///
/// A scheduler runs the tasks it is given one at a time, never two at once, and runs a task no earlier than its due
/// time, read on [#clock()]; tasks due at the same time run in the order they were scheduled. It never runs a task on
/// the thread that called [#schedule(long,Runnable)] or [#scheduleAt(long,Runnable)], within that call. A task that
/// throws does not stop the others. The layers rely on all of this: a layer's tasks take the layer's lock, and a task
/// may schedule the next one.
///
/// # Threading
///
/// [#schedule(long,Runnable)], [#scheduleAt(long,Runnable)] and [Scheduled#cancel()] may be called from any thread,
/// the receive path's reader threads included, and must not block. Tasks must not block either: every timer of every
/// layer sharing the scheduler waits behind a task that blocks.
///
/// # Ownership
///
/// The application owns a scheduler and closes it, if it has resources, after the layers that use it. A layer never
/// closes the scheduler it was given: when it closes it cancels its own tasks, and no task of it starts after its
/// `close` returned, except one already running on another thread.
public sealed interface Scheduler permits ThreadScheduler, DeterministicScheduler, CustomScheduler {
    /// {@return the clock the due times of tasks are read on}
    ///
    /// A [ParleyRuntime] given this scheduler and no clock of its own takes this one, so its layers compute their
    /// deadlines on the same time base the scheduler waits on.
    ///
    /// A layer queues its deadlines at their absolute time through [#scheduleAt(long,Runnable)] only when its own
    /// clock is this very instance; with any other clock, even one reading the same time base, it converts each
    /// deadline into a delay, and a clock that moves between that conversion and the queuing delays the task by as
    /// much. An implementation therefore returns the same instance on every call, and an application that gives a
    /// runtime both a scheduler and a clock gives it this one.
    ///
    /// @implSpec Return the same instance on every call.
    MonotonicClock clock();

    /// Schedules a task to run once, `delayNanos` after now on [#clock()].
    ///
    /// @param delayNanos the delay, in nanoseconds; zero or less runs the task as soon as the scheduler can
    /// @param task       the task
    /// @return the handle that cancels the task
    Scheduled schedule(long delayNanos, Runnable task);

    /// Schedules a task to run once, when [#clock()] reaches `dueNanos`.
    ///
    /// A layer whose deadline is a time on the clock schedules it here rather than as a delay: a delay counts from
    /// the scheduler's own reading of the clock, within [#schedule(long,Runnable)], so a clock that moved after the
    /// caller read it, a [DeterministicScheduler] advanced by another thread for instance, would push the task back
    /// by as much, past the deadline it stands for.
    ///
    /// @implSpec The default implementation schedules the task `dueNanos` minus a reading of [#clock()] from now
    /// through [#schedule(long,Runnable)], which is exact only while the clock cannot move between that reading and
    /// the scheduling. An implementation whose clock another thread moves overrides it, queueing the task at
    /// `dueNanos` itself.
    /// @param dueNanos the due time, on [#clock()]; a time at or before now runs the task as soon as the scheduler can
    /// @param task     the task
    /// @return the handle that cancels the task
    default Scheduled scheduleAt(long dueNanos, Runnable task) {
        return schedule(dueNanos - clock().nanos(), task);
    }

    /// {@return a scheduler that runs its tasks on one thread started from `threadFactory`, reading time on the
    /// system clock}
    ///
    /// @param threadFactory the factory of the scheduler's thread
    /// @throws IllegalStateException if the factory refuses the thread
    static ThreadScheduler ofThread(ThreadFactory threadFactory) {
        return new ThreadScheduler(MonotonicClock.system(), threadFactory);
    }

    /// {@return a scheduler that runs its tasks on one thread started from `threadFactory`, reading time on `clock`}
    ///
    /// The thread waits on real time for the interval `clock` says is left, so a clock that does not follow real
    /// time belongs with a [DeterministicScheduler] instead.
    ///
    /// @param clock         the clock due times are read on
    /// @param threadFactory the factory of the scheduler's thread
    /// @throws IllegalStateException if the factory refuses the thread
    static ThreadScheduler ofThread(MonotonicClock clock, ThreadFactory threadFactory) {
        return new ThreadScheduler(clock, threadFactory);
    }

    /// {@return a scheduler whose clock moves only when the caller advances it, running the due tasks on the thread
    /// that does, starting at one second}
    static DeterministicScheduler deterministic() {
        return new DeterministicScheduler(1_000_000_000L);
    }

    /// A task scheduled on a [Scheduler].
    @FunctionalInterface
    interface Scheduled {
        /// Cancels the task unless it already started: a task this call cancels never runs, and one that started
        /// runs to its end. Cancelling a task twice, or one that ran, has no effect.
        ///
        /// A scheduler decides at one instant whether a task starts, so a cancel racing that instant from another
        /// thread either stops the task and returns `true`, or finds it started and returns `false`; never both.
        ///
        /// @return whether this call stopped the task from running: `false` when it started, ran, was cancelled
        ///         before, or was never queued because its scheduler had closed
        boolean cancel();
    }
}
