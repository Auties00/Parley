package com.github.auties00.parley.net;

/// A [Scheduler] of the application's own, such as one that runs the tasks on an executor or an event loop the
/// application already has.
///
/// {@snippet lang = java :
/// final class ExecutorScheduler implements CustomScheduler {
///     private final ScheduledExecutorService executor; // one thread, so tasks run one at a time
///
///     ExecutorScheduler(ScheduledExecutorService executor) {
///         this.executor = executor;
///     }
///
///     @Override
///     public MonotonicClock clock() {
///         return MonotonicClock.system();
///     }
///
///     @Override
///     public Scheduled schedule(long delayNanos, Runnable task) {
///         // claimed once, by the run or by the cancel: a running task is never reported cancelled
///         var claimed = new java.util.concurrent.atomic.AtomicBoolean();
///         var future = executor.schedule(() -> {
///             if (claimed.compareAndSet(false, true)) {
///                 task.run();
///             }
///         }, Math.max(0, delayNanos), TimeUnit.NANOSECONDS);
///         return () -> {
///             if (!claimed.compareAndSet(false, true)) {
///                 return false;
///             }
///             future.cancel(false);
///             return true;
///         };
///     }
/// }
/// }
///
/// @implSpec An implementation keeps every rule of the [Scheduler] contract: it runs the tasks one at a time, never
/// before their due time on [#clock()], those due at the same time in scheduling order, never on the caller within
/// [#schedule(long,Runnable)] or [#scheduleAt(long,Runnable)]; a task that throws stops no other; those two methods and
/// [Scheduler.Scheduled#cancel()] are safe from any thread and never block, and a cancel returns `true` only when the
/// task then never runs. A scheduler that runs two tasks at once breaks the layers that share it, whose timers assume
/// they run serially. An implementation whose clock another thread moves, as a simulation's is, overrides
/// [Scheduler#scheduleAt(long,Runnable)] to queue the task at its due time, since the default counts a delay from a
/// reading the clock may have left behind by the time the task is queued.
public non-sealed interface CustomScheduler extends Scheduler {
}
