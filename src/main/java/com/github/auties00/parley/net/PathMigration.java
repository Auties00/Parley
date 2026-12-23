package com.github.auties00.parley.net;

import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/// A make-before-break move of the layers over a [SwitchableDatagramTransport] onto another path: the new path is
/// already up, the switch is atomic, and the old path keeps delivering for a grace period before it closes.
///
/// It serves any change of network path that keeps the endpoint on the other side: a mobile device that moves
/// from one network to another, a failover to a backup server or relay that forwards to the same peer, an edge
/// selection that moves to a closer server of a pool, or a test that swaps an in-memory link. The DTLS association,
/// the SRTP contexts, a demultiplexer or an RTP session above the switchable transport keep their state, so nothing
/// is renegotiated.
///
/// {@snippet lang = java :
/// var path = SwitchableDatagramTransport.over(UdpPath.open(runtime, bind, false));
/// var dtls = DtlsTransport.over(path, DtlsConfig.of(certificate).withRuntime(runtime));
/// // ... the device changes network: a path through the new interface is opened and named
/// var next = UdpPath.open(runtime, newBind, false);
/// next.connect(serverAddress);
/// var migration = PathMigration.move(path, next, Duration.ofSeconds(2), runtime);
/// // datagrams now leave on next; the old path closes two seconds later
/// }
///
/// When the endpoint on the new path is not the same one, as when a new server holds a new DTLS endpoint, the
/// application builds a second stack over the new path and moves what runs above, such as an RTP session over a
/// keyed SRTP transport, onto a switchable transport under that layer instead.
///
/// # Lifecycle
///
/// [#move(SwitchableDatagramTransport,DatagramTransport,Duration,ParleyRuntime)] switches at once and starts the
/// grace period. When it ends the old path stops delivering and is closed, and the migration is complete.
/// [#completeNow()] ends the grace period early. [#rollBack()] switches back to the old path before the grace period
/// ended and closes the new one, which is how an application gives up on a path that turned out not to carry
/// traffic; it is refused, and the grace period goes on, once the application switched the transport again itself.
///
/// The old path is closed off the scheduler: when the grace period ends as a task of the runtime's scheduler, the
/// path stops delivering within the task and is closed on a [ParleyThreadRole#SHORT_LIVED] thread, so a close that
/// blocks, such as an ICE agent's, which waits for its threads, holds back no timer of the layers sharing the
/// scheduler. The migration is [done][#isDone()] once the old path closed, so under a [DeterministicScheduler] the
/// advance that ends the grace period returns before it is: [#awaitDone(Duration)] waits for the close. From the end
/// of the grace period until the close returns the transport refuses to switch back to the old path, as
/// [SwitchableDatagramTransport#switchTo(DatagramTransport)] says.
///
/// A grace period of zero closes the old path within
/// [#move(SwitchableDatagramTransport,DatagramTransport,Duration,ParleyRuntime)]: a send another thread started just
/// before the switch, which read the old path and reaches it only after it closed, then fails as a send on a closed
/// path does. A grace period as long as one send keeps such sends whole.
///
/// # Threading
///
/// Safe for use by several threads at once: every move reads the path it leaves and switches in one step, so moves
/// racing on one transport each leave, and retire, a different path. The grace period runs on the runtime's
/// [scheduler][ParleyRuntime#scheduler()] when it has one, so a [DeterministicScheduler] times it, and otherwise on
/// one [ParleyThreadRole#SHORT_LIVED] thread that sleeps through it.
public final class PathMigration {
    /// The switchable transport moved.
    private final SwitchableDatagramTransport transport;

    /// The path left.
    private final DatagramTransport previous;

    /// The path moved to.
    private final DatagramTransport next;

    /// The runtime whose [ParleyThreadRole#SHORT_LIVED] threads close the old path off the scheduler.
    private final ParleyRuntime runtime;

    /// Counted down once the migration ended, after the path it retired closed.
    private final CountDownLatch done = new CountDownLatch(1);

    /// Guards [#ended], [#timer] and [#waiter].
    private final Object lock = new Object();

    /// Whether a completion, a rollback or a close of the transport claimed the end of the migration; guarded by
    /// [#lock].
    private boolean ended;

    /// How the migration ended, set once it is final, just before [#done] counts down; `null` until then.
    private volatile Outcome outcome;

    /// The scheduled end of the grace period, or `null` when a thread waits it out; guarded by [#lock].
    private Scheduler.Scheduled timer;

    /// The thread that waits out the grace period, or `null`; guarded by [#lock].
    private Thread waiter;

    /// The clock time the grace period ends at, read by [#waiter].
    private long deadline;

    /// How a migration ended.
    public enum Outcome {
        /// The old path closed, by the end of the grace period or [PathMigration#completeNow()].
        COMPLETED,

        /// The transport went back to the old path and the new one closed, by [PathMigration#rollBack()].
        ROLLED_BACK,

        /// The switchable transport closed during the grace period, which closed both paths.
        CLOSED
    }

    /// Creates a migration that already switched.
    private PathMigration(SwitchableDatagramTransport transport, DatagramTransport previous, DatagramTransport next,
                          ParleyRuntime runtime) {
        this.transport = transport;
        this.previous = previous;
        this.next = next;
        this.runtime = runtime;
    }

    /// Moves `transport` onto `next` now and closes the path it leaves once `grace` has passed.
    ///
    /// `next` must be up: an ICE agent that connected, a [UdpPath][com.github.auties00.parley.transport.UdpPath]
    /// whose peer is named, a TURN channel that is bound. Datagrams sent from now on leave on `next`; those in
    /// flight on the old path, both ways, keep arriving through the grace period. The path left is the one current
    /// when the switch happened, read in the same step, so a move racing another one leaves the path that one moved
    /// to. A `grace` of zero retires the old path before this method returns, on the calling thread.
    ///
    /// @param transport the transport whose path changes
    /// @param next      the new path, owned by `transport` from now on
    /// @param grace     how long the old path keeps delivering, zero or more, at most one day
    /// @param runtime   the runtime whose scheduler, or else whose [ParleyThreadRole#SHORT_LIVED] thread and clock,
    ///                  times the grace period, and whose [ParleyThreadRole#SHORT_LIVED] threads close the old path
    ///                  when the grace period ends on the scheduler
    /// @return the migration
    /// @throws IllegalArgumentException if `grace` is negative or longer than one day, or `next` is the current path
    /// @throws IllegalStateException    if `transport` is closed, `next` is a path it retired whose close has not
    ///                                  returned yet, such as the old path of a migration whose grace period ended
    ///                                  and that is not [done][#isDone()] yet, or the runtime refuses the thread that
    ///                                  waits out the grace period; the transport is left as it was
    public static PathMigration move(SwitchableDatagramTransport transport, DatagramTransport next, Duration grace,
                                     ParleyRuntime runtime) {
        Objects.requireNonNull(transport, "transport cannot be null");
        Objects.requireNonNull(next, "next cannot be null");
        Objects.requireNonNull(grace, "grace cannot be null");
        Objects.requireNonNull(runtime, "runtime cannot be null");
        if (grace.isNegative()) {
            throw new IllegalArgumentException("grace cannot be negative: " + grace);
        }
        Timeouts.checkSetting(grace, "grace");
        var scheduler = grace.isZero() ? null : runtime.scheduler().orElse(null);
        var holder = new PathMigration[1];
        Thread thread = null;
        if (!grace.isZero() && scheduler == null) {
            // created before the switch, so a refused thread leaves the transport as it was
            thread = runtime.threads(ParleyThreadRole.SHORT_LIVED)
                    .newThread(LogContext.current().bind(() -> holder[0].waitOut()));
            if (thread == null) {
                throw new IllegalStateException("the thread factory refused the migration's grace thread");
            }
        }
        var previous = transport.switchTo(next);
        if (previous == next) {
            throw new IllegalArgumentException("next is the current path already");
        }
        var migration = new PathMigration(transport, previous, next, runtime);
        holder[0] = migration;
        if (grace.isZero()) {
            migration.completeNow();
            return migration;
        }
        synchronized (migration.lock) {
            if (scheduler != null) {
                migration.timer = scheduler.schedule(grace.toNanos(), migration::graceEnded);
            } else {
                migration.deadline = runtime.clock().nanos() + grace.toNanos();
                migration.waiter = thread;
                thread.start();
            }
        }
        return migration;
    }

    /// {@return a migration of `transport` onto `next` whose grace period runs on the defaults' threads and the
    /// system clock}
    ///
    /// @param transport the transport whose path changes
    /// @param next      the new path, owned by `transport` from now on
    /// @param grace     how long the old path keeps delivering
    /// @throws IllegalArgumentException if `grace` is negative or longer than one day, or `next` is the current path
    /// @throws IllegalStateException    if `transport` is closed, `next` is a path it retired whose close has not
    ///                                  returned yet, such as the old path of a migration whose grace period ended
    ///                                  and that is not [done][#isDone()] yet, or the default thread factory refuses
    ///                                  the thread that waits out the grace period; the transport is left as it was
    public static PathMigration move(SwitchableDatagramTransport transport, DatagramTransport next, Duration grace) {
        return move(transport, next, grace, ParleyRuntime.defaults());
    }

    /// {@return the path the transport left}
    public DatagramTransport previous() {
        return previous;
    }

    /// {@return the path the transport moved to}
    public DatagramTransport next() {
        return next;
    }

    /// {@return whether the migration ended, by any [outcome][#outcome()], and the path it retired closed}
    public boolean isDone() {
        return done.getCount() == 0;
    }

    /// {@return how the migration ended}
    ///
    /// @throws IllegalStateException if the migration has not ended yet; it has once [#isDone()] returns `true`
    public Outcome outcome() {
        var ending = outcome;
        if (ending == null) {
            throw new IllegalStateException("the migration has not ended");
        }
        return ending;
    }

    /// Ends the grace period now: the old path stops delivering and is closed on the calling thread. Does nothing
    /// once the migration ended.
    ///
    /// When the application switched the transport back to the old path itself, the path is kept and the migration
    /// still completes.
    public void completeNow() {
        complete(false);
    }

    /// Goes back to the old path during the grace period and closes the new one, on the calling thread.
    ///
    /// The rollback is refused while the transport no longer holds the paths of this migration as it left them,
    /// with the new path current and the old one draining: once the application switched again, the grace period goes
    /// on and still retires the old path. A transport that closed ends the migration as [Outcome#CLOSED].
    ///
    /// @return whether it went back; `false` once the migration ended, when the transport switched again, or when it
    ///         closed
    public boolean rollBack() {
        boolean switched;
        Scheduler.Scheduled pending;
        Thread waiting;
        synchronized (lock) {
            if (ended) {
                return false;
            }
            var closed = false;
            try {
                switched = transport.switchBack(next, previous);
            } catch (IllegalStateException exception) {
                switched = false;
                closed = true;
            }
            if (!switched && !closed) {
                return false;
            }
            ended = true;
            pending = timer;
            waiting = waiter;
            timer = null;
            waiter = null;
        }
        stop(pending, waiting);
        if (!switched) {
            finish(Outcome.CLOSED);
            return false;
        }
        transport.retire(next);
        finish(Outcome.ROLLED_BACK);
        return true;
    }

    /// Waits until the migration ended and the path it retired closed.
    ///
    /// @param timeout the longest time to wait
    /// @return whether it ended within `timeout`
    /// @throws InterruptedException if the calling thread is interrupted while it waits
    public boolean awaitDone(Duration timeout) throws InterruptedException {
        return done.await(Timeouts.nanos(timeout), TimeUnit.NANOSECONDS);
    }

    /// Ends the grace period as a task of the scheduler, closing the old path off it.
    private void graceEnded() {
        complete(true);
    }

    /// Retires the old path unless the migration ended already.
    ///
    /// @param offScheduler whether the old path is closed on a thread of its own rather than the calling one
    private void complete(boolean offScheduler) {
        Scheduler.Scheduled pending;
        Thread waiting;
        synchronized (lock) {
            if (ended) {
                return;
            }
            ended = true;
            pending = timer;
            waiting = waiter;
            timer = null;
            waiter = null;
        }
        stop(pending, waiting);
        // the detach fails when the transport closed, which closed the old path, or when the application switched
        // back to it or retired it on its own
        if (!transport.detach(previous)) {
            finish(isClosed() ? Outcome.CLOSED : Outcome.COMPLETED);
            return;
        }
        if (offScheduler && closeOnThread()) {
            return;
        }
        transport.closeDetached(previous);
        finish(Outcome.COMPLETED);
    }

    /// Closes the old path and ends the migration on a [ParleyThreadRole#SHORT_LIVED] thread of the runtime.
    ///
    /// @return whether the thread started; when the factory refuses it, the caller closes the path itself
    private boolean closeOnThread() {
        try {
            var closer = runtime.threads(ParleyThreadRole.SHORT_LIVED).newThread(LogContext.current().bind(() -> {
                transport.closeDetached(previous);
                finish(Outcome.COMPLETED);
            }));
            if (closer == null) {
                return false;
            }
            closer.start();
            return true;
        } catch (RuntimeException refused) {
            return false;
        }
    }

    /// Stops the grace period's timer or thread.
    private static void stop(Scheduler.Scheduled pending, Thread waiting) {
        if (pending != null) {
            pending.cancel();
        }
        if (waiting != null && waiting != Thread.currentThread()) {
            waiting.interrupt();
        }
    }

    /// Records the final outcome and ends the migration.
    private void finish(Outcome ending) {
        outcome = ending;
        done.countDown();
    }

    /// {@return whether the transport is closed}
    private boolean isClosed() {
        try {
            transport.current();
            return false;
        } catch (IllegalStateException closed) {
            return true;
        }
    }

    /// Sleeps until [#deadline] on the runtime's clock, then completes the migration; an interrupt means it ended
    /// otherwise.
    private void waitOut() {
        var clock = runtime.clock();
        try {
            while (true) {
                long left;
                synchronized (lock) {
                    left = deadline - clock.nanos();
                }
                if (left <= 0) {
                    break;
                }
                Thread.sleep(Duration.ofNanos(Math.min(left, 100_000_000L)));
            }
        } catch (InterruptedException exception) {
            return;
        }
        complete(false);
    }

    @Override
    public String toString() {
        var ending = outcome;
        return "PathMigration[" + previous + " -> " + next + (ending == null ? ", grace" : ", " + ending) + "]";
    }
}
