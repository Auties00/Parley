package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.Scheduler;

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;

/// What a [TraceSubject] runs on: the trace's scenario, its deterministic clock and the runtime that puts Parley's
/// timers on it, its log, the links of its network, and the moves of its clock.
///
/// Every timer of the layers built on [#runtime()] (ICE agents, DTLS transports, RTP sessions, pacers) is a task of
/// [#scheduler()], and every delivery of a [#pair()] or of the [#network()] is one too, so [#advance(Duration)] runs
/// the trace one event at a time in virtual time. Between two events it [settles][#settle()]: it runs what is due
/// and waits, in real time, for the deliveries other threads carry, for the network's readers, and for the threads a
/// subject [watches][#quiet(String, BooleanSupplier)] (a blocking DTLS handshake) to come to rest.
///
/// The runtime's wall clock reads the virtual clock too, from a fixed epoch, so reports and feedback stamped with it
/// replay. A context belongs to one run of one scenario; the runner closes it.
public final class TraceContext implements AutoCloseable {
    /// The wall-clock time of virtual time zero: 2026-01-01T00:00:00Z.
    private static final Instant EPOCH = Instant.parse("2026-01-01T00:00:00Z");

    /// The longest a settle waits, in real time, for another thread's delivery or a network reader.
    private static final Duration SETTLE_TIMEOUT = Duration.ofMillis(Long.getLong("parley.trace.settleMillis", 2_000));

    /// The most rounds of one settle: a trace whose tasks keep scheduling tasks for now never settles.
    private static final int MAX_SETTLE_ROUNDS = 100_000;

    /// The most due times one move of the clock may stop at, per virtual second it covers, beyond
    /// [#MIN_EVENT_BUDGET]: a trace's own traffic (50 ms pacing, a few hundred datagrams a run) stays orders of
    /// magnitude below, while a timer that keeps rescheduling itself a moment ahead would walk the clock forward in
    /// real time without end.
    static final long MAX_EVENTS_PER_SECOND = 5_000;

    /// The due times any move of the clock may stop at, however short.
    static final long MIN_EVENT_BUDGET = 10_000;

    private final Scenario scenario;
    private final DeterministicScheduler scheduler = Scheduler.deterministic();
    private final ParleyRuntime runtime;
    private final TraceLog log;
    private final TraceActivity activity = new TraceActivity();
    private final Random random;
    private final List<TraceLink> links = new ArrayList<>();
    private final List<TraceDatagramPair> pairs = new ArrayList<>();
    private final List<AutoCloseable> resources = new ArrayList<>();
    private final List<Runnable> observers = new java.util.concurrent.CopyOnWriteArrayList<>();
    private final List<Quiet> quiet = new CopyOnWriteArrayList<>();
    private TraceNetwork network;
    private int unsettled;

    /// Creates the context of one run.
    ///
    /// @param scenario the scenario
    TraceContext(Scenario scenario) {
        this.scenario = scenario;
        this.log = new TraceLog(scheduler::nanos);
        this.random = new Random(TraceRandom.mix(scenario.seed() ^ 0x5355424A454354L));
        InstantSource wallClock = () -> EPOCH.plusNanos(scheduler.nanos());
        this.runtime = ParleyRuntime.builder().scheduler(scheduler).wallClock(wallClock).build();
    }

    /// Opens a context outside a [TraceRunner] run, for a test that drives the links and the clock itself (a wire tap
    /// over a datagram pair); the caller closes it. Parley's draws are seeded only inside [TraceRandom#enter(long)].
    ///
    /// @param scenario the scenario, whose steps are unused
    /// @return the context
    public static TraceContext open(Scenario scenario) {
        return new TraceContext(scenario);
    }

    /// {@return the scenario}
    public Scenario scenario() {
        return scenario;
    }

    /// {@return the trace's clock and the scheduler of every timer built on [#runtime()]}
    public DeterministicScheduler scheduler() {
        return scheduler;
    }

    /// {@return the runtime to build Parley's layers on: its scheduler and clocks are the trace's}
    public ParleyRuntime runtime() {
        return runtime;
    }

    /// {@return the trace's log}
    public TraceLog log() {
        return log;
    }

    /// {@return the subject's own source of choices, seeded from the scenario, apart from Parley's draws and the
    /// links' decisions}
    public Random random() {
        return random;
    }

    /// Records a note of the subject in the log.
    ///
    /// @param note what happened
    public void note(String note) {
        log.record("note", note);
    }

    /// Closes `resource` when the trace ends, after the subject's run, in the reverse order of registration.
    ///
    /// @param resource the resource
    /// @param <T>      its type
    /// @return `resource`
    public <T extends AutoCloseable> T closeLater(T resource) {
        synchronized (resources) {
            resources.add(resource);
        }
        return resource;
    }

    /// Runs `observer` on the trace's thread after every event [#advance(Duration)] and [#await(BooleanSupplier,
    /// Duration)] move the clock to, once the event settled, so a subject can watch a state that may change and
    /// change back between two steps.
    ///
    /// @param observer what to run
    public void observe(Runnable observer) {
        observers.add(observer);
    }

    /// Runs the observers.
    private void observed() {
        for (var observer : observers) {
            observer.run();
        }
    }

    /// Creates a pair of datagram transports over two links of the scenario, of 1200-byte datagrams.
    ///
    /// @return the pair
    public TraceDatagramPair pair() {
        return pair(1200);
    }

    /// Creates a pair of datagram transports over two links of the scenario.
    ///
    /// @param maxDatagramSize the size the ends report
    /// @return the pair
    public synchronized TraceDatagramPair pair(int maxDatagramSize) {
        var index = pairs.size();
        var pair = new TraceDatagramPair(link("pair" + index + ".forward", Side.A, null),
                link("pair" + index + ".backward", Side.B, null), maxDatagramSize, log, scheduler::nanos);
        pairs.add(pair);
        return pair;
    }

    /// {@return the trace's network, created on first use}
    public synchronized TraceNetwork network() {
        if (network == null) {
            network = new TraceNetwork(this);
        }
        return network;
    }

    /// {@return a link of the scenario: the impairment of the side it carries datagrams from, the scenario's
    /// delivery, a seed of its own}
    synchronized TraceLink link(String name, Side from, Runnable afterDelivery) {
        var link = new TraceLink(name, scenario.impairment(from), scenario.delivery(), scheduler,
                TraceRandom.mix(scenario.seed() ^ TraceRandom.mix(name.hashCode())), log, activity, afterDelivery);
        links.add(link);
        return link;
    }

    /// {@return the links created so far}
    public synchronized List<TraceLink> links() {
        return List.copyOf(links);
    }

    /// Runs every task due now, those they schedule for now included, and waits for the deliveries under way on
    /// other threads and for the network's readers, until nothing is left.
    ///
    /// @throws InterruptedException if the wait is interrupted
    /// @throws TraceViolation       `trace.livelock` if the tasks due now never run out
    public void settle() throws InterruptedException {
        for (var round = 0; ; round++) {
            if (round > MAX_SETTLE_ROUNDS) {
                throw new TraceViolation("trace.livelock", "tasks due at " + scheduler.nanos()
                        + " ns kept scheduling tasks due at once for " + MAX_SETTLE_ROUNDS + " rounds");
            }
            var ran = scheduler.runDue();
            if (!activity.awaitIdle(SETTLE_TIMEOUT)) {
                unsettled("a delivery on a link's thread");
            }
            var current = network;
            if (current != null) {
                awaitNetwork(current.network());
            }
            awaitQuiet();
            if (ran == 0 && scheduler.runDue() == 0) {
                return;
            }
        }
    }

    /// Makes every settle wait, in real time, until `atRest` holds: the condition of a thread of the subject's own that
    /// takes part in the trace outside the scheduler, such as one blocked in a DTLS handshake, which handles each
    /// datagram on that thread and then waits for the next. A settle waits for it after the deliveries, so the thread
    /// answers what it got before the clock moves on, and a trace replays. A condition that does not hold within the
    /// settle's limit counts as an unsettled wait.
    ///
    /// @param name   what the condition watches, for the log
    /// @param atRest whether the watched thread is at rest: ended, or waiting for input it does not have
    public void quiet(String name, BooleanSupplier atRest) {
        quiet.add(new Quiet(name, atRest));
    }

    /// A condition of [#quiet(String, BooleanSupplier)].
    private record Quiet(String name, BooleanSupplier atRest) {
    }

    /// Waits until every condition of [#quiet(String, BooleanSupplier)] holds.
    private void awaitQuiet() throws InterruptedException {
        for (var condition : quiet) {
            var deadline = System.nanoTime() + SETTLE_TIMEOUT.toNanos();
            while (!condition.atRest().getAsBoolean()) {
                if (System.nanoTime() - deadline > 0) {
                    unsettled(condition.name() + " not at rest");
                    break;
                }
                LockSupport.parkNanos(50_000);
                if (Thread.interrupted()) {
                    throw new InterruptedException();
                }
            }
        }
    }

    /// Waits until the network's endpoints read every datagram routed to them.
    void awaitNetwork(MemoryNetworkStack.Network network) {
        try {
            if (!network.awaitSettled(SETTLE_TIMEOUT)) {
                unsettled(network.unsettled() + " datagrams no reader came back from");
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    private synchronized void unsettled(String what) {
        unsettled++;
        log.record("unsettled", what + " after " + SETTLE_TIMEOUT.toMillis() + " ms of real time");
    }

    /// {@return how many settles gave up waiting: `0` when every event finished before the next one, the condition
    /// of an exact replay}
    public synchronized int unsettledWaits() {
        return unsettled;
    }

    /// Moves the clock forward by `duration`, one due time at a time, settling after each.
    ///
    /// @param duration how far, zero or more
    /// @throws InterruptedException if a wait is interrupted
    /// @throws TraceViolation       `trace.runaway` if the move stops at more due times than [#eventBudget(Duration)]
    public void advance(Duration duration) throws InterruptedException {
        var target = scheduler.nanos() + duration.toNanos();
        var budget = eventBudget(duration);
        settle();
        observed();
        for (var events = 0L; ; events++) {
            var next = scheduler.nextDueNanos();
            if (next.isEmpty() || next.getAsLong() > target) {
                scheduler.advanceTo(target);
                settle();
                observed();
                return;
            }
            requireWithin(events, budget, duration);
            scheduler.advanceTo(next.getAsLong());
            settle();
            observed();
        }
    }

    /// Moves the clock forward, one due time at a time, until `condition` holds or `limit` has passed.
    ///
    /// @param condition what to wait for
    /// @param limit     the most virtual time to wait
    /// @return whether `condition` holds
    /// @throws InterruptedException if a wait is interrupted
    /// @throws TraceViolation       `trace.runaway` if the wait stops at more due times than
    ///                              [#eventBudget(Duration)]
    public boolean await(BooleanSupplier condition, Duration limit) throws InterruptedException {
        var target = scheduler.nanos() + limit.toNanos();
        var budget = eventBudget(limit);
        settle();
        observed();
        for (var events = 0L; !condition.getAsBoolean(); events++) {
            var next = scheduler.nextDueNanos();
            if (next.isEmpty() || next.getAsLong() > target) {
                scheduler.advanceTo(target);
                settle();
                observed();
                return condition.getAsBoolean();
            }
            requireWithin(events, budget, limit);
            scheduler.advanceTo(next.getAsLong());
            settle();
            observed();
        }
        return true;
    }

    /// {@return the most due times a move of the clock by `duration` may stop at: [#MIN_EVENT_BUDGET] and
    /// [#MAX_EVENTS_PER_SECOND] for each virtual second}
    static long eventBudget(Duration duration) {
        return MIN_EVENT_BUDGET + duration.toNanos() / 1_000_000 * MAX_EVENTS_PER_SECOND / 1_000;
    }

    /// Fails a move of the clock that has stopped at `events` due times, past its budget: a timer that keeps
    /// rescheduling itself is a rule failure of the run, reported with its virtual time, and never a run that only
    /// the watchdog's real-time budget ends.
    private void requireWithin(long events, long budget, Duration duration) {
        if (events >= budget) {
            throw new TraceViolation("trace.runaway", "a move of the clock by " + duration.toMillis() + " ms stopped "
                    + "at " + events + " due times, more than the " + budget + " its length allows, and is at "
                    + scheduler.nanos() + " ns: a timer keeps scheduling itself");
        }
    }

    /// {@return the exceptions the receivers of the pairs threw}
    public synchronized List<Throwable> receiverFailures() {
        var failures = new ArrayList<Throwable>();
        for (var pair : pairs) {
            failures.addAll(pair.receiverFailures());
        }
        return failures;
    }

    /// Closes the resources registered with [#closeLater(AutoCloseable)], the pairs and the links.
    @Override
    public void close() {
        List<AutoCloseable> closing;
        synchronized (resources) {
            closing = new ArrayList<>(resources);
            resources.clear();
        }
        for (var index = closing.size() - 1; index >= 0; index--) {
            try {
                closing.get(index).close();
            } catch (Exception exception) {
                log.record("close", "failed: " + exception);
            }
        }
        synchronized (this) {
            pairs.forEach(TraceDatagramPair::close);
            links.forEach(TraceLink::close);
        }
    }
}
