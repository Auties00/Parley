package com.github.auties00.parley.harness.trace;

import java.time.Duration;

/// Cuts a failing scenario down to what it takes to fail in the same way.
///
/// The shrinker tries the candidates of [Scenario#simpler()], plainest first, and moves to the first that still
/// fails with the same [TraceFailure#broken()] rules, until none does or its time is over. The whole set is kept, not
/// only the first rule: a known failure that fires early in many scenarios would otherwise decide what is kept, and
/// a second failure later in the trace, perhaps a new one, would be shrunk away and hidden behind the known one. So
/// the shrunk failure breaks exactly the rules the original broke, whatever the time the shrink had. Every candidate is lighter by
/// [Scenario#weight()], so it always ends. A failure that does not come back when its scenario runs again (a run on
/// threads whose interleaving decided it) is returned as it is. A watchdog failure
/// ([TraceRunner#isWatchdog(TraceFailure)]) is returned as it is without a run: each run of a hang waits out the whole
/// budget and leaves its thread behind.
public final class TraceShrinker {
    /// The real time a shrink may take: `parley.trace.shrinkSeconds`, 120 by default.
    public static final Duration DEFAULT_TIME = Duration.ofSeconds(Long.getLong("parley.trace.shrinkSeconds", 120));

    private TraceShrinker() {
        throw new AssertionError("TraceShrinker cannot be instantiated");
    }

    /// The end of a shrink.
    ///
    /// @param scenario  the plainest scenario found that breaks the same rules
    /// @param failure   how it fails
    /// @param runs      how many candidates ran
    /// @param complete  whether no plainer candidate is left, rather than the time being over
    /// @param reproduced whether the original scenario broke the same rules again when it ran again
    public record Shrunk(Scenario scenario, TraceFailure failure, int runs, boolean complete, boolean reproduced) {
    }

    /// Shrinks a failing scenario.
    ///
    /// @param subject  the subject
    /// @param scenario the scenario that failed
    /// @param failure  how it failed
    /// @param time     the real time the shrink may take
    /// @param budget   the real time each run may take
    /// @return the plainest scenario found
    /// @throws InterruptedException if the shrink is interrupted
    public static Shrunk shrink(TraceSubject subject, Scenario scenario, TraceFailure failure, Duration time,
                                Duration budget) throws InterruptedException {
        if (TraceRunner.isWatchdog(failure)) {
            return new Shrunk(scenario, failure, 0, false, false);
        }
        var end = System.nanoTime() + time.toNanos();
        var again = TraceRunner.run(subject, scenario, budget).failure();
        if (again.isEmpty() || !same(again.get(), failure)) {
            return new Shrunk(scenario, failure, 1, false, false);
        }
        var plainest = scenario;
        var found = again.get();
        var runs = 1;
        for (var moved = true; moved; ) {
            moved = false;
            for (var candidate : plainest.simpler()) {
                if (System.nanoTime() > end) {
                    return new Shrunk(plainest, found, runs, false, true);
                }
                runs++;
                var result = TraceRunner.run(subject, candidate, budget).failure();
                if (result.isPresent() && same(result.get(), failure)) {
                    plainest = candidate;
                    found = result.get();
                    moved = true;
                    break;
                }
            }
        }
        return new Shrunk(plainest, found, runs, true, true);
    }

    /// {@return whether two failures are the same failure: they break the same rules}
    static boolean same(TraceFailure first, TraceFailure second) {
        return first.broken().equals(second.broken());
    }
}
