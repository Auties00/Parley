package com.github.auties00.parley.harness.trace;

import java.util.Optional;

/// What one run of a scenario did.
///
/// @param scenario      the scenario
/// @param failure       how it failed, or empty when every rule held
/// @param log           its events
/// @param seeded        whether Parley's random draws came from the trace's seed ([TraceRandom]); a run that was not
///                      seeded does not replay
/// @param unsettled     how many settles gave up waiting for another thread ([TraceContext#unsettledWaits()]); a run
///                      with any does not replay exactly
/// @param virtualNanos  the virtual time at the end of the run
public record TraceResult(Scenario scenario, Optional<TraceFailure> failure, TraceLog log, boolean seeded,
                          int unsettled, long virtualNanos) {
    /// {@return whether the run kept every rule}
    public boolean passed() {
        return failure.isEmpty();
    }

    /// {@return whether a replay of the scenario makes the same decisions in the same order: the run was seeded,
    /// settled after every event and delivered on the scheduler's thread}
    public boolean replayable() {
        return seeded && unsettled == 0 && scenario.delivery() != Delivery.THREADED;
    }
}
