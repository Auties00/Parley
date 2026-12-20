package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;

/// Creates a [Pacer] without a thread of its own for a benchmark outside its package, so the inline path of unpaced
/// audio is measured on one thread with nothing timed beside it.
public final class PacerAccess {
    private PacerAccess() {
    }

    /// {@return a pacer driven by hand on `clock`, pacing at `pacingRateBps` and leaving audio unpaced}
    ///
    /// @param clock         the clock
    /// @param pacingRateBps the pacing rate
    public static OutgoingPacketScheduler manualPacer(MonotonicClock clock, long pacingRateBps) {
        return new Pacer(clock, pacingRateBps, 2_000_000_000L, false, null, _ -> {
        });
    }
}
