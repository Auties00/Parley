package com.github.auties00.parley.peer;

import com.github.auties00.parley.net.MonotonicClock;

import java.time.Instant;
import java.util.Objects;

/// A wall-clock instant and a reading of a connection's clock taken together once, through which every later reading
/// of that clock converts to an instant.
///
/// A fixed pair makes a stamp convert to the same instant on every call: a pair read again for each conversion would
/// move a stored stamp by the gap between its two reads and by the drift of the wall clock against the monotonic one,
/// in either direction. A conversion follows the monotonic clock from the origin, so a step of the wall clock after
/// the origin does not move a converted stamp.
///
/// Every instant of a statistics report converts through the connection's one anchor, the report's own time included,
/// so all of them share one base, the timeline webrtc-stats measures on; an instant read from [Instant#now()] instead
/// would differ from them by every step and drift of the wall clock since the origin.
///
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
///
/// @param wall  the wall-clock time at `nanos`
/// @param nanos the reading of the connection's clock at `wall`
record ClockAnchor(Instant wall, long nanos) {
    ClockAnchor {
        Objects.requireNonNull(wall, "wall cannot be null");
    }

    /// {@return an anchor read now from `clock` and the wall clock}
    static ClockAnchor of(MonotonicClock clock) {
        var origin = clock.nanos();
        return new ClockAnchor(Instant.now(), origin);
    }

    /// {@return the wall-clock instant of a reading of the anchored clock}
    Instant instantOf(long reading) {
        return wall.plusNanos(reading - nanos);
    }
}
