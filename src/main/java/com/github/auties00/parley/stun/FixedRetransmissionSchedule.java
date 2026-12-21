package com.github.auties00.parley.stun;

/// The schedules of [StunRetransmissionSchedule#fixed(java.time.Duration,int)] and
/// [StunRetransmissionSchedule#unbounded(java.time.Duration)]: the same wait after every transmission.
///
/// @param intervalNanos    the wait after every transmission, positive
/// @param maxTransmissions the number of transmissions, [Integer#MAX_VALUE] for an unbounded schedule
record FixedRetransmissionSchedule(long intervalNanos, int maxTransmissions) implements StunRetransmissionSchedule {
    /// Creates a schedule.
    ///
    /// @throws IllegalArgumentException if `maxTransmissions` is below `1`
    FixedRetransmissionSchedule {
        if (maxTransmissions < 1) {
            throw new IllegalArgumentException("maxTransmissions must be at least 1: " + maxTransmissions);
        }
    }

    @Override
    public long waitAfterNanos(int transmissions) {
        return transmissions >= 1 && transmissions <= maxTransmissions ? intervalNanos : -1;
    }

    /// {@return the interval and the number of transmissions}
    @Override
    public String toString() {
        return maxTransmissions == Integer.MAX_VALUE
                ? "StunRetransmissionSchedule[unbounded, every " + intervalNanos + " ns]"
                : "StunRetransmissionSchedule[" + maxTransmissions + " transmissions, every " + intervalNanos + " ns]";
    }
}
