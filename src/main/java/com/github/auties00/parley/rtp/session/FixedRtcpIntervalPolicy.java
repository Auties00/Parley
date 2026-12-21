package com.github.auties00.parley.rtp.session;

import java.time.Duration;

/// A constant RTCP report period, [RtcpIntervalPolicy#fixed(Duration)].
///
/// @param interval the period, positive, at most one day
record FixedRtcpIntervalPolicy(Duration interval) implements RtcpIntervalPolicy {
    @Override
    public long intervalNanos(RtcpIntervalContext context) {
        return interval.toNanos();
    }

    @Override
    public boolean reconsiders() {
        return false;
    }

    @Override
    public String toString() {
        return "RtcpIntervalPolicy.fixed(" + interval + ")";
    }
}
