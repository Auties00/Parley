package com.github.auties00.parley.timeout;

import java.time.Duration;
import java.util.Objects;

/// The one rule every blocking call of Parley that takes a `Duration` timeout follows: a negative timeout is zero,
/// so the call checks once and returns, and a timeout longer than [#MAX_NANOS] waits that long, which is without
/// bound in practice; no timeout overflows a deadline or throws.
public final class Timeouts {
    /// The longest wait a timeout converts to, in nanoseconds: about 73 years, a quarter of the `long` range, so a
    /// deadline computed from any reading of a nanosecond clock stays far from overflow.
    public static final long MAX_NANOS = Long.MAX_VALUE / 4;

    /// The longest duration a timing setting of a configuration record accepts: one day.
    ///
    /// A setting is not a wait: it takes part in arithmetic at the packet rate (deadlines, RTP clock units, doubled
    /// intervals), so it has a range rather than a saturating meaning. One day is far above any useful value and keeps
    /// every such sum far from overflow.
    public static final Duration MAX_SETTING = Duration.ofDays(1);

    private Timeouts() {
    }

    /// {@return `timeout` in nanoseconds, `0` when it is negative and [#MAX_NANOS] at most}
    ///
    /// @param timeout the timeout
    public static long nanos(Duration timeout) {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        if (timeout.isNegative()) {
            return 0;
        }
        if (timeout.compareTo(Duration.ofNanos(MAX_NANOS)) >= 0) {
            return MAX_NANOS;
        }
        return timeout.toNanos();
    }

    /// Checks that a timing setting is at most [#MAX_SETTING].
    ///
    /// @param setting the setting, already checked against its lower bound
    /// @param name    the name the exception message gives it
    /// @return `setting`
    /// @throws IllegalArgumentException if `setting` is longer than [#MAX_SETTING]
    public static Duration checkSetting(Duration setting, String name) {
        Objects.requireNonNull(setting, name + " cannot be null");
        if (setting.compareTo(MAX_SETTING) > 0) {
            throw new IllegalArgumentException(name + " cannot be longer than " + MAX_SETTING + ": " + setting);
        }
        return setting;
    }

    /// {@return the reading of a nanosecond clock at which `timeout` elapses, counted from `now`}
    ///
    /// @param now     the clock's current reading
    /// @param timeout the timeout, as [#nanos(Duration)] converts it
    public static long deadline(long now, Duration timeout) {
        var nanos = nanos(timeout);
        var deadline = now + nanos;
        return deadline < now ? Long.MAX_VALUE : deadline;
    }
}
