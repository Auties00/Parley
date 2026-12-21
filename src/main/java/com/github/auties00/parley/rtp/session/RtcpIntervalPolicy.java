package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Objects;

/// Decides how long a session waits between two regular RTCP reports.
///
/// [#rfc3550()], the default, is the interval of RFC 3550 section 6.3: it shrinks and grows with the session's
/// membership and bandwidth, is randomized, and is reconsidered as members come and go. [#fixed(Duration)] sends a
/// report at a constant period instead, as a simulator that wants reproducible timing or a server whose membership
/// is fixed and known does; it is not RFC 3550 timing, and a large session using it floods its members with RTCP.
///
/// The policy decides only the regular reports. A `BYE` keeps the reconsideration of RFC 3550 section 6.3.7, early
/// and reduced-size feedback the rules of RFC 4585, and a `trr-int` still holds back a report due too soon.
///
/// # Threading
///
/// The session calls the policy holding its lock, on the thread that runs its timer or on one that sends its
/// feedback early, so a policy must be quick and must not call back into the session. A policy given to several
/// sessions is called concurrently.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.3 RFC 3550 section 6.3: RTCP Transmission Interval
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-3.5 RFC 4585 section 3.5: RTCP Transmission
public interface RtcpIntervalPolicy {
    /// {@return the RFC 3550 interval: 5% of the session bandwidth shared by the members, a quarter of it reserved
    /// for senders, never shorter than the minimum interval (half of it before the first report), randomized by a
    /// factor between 0.5 and 1.5 and compensated by `e - 3/2`}
    ///
    /// Reports under it are reconsidered: a report whose timer expires leaves only once the recomputed interval has
    /// passed, members leaving pull the next report in, and an early feedback packet pushes it back.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.7 RFC 3550 appendix A.7: Computing the RTCP Transmission Interval
    static RtcpIntervalPolicy rfc3550() {
        return Rfc3550IntervalPolicy.INSTANCE;
    }

    /// {@return a policy that sends a regular report every `interval`, whatever the membership, bandwidth and
    /// feedback: no randomization, no reconsideration, and no report pushed back by early feedback}
    ///
    /// The configured minimum interval does not bound it; the first report leaves `interval` after the session
    /// starts.
    ///
    /// @param interval the period, positive, at most one day
    /// @throws IllegalArgumentException if `interval` is not positive or longer than one day
    static RtcpIntervalPolicy fixed(Duration interval) {
        Objects.requireNonNull(interval, "interval cannot be null");
        if (interval.isNegative() || interval.isZero()) {
            throw new IllegalArgumentException("interval must be positive: " + interval);
        }
        Timeouts.checkSetting(interval, "interval");
        return new FixedRtcpIntervalPolicy(interval);
    }

    /// {@return the interval until the next regular report, in nanoseconds, positive}
    ///
    /// @implSpec An implementation reads `context` only during the call. A value that is not positive is taken as
    /// one nanosecond, and one longer than a day as one day.
    ///
    /// @param context the session's membership and RTCP statistics
    long intervalNanos(RtcpIntervalContext context);

    /// {@return whether the session reconsiders reports under this policy: holds back a report whose recomputed
    /// interval has not passed, pulls the next one in when members leave, and pushes it back after early feedback}
    ///
    /// @implSpec The default implementation returns `true`, the behaviour RFC 3550 and RFC 4585 require of a policy
    /// whose interval follows the membership.
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.3.6 RFC 3550 section 6.3.6: Expiration of Transmission Timer
    default boolean reconsiders() {
        return true;
    }
}
