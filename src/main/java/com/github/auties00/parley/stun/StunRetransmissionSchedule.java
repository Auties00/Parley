package com.github.auties00.parley.stun;

import java.time.Duration;

/// When a STUN client transaction sends its request again, and when it gives up.
///
/// A transaction sends its request, then waits [#waitAfterNanos(int)] of the transmissions made so far for a
/// response; when none arrives it asks the schedule about the next transmission, and a negative wait ends the
/// transaction without making it. [StunClientTransactions] runs the schedules, which are pure functions of the count:
///
/// | Schedule | Transmissions | Wait after transmission `n` |
/// |---|---|---|
/// | [#rfc8489(Duration,int)] | `Rc` | `RTO * 2^(n-1)`, then `Rm * RTO` after the last |
/// | [#fixed(Duration,int)] | a maximum | the interval |
/// | [#unbounded(Duration)] | until answered or cancelled | the interval |
///
/// A request repeated at a fixed interval under one transaction id until its peer acknowledges it, such as a
/// subscription an SFU or a relay keeps, runs on [#unbounded(Duration)], and
/// [StunClientTransactions#supersede(StunTransactionId,StunMessage)] replaces its content.
///
/// @implSpec An implementation returns the same wait for the same count every time it is asked, is safe to call from
/// several threads at once, and returns a positive or zero wait for transmission `1`; a negative wait for
/// transmission `1` ends the transaction before anything is sent.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
public interface StunRetransmissionSchedule {
    /// {@return the nanoseconds the transaction waits for a response after its transmission number `transmissions`
    /// (counted from `1`), or a negative value when it gives up instead of making that transmission}
    ///
    /// @param transmissions the number of the transmission, `1` for the first
    long waitAfterNanos(int transmissions);

    /// {@return whether the request travels over a reliable transport}
    ///
    /// A response that fails authentication over a reliable transport ends the transaction, since no forged packet
    /// can reach it there; over an unreliable one it is dropped and the transaction goes on (RFC 8489 section
    /// 9.2.5). `false` by default.
    default boolean reliable() {
        return false;
    }

    /// {@return the schedule of RFC 8489 section 6.2.1 over an unreliable transport: `rc` transmissions, the first
    /// wait `rto`, each later one doubled, and `16 * rto` after the last}
    ///
    /// [StunRetransmission#UDP] is this schedule with the defaults, `rto` 500 ms and `rc` 7.
    ///
    /// @param rto the first retransmission timeout, `RTO`, positive
    /// @param rc  the number of transmissions, `Rc`, at least `1`
    /// @throws IllegalArgumentException if `rto` is not positive or `rc` is below `1`
    static StunRetransmission rfc8489(Duration rto, int rc) {
        return new StunRetransmission(rto, rc, 16, false);
    }

    /// {@return a schedule of at most `maxTransmissions` transmissions, `interval` apart, that gives up `interval`
    /// after the last}
    ///
    /// @param interval         the wait after every transmission, positive
    /// @param maxTransmissions the number of transmissions, at least `1`
    /// @throws IllegalArgumentException if `interval` is not positive or `maxTransmissions` is below `1`
    static StunRetransmissionSchedule fixed(Duration interval, int maxTransmissions) {
        return new FixedRetransmissionSchedule(positiveNanos(interval), maxTransmissions);
    }

    /// {@return a schedule that sends the request every `interval` until a response arrives or the transaction is
    /// cancelled}
    ///
    /// @param interval the wait after every transmission, positive
    /// @throws IllegalArgumentException if `interval` is not positive
    /// @see StunClientTransactions#cancel(StunTransactionId)
    static StunRetransmissionSchedule unbounded(Duration interval) {
        return new FixedRetransmissionSchedule(positiveNanos(interval), Integer.MAX_VALUE);
    }

    /// {@return `interval` in nanoseconds}
    ///
    /// @throws IllegalArgumentException if `interval` is not positive
    private static long positiveNanos(Duration interval) {
        if (interval.isNegative() || interval.isZero()) {
            throw new IllegalArgumentException("interval must be positive: " + interval);
        }
        return interval.toNanos();
    }
}
