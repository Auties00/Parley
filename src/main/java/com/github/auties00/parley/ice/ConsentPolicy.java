package com.github.auties00.parley.ice;

import java.time.Duration;
import java.util.Objects;
import java.util.function.LongSupplier;

/// How an [IceAgent] keeps consent to send on its selected pair.
///
/// - [#rfc7675()], the default: a consent check every five seconds on average, consent expiring after thirty seconds
///   without a response (RFC 7675).
/// - [#every(Duration,Duration)]: the same mechanism at another interval and expiry, for a peer with stricter or
///   looser liveness needs.
/// - [#disabled(LongSupplier,Duration)]: no consent check at all; liveness comes from the application, which tells
///   the agent when it last received an authenticated packet on the selected pair. This is for a peer that answers
///   connectivity checks but not consent checks, or that proves its liveness with a keepalive of its own, such as
///   some relays, media servers and devices.
///
/// Consent is a security mechanism: it stops an agent from flooding an address that never agreed to receive its
/// traffic, such as a victim whose address an attacker signalled. With [#disabled(LongSupplier,Duration)] that
/// protection rests on the application's liveness signal, which must only advance for packets that authenticate as
/// the peer's (an SRTP packet that unprotects, a DTLS record that decrypts), never for any datagram from the
/// selected address.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7675.html RFC 7675: Session Traversal Utilities for NAT (STUN) Usage for Consent Freshness
public sealed interface ConsentPolicy permits ConsentPolicy.Rfc7675, ConsentPolicy.Periodic, ConsentPolicy.External {
    /// The value a [#disabled(LongSupplier,Duration)] liveness signal reports before any authenticated packet arrived:
    /// it never renews consent, whatever the clock's origin.
    long NO_AUTHENTIC_PACKET = Long.MIN_VALUE;

    /// {@return the policy of RFC 7675, with the agent's own timers}
    static ConsentPolicy rfc7675() {
        return Rfc7675.INSTANCE;
    }

    /// {@return consent checks every `interval` on average, randomized by 0.8 to 1.2, consent expiring after `expiry`
    /// without a response}
    ///
    /// @param interval the mean interval between two consent checks, positive
    /// @param expiry   how long without a consent response before consent expires, longer than `interval`
    /// @throws IllegalArgumentException if `interval` is not positive or `expiry` is not longer than it
    static ConsentPolicy every(Duration interval, Duration expiry) {
        return new Periodic(interval, expiry);
    }

    /// {@return no consent checks: consent expires once `expiry` passed since the last authenticated packet
    /// `lastAuthenticNanos` reports}
    ///
    /// The signal only renews consent with a time that has passed on the agent's clock and is later than the last one
    /// it took: [#NO_AUTHENTIC_PACKET] and a time ahead of the clock are ignored, so consent then expires `expiry`
    /// after the last renewal, as it does when the signal stops advancing.
    ///
    /// @param lastAuthenticNanos the time the application last received an authenticated packet from the peer on the
    ///                           selected pair, on the agent's [clock][IceAgent.Builder#clock(com.github.auties00.parley.net.MonotonicClock)],
    ///                           or [#NO_AUTHENTIC_PACKET] before the first one; called on the agent's timer thread
    ///                           and the sending threads, so it must be cheap and must not block
    /// @param expiry             how long without an authenticated packet before consent expires, positive
    /// @throws IllegalArgumentException if `expiry` is not positive
    static ConsentPolicy disabled(LongSupplier lastAuthenticNanos, Duration expiry) {
        return new External(lastAuthenticNanos, expiry);
    }

    /// The policy of RFC 7675, with the timers the agent was built with.
    enum Rfc7675 implements ConsentPolicy {
        /// The only instance.
        INSTANCE
    }

    /// Consent checks at an interval and expiry of the application's choice.
    ///
    /// @param interval the mean interval between two consent checks
    /// @param expiry   how long without a consent response before consent expires
    record Periodic(Duration interval, Duration expiry) implements ConsentPolicy {
        /// Checks the durations.
        ///
        /// @param interval the mean interval between two consent checks, positive
        /// @param expiry   how long without a consent response before consent expires, longer than `interval`
        /// @throws IllegalArgumentException if `interval` is not positive or `expiry` is not longer than it
        public Periodic {
            Objects.requireNonNull(interval, "interval cannot be null");
            Objects.requireNonNull(expiry, "expiry cannot be null");
            if (interval.isNegative() || interval.isZero()) {
                throw new IllegalArgumentException("interval must be positive: " + interval);
            }
            if (expiry.compareTo(interval) <= 0) {
                throw new IllegalArgumentException("expiry must be longer than the interval: " + expiry);
            }
        }
    }

    /// No consent checks, liveness from the application.
    ///
    /// @param lastAuthenticNanos the time of the last authenticated packet from the peer, on the agent's clock
    /// @param expiry             how long without one before consent expires
    record External(LongSupplier lastAuthenticNanos, Duration expiry) implements ConsentPolicy {
        /// Checks the arguments.
        ///
        /// @param lastAuthenticNanos the time of the last authenticated packet from the peer
        /// @param expiry             how long without one before consent expires, positive
        /// @throws IllegalArgumentException if `expiry` is not positive
        public External {
            Objects.requireNonNull(lastAuthenticNanos, "lastAuthenticNanos cannot be null");
            Objects.requireNonNull(expiry, "expiry cannot be null");
            if (expiry.isNegative() || expiry.isZero()) {
                throw new IllegalArgumentException("expiry must be positive: " + expiry);
            }
        }
    }
}
