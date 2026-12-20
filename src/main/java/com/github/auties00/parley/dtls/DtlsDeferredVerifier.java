package com.github.auties00.parley.dtls;

import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/// A [DtlsCertificateVerifier] whose decision comes after the handshake: for a peer that proves its certificate out
/// of band, once the handshake completed, such as with a message authentication code over its fingerprint that
/// arrives through signaling, an identity assertion, or a user who compares fingerprints.
///
/// The handshake completes with any certificate whose key is acceptable, then the association is held:
///
/// - the handshake call keeps blocking, and the transport stays [DtlsState#CONNECTING];
/// - nothing this side sends goes out: [application data][DtlsTransport#applicationData()] refuses to send, and
///   [DtlsTransport#srtpKeys()] stays empty, so an SRTP layer keyed by the handshake sends and accepts nothing;
/// - application data the peer sends is held, up to [#MAX_HELD_RECORDS] records, and delivered in order on the
///   confirming thread once the peer is confirmed; records past the bound are dropped.
///
/// The application reads the peer's chain with [#awaitCertificates(Duration)] or [#certificates()], checks its proof,
/// then calls [#confirm()], which releases the association as if a synchronous verifier had accepted the chain, or
/// [#reject(String)], which ends it with a `bad_certificate` alert. No decision within the verifier's timeout counts
/// as a rejection.
///
/// {@snippet lang = java :
/// var verifier = DtlsCertificateVerifier.deferred(Duration.ofSeconds(10));
/// signaling.onProof(proof -> Thread.ofVirtual().start(() -> {
///     try {
///         var chain = verifier.awaitCertificates(Duration.ofSeconds(20));
///         if (chain.isPresent() && proofMatches(proof, chain.get().getFirst())) {
///             verifier.confirm();
///         } else {
///             verifier.reject("the proof does not match the certificate");
///         }
///     } catch (InterruptedException exception) {
///         verifier.reject("interrupted");
///     }
/// }));
/// // returns once the peer is confirmed; throws once it is rejected or the timeout passes
/// var keys = dtls.handshake(DtlsRole.SERVER, verifier, Duration.ofSeconds(10));
/// }
///
/// # Security
///
/// Until the decision, the peer is unauthenticated: the handshake shares keys with whoever completed it, which may be
/// an attacker on the path. Holding everything this side would send keeps the attacker from receiving it, and holding
/// what arrives keeps the application from acting on it, but the attacker still learns this side's certificate and
/// that it completed a handshake, and can keep the association, and the handshake call, waiting until the timeout.
/// The protection is only as strong as the out-of-band proof: a confirmation must follow a check that binds the proof
/// to [#certificates()], the chain of this association, never one that merely arrived in time. A rejection or a
/// timeout reports the failure exactly as a refused certificate does.
///
/// # Threading
///
/// Every method may be called from any thread. [#confirm()] and [#reject(String)] take effect at once; held
/// application data is delivered to the receiver on the confirming thread, before [#confirm()] returns.
public final class DtlsDeferredVerifier implements DtlsCertificateVerifier {
    /// The most application data records held while the decision is pending; later ones are dropped.
    public static final int MAX_HELD_RECORDS = 64;

    /// Where the verifier is in its single use.
    private enum Phase {
        /// No handshake took it yet.
        UNUSED,
        /// A handshake took it and has not completed.
        HANDSHAKING,
        /// The handshake completed and the decision is pending.
        PENDING,
        /// The application confirmed the peer.
        CONFIRMED,
        /// The application rejected the peer, or the timeout or a failure ended the wait.
        REJECTED
    }

    /// How long after the handshake completed the association waits for the decision.
    private final Duration timeout;

    /// Guards the fields below.
    private final ReentrantLock lock = new ReentrantLock();

    /// Signalled when the chain arrives or a decision is made.
    private final Condition changed = lock.newCondition();

    /// The phase; guarded by [#lock].
    private Phase phase = Phase.UNUSED;

    /// The peer's chain, empty before the handshake completed; guarded by [#lock].
    private List<X509Certificate> chain = List.of();

    /// The reason of a rejection that came before the handshake completed, or `null`; guarded by [#lock].
    private String earlyRejection;

    /// The connection that holds the association, `null` before the handshake completed; guarded by [#lock].
    private DtlsConnection connection;

    /// Creates a verifier.
    ///
    /// @param timeout how long after the handshake completed the association waits for the decision, positive
    /// @throws IllegalArgumentException if `timeout` is not positive
    DtlsDeferredVerifier(Duration timeout) {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        if (timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout must be positive: " + timeout);
        }
        this.timeout = timeout;
    }

    /// Accepts every chain: the decision comes after the handshake.
    @Override
    public void verify(List<X509Certificate> chain) {
    }

    /// {@return how long after the handshake completed the association waits for the decision}
    public Duration timeout() {
        return timeout;
    }

    /// {@return the peer's chain, leaf first, once the handshake completed; empty before it}
    public Optional<List<X509Certificate>> certificates() {
        lock.lock();
        try {
            return chain.isEmpty() ? Optional.empty() : Optional.of(chain);
        } finally {
            lock.unlock();
        }
    }

    /// Waits until the handshake completed and returns the peer's chain.
    ///
    /// @param timeout the longest time to wait
    /// @return the peer's chain, leaf first, or an empty optional when the handshake did not complete in time or the
    ///         association failed or was rejected first
    /// @throws InterruptedException if the calling thread is interrupted
    public Optional<List<X509Certificate>> awaitCertificates(Duration timeout) throws InterruptedException {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var remaining = timeout.toNanos();
        lock.lock();
        try {
            while (chain.isEmpty() && phase != Phase.REJECTED && remaining > 0) {
                remaining = changed.awaitNanos(remaining);
            }
            return chain.isEmpty() ? Optional.empty() : Optional.of(chain);
        } finally {
            lock.unlock();
        }
    }

    /// Confirms the peer: the association carries data from now on, the handshake call returns, and the held
    /// application data is delivered.
    ///
    /// @return whether this call confirmed the peer: `false` when it was already confirmed, rejected, timed out, or
    ///         the association closed or failed
    /// @throws IllegalStateException if the handshake has not completed yet, so no chain was there to check
    public boolean confirm() {
        DtlsConnection target;
        lock.lock();
        try {
            if (phase == Phase.UNUSED || phase == Phase.HANDSHAKING) {
                throw new IllegalStateException("the handshake has not completed");
            }
            if (phase != Phase.PENDING) {
                return false;
            }
            phase = Phase.CONFIRMED;
            target = connection;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        return target.confirmPeer();
    }

    /// Rejects the peer: the association ends with a `bad_certificate` alert, and the handshake call throws a
    /// [DtlsException] with `reason`. A rejection before the handshake completed ends it as soon as it does.
    ///
    /// @param reason the detail message of the failure
    /// @return whether this call rejected the peer: `false` when a decision was already made or the association ended
    public boolean reject(String reason) {
        Objects.requireNonNull(reason, "reason cannot be null");
        DtlsConnection target;
        lock.lock();
        try {
            switch (phase) {
                case CONFIRMED, REJECTED -> {
                    return false;
                }
                case UNUSED, HANDSHAKING -> {
                    if (earlyRejection != null) {
                        return false;
                    }
                    earlyRejection = reason;
                    return true;
                }
                default -> {
                }
            }
            phase = Phase.REJECTED;
            target = connection;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        return target.rejectPeer(reason);
    }

    /// Takes the verifier for a handshake of `connection`.
    ///
    /// @throws IllegalStateException if a handshake already took it
    void claim(DtlsConnection connection) {
        lock.lock();
        try {
            if (phase != Phase.UNUSED) {
                throw new IllegalStateException("a deferred verifier serves one handshake");
            }
            phase = Phase.HANDSHAKING;
            this.connection = connection;
        } finally {
            lock.unlock();
        }
    }

    /// Records the peer's chain once the handshake completed and starts the wait for the decision; called by the
    /// connection with its lock held.
    ///
    /// @param chain the peer's chain, leaf first
    /// @return the reason of a rejection made before the handshake completed, or `null` to hold the association
    String onHandshakeComplete(List<X509Certificate> chain) {
        lock.lock();
        try {
            if (earlyRejection != null) {
                phase = Phase.REJECTED;
                changed.signalAll();
                return earlyRejection;
            }
            this.chain = chain;
            phase = Phase.PENDING;
            changed.signalAll();
            return null;
        } finally {
            lock.unlock();
        }
    }

    /// Ends the wait without a confirmation, after a timeout or a failure of the association; called by the
    /// connection.
    ///
    /// @return whether the wait was still pending, so the connection reports a rejection
    boolean abandon() {
        lock.lock();
        try {
            if (phase == Phase.CONFIRMED || phase == Phase.REJECTED) {
                return false;
            }
            phase = Phase.REJECTED;
            changed.signalAll();
            return true;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the nanoseconds of [#timeout()]}
    long timeoutNanos() {
        return timeout.toNanos();
    }
}
