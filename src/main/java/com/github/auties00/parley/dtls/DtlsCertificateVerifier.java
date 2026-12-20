package com.github.auties00.parley.dtls;

import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

/// Decides whether a [DtlsTransport] accepts the certificate its peer presents in the handshake.
///
/// [#fingerprints(List)] is the verification of WebRTC and of every SDP-signalled DTLS association: the leaf must
/// match one of the peer's `a=fingerprint` values, which is what the handshake overloads that take a list of
/// fingerprints use. An application with another way to authenticate the peer implements this interface: a
/// certificate pinned in configuration, trust on first use, a PKI path validation, or a fingerprint bound to an
/// identity. [#deferred(Duration)] is for a peer whose proof only arrives once the handshake completed.
///
/// {@snippet lang = java :
/// DtlsCertificateVerifier pinned = chain -> {
///     if (!chain.getFirst().getPublicKey().equals(expectedKey)) {
///         throw new DtlsException(DtlsAlert.BAD_CERTIFICATE, "unexpected certificate");
///     }
/// };
/// dtls.handshakeWithoutSrtp(DtlsRole.CLIENT, pinned, Duration.ofSeconds(10));
/// }
///
/// Before a verifier sees a chain, the handshake has decoded its leaf and refused a key too weak to authenticate
/// anyone, as [DtlsTransport] describes. The verifier may run before the peer proved it holds the leaf's private key,
/// which the peer's signature over the handshake proves later: the handshake completes only once that signature
/// verifies, so accepting a chain accepts it only for a peer that can sign with it. Only the leaf is bound to the
/// handshake: the certificates after it are as the peer sent them, so a verifier that validates a path does so
/// itself.
///
/// # Threading
///
/// [#verify(List)] runs once per handshake, on the thread that processes the peer's certificate (the thread blocked in
/// the handshake, or the lower transport's reader thread) and with the transport's lock held, so it must not block:
/// a verifier that needs a network round trip or a user's decision is a [#deferred(Duration)] one.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8122.html RFC 8122: Connection-Oriented Media Transport over the Transport Layer Security (TLS) Protocol in the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc8842.html RFC 8842: Session Description Protocol (SDP) Offer/Answer Considerations for Datagram Transport Layer Security (DTLS) and Transport Layer Security (TLS)
@FunctionalInterface
public interface DtlsCertificateVerifier {
    /// Verifies the certificate chain the peer presented.
    ///
    /// A verifier that throws rejects the peer: the handshake fails with a fatal alert, the exception's own when it
    /// names one and `bad_certificate` otherwise, under the rules [DtlsTransport#handshake(DtlsRole,DtlsCertificateVerifier,Duration)]
    /// states for a refused message, so in DTLS 1.2, where the certificate arrives unprotected, the handshake waits
    /// for a genuine one until its timeout.
    ///
    /// @implSpec An implementation returns normally only for a chain it accepts, must not block, and must not call
    ///           the transport.
    ///
    /// @param chain the peer's chain, leaf first, unmodifiable and never empty
    /// @throws DtlsException if the peer is rejected
    void verify(List<X509Certificate> chain) throws DtlsException;

    /// {@return a verifier that accepts a leaf matching one of `fingerprints`, among those of the strongest hash
    /// function listed}
    ///
    /// This is the verification of the handshake overloads that take a list of fingerprints.
    ///
    /// @param fingerprints the peer's `a=fingerprint` values
    /// @throws IllegalArgumentException if `fingerprints` is empty
    /// @spec https://www.rfc-editor.org/rfc/rfc8122.html RFC 8122: Connection-Oriented Media Transport over the Transport Layer Security (TLS) Protocol in the Session Description Protocol (SDP)
    static DtlsCertificateVerifier fingerprints(List<DtlsFingerprint> fingerprints) {
        Objects.requireNonNull(fingerprints, "fingerprints cannot be null");
        if (fingerprints.isEmpty()) {
            throw new IllegalArgumentException("fingerprints cannot be empty");
        }
        return new FingerprintVerifier(DtlsFingerprint.select(fingerprints));
    }

    /// {@return a verifier that completes the handshake with any acceptable certificate and holds the association
    /// until the application confirms or rejects the peer, or `timeout` passes}
    ///
    /// The returned verifier serves one handshake; its documentation describes the held state and what it costs in
    /// security.
    ///
    /// @param timeout how long after the handshake completed the association waits for the decision, positive
    /// @throws IllegalArgumentException if `timeout` is not positive
    static DtlsDeferredVerifier deferred(Duration timeout) {
        return new DtlsDeferredVerifier(timeout);
    }
}
