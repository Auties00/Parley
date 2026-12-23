package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

/// A DTLS association over a [DatagramTransport]: it runs a DTLS 1.2 or 1.3 handshake that negotiates SRTP keys with
/// `use_srtp`, then carries application data (SCTP for data channels) and passes RTP and RTCP that share the lower
/// transport to a separate receiver.
///
/// [#over(DatagramTransport,DtlsConfig)] takes over the lower transport's receiver at once, so a peer's first flight
/// that arrives before [#handshake(DtlsRole,List,Duration)] is called is kept, not lost:
///
/// {@snippet lang = java :
/// var certificate = DtlsCertificate.generateEcdsa();
/// // signal certificate.fingerprints() in a=fingerprint, read the peer's
/// var dtls = DtlsTransport.over(iceTransport, DtlsConfig.of(certificate));
/// dtls.setNonDtlsReceiver(srtpReceiver);
/// DtlsSrtpKeys keys = dtls.handshake(DtlsRole.CLIENT, remoteFingerprints, Duration.ofSeconds(10));
/// }
///
/// # Demultiplexing
///
/// Every datagram the lower transport delivers is classified by its first byte, through the
/// [classifier][DtlsConfig#classifier()] of the configuration: by default 20 to 63 is DTLS and handled here, 128 to
/// 191 is RTP or RTCP and goes, as it is and on the lower transport's reader thread, to the
/// [non-DTLS receiver][#setNonDtlsReceiver(PacketReceiver)]; anything else is dropped. A classifier with custom
/// classes sends their datagrams to the non-DTLS receiver too, so a protocol of the application's own can share the
/// path.
///
/// # Versions and keys
///
/// A client offers every version in [DtlsConfig#versions()] and a server picks DTLS 1.3 when both sides support it, so
/// two endpoints of this library always agree on DTLS 1.3 and still interoperate with DTLS 1.2-only peers. Each side
/// authenticates with a [DtlsCertificate] and accepts the peer only if its certificate matches one of the
/// `a=fingerprint` values passed to the handshake, or, through the overloads that take a [DtlsCertificateVerifier],
/// only if that verifier accepts it; a [deferred][DtlsCertificateVerifier#deferred(Duration)] verifier decides after
/// the handshake completed, while the association is held. The handshake returns the SRTP keys of both directions, exported with
/// `EXTRACTOR-dtls_srtp`. It offers and accepts `use_srtp` with an empty master key identifier only: a server
/// declines a client's MKI, and a client refuses a server that answers with one. Keying material for other
/// protocols comes from [#exportKeyingMaterial(String,byte\[\],int)], under the labels the configuration lists. The
/// configuration also restricts the [cipher suites][DtlsConfig#withCipherSuites(List)],
/// [groups][DtlsConfig#withNamedGroups(List)] and [signature schemes][DtlsConfig#withSignatureSchemes(List)], and
/// adds [hello extensions][DtlsExtension] of the application's own.
///
/// A DTLS 1.3 association counts the received records that fail authentication with each key, as RFC 9147 section
/// 4.5.3 requires: once 2^35 failed with the key the peer protects with, it asks the peer to update its keys, forgets a
/// replaced key once 2^36 failed with it, and ends with `bad_record_mac` only when 2^36 failed with the current key. A
/// DTLS 1.2 association discards such records without a limit (RFC 6347 section 4.1.2.7), so forged records never
/// end it. A DTLS 1.2 renegotiation is refused with `no_renegotiation`.
///
/// # Lifecycle
///
/// A transport runs one handshake. Afterwards [#applicationData()] carries application data, a DTLS 1.3 transport
/// can [update its keys][#updateKeys(boolean)], and [#close()] sends `close_notify`; a `close_notify` from the peer
/// is answered with this side's own before the transport moves to [DtlsState#CLOSED]. A new association with the same
/// peer (new fingerprints, a new `a=tls-id` or a swapped role, see [DtlsParameters]) is a new transport: [#restart()].
/// [#setStateListener(Consumer)] reports every [DtlsState] change.
///
/// # Threading
///
/// [#handshake(DtlsRole,List,Duration)] blocks the calling thread and runs the handshake's timers on it. Received
/// records are processed on the lower transport's reader thread, which also calls the application data and non-DTLS
/// receivers; a slow receiver delays every datagram behind it. After the handshake a transport may start one timer
/// thread, from [DtlsConfig#threadFactory()], to retransmit a flight the peer has not acknowledged. With a
/// [scheduler][DtlsConfig#scheduler()], the timers run as tasks on it instead: the handshaking thread blocks until a
/// datagram arrives or a task wakes it at its next deadline, at the latest until the handshake timeout passes on real
/// time, and no timer thread is started. Every method may be called from any thread.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc5246.html RFC 5246: The Transport Layer Security (TLS) Protocol Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
/// @spec https://www.rfc-editor.org/rfc/rfc8122.html RFC 8122: Connection-Oriented Media Transport over the Transport Layer Security (TLS) Protocol in the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc8842.html RFC 8842: Session Description Protocol (SDP) Offer/Answer Considerations for Datagram Transport Layer Security (DTLS) and Transport Layer Security (TLS)
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
public sealed interface DtlsTransport extends AutoCloseable permits DtlsConnection {
    /// {@return a transport over a lower datagram transport; the handshake has not started}
    ///
    /// The transport replaces the lower transport's receiver at once and keeps the DTLS records that arrive before the
    /// handshake starts. It never closes the lower transport.
    ///
    /// @param lower  the lower transport, typically the selected ICE pair
    /// @param config the settings
    static DtlsTransport over(DatagramTransport lower, DtlsConfig config) {
        return new DtlsConnection(lower, config);
    }

    /// Runs the handshake and returns the SRTP keys.
    ///
    /// Blocks until the handshake completes. The timeout is read on the clock of the configuration; with a scheduler
    /// it elapses on real time as well, so a scheduler that runs no task (closed, or a deterministic one never
    /// advanced) cannot hold the handshake past it. The current flight is sent again whenever the peer is silent for
    /// the retransmission timeout, which starts at [DtlsConfig#initialRetransmit()] and doubles up to 60 seconds, or
    /// shows that it missed the flight. When this side rejects the handshake it sends the peer a fatal alert first,
    /// except for a message that arrived unprotected: anyone who can reach this side's address could have forged it,
    /// so one the handshake refuses (in DTLS 1.2 any message before the peer's `ChangeCipherSpec`, the peer's
    /// certificate included) is dropped while the genuine one may still arrive, and becomes the failure, with its
    /// fatal alert sent to the peer, only when the timeout elapses.
    ///
    /// A DTLS 1.3 client completes when it has verified the server and sent its own `Finished`; the return does not
    /// mean the server accepted this side's certificate. A server that rejects it answers with a fatal alert after
    /// this method returned, which moves the transport to [DtlsState#FAILED] and reaches the
    /// [state listener][#setStateListener(Consumer)]. A DTLS 1.2 client, and a server in either version, return only
    /// once the peer's `Finished` was verified.
    ///
    /// @param role               the role of this endpoint, from `a=setup`
    /// @param remoteFingerprints the peer's `a=fingerprint` values; its certificate must match one of those of the
    ///                           strongest hash function listed
    /// @param timeout            the longest time the whole handshake may take
    /// @return the SRTP keys of both directions, assigned to this endpoint's role; a copy the caller owns, which the
    ///         transport's close leaves intact
    /// @throws DtlsException            if the handshake fails: the certificate matches no fingerprint, no common
    ///                                  version, cipher suite or SRTP profile exists, a message does not verify, the
    ///                                  peer sends a fatal alert, the lower transport fails, or the timeout elapses
    /// @throws InterruptedException     if the calling thread is interrupted
    /// @throws IllegalArgumentException if `remoteFingerprints` is empty
    /// @throws IllegalStateException    if a handshake already ran or the transport is closed
    DtlsSrtpKeys handshake(DtlsRole role, List<DtlsFingerprint> remoteFingerprints, Duration timeout)
            throws DtlsException, InterruptedException;

    /// Runs the handshake, accepting the peer's certificate by `verifier`, and returns the SRTP keys.
    ///
    /// Behaves as [#handshake(DtlsRole,List,Duration)], which is this method with
    /// [DtlsCertificateVerifier#fingerprints(List)], except that `verifier` decides which certificate the peer may
    /// present. With a [deferred][DtlsCertificateVerifier#deferred(Duration)] verifier the call returns only once the
    /// application confirmed the peer, after the handshake completed: `timeout` bounds the handshake, and the
    /// verifier's own timeout the wait for the decision after it. A rejection, or no decision in time, fails the
    /// association with `bad_certificate` and this method throws.
    ///
    /// @param role     the role of this endpoint, from `a=setup`
    /// @param verifier the verifier of the peer's certificate
    /// @param timeout  the longest time the handshake may take
    /// @return the SRTP keys of both directions, assigned to this endpoint's role; a copy the caller owns, which the
    ///         transport's close leaves intact
    /// @throws DtlsException            if the handshake fails, the verifier rejects the peer, or a deferred verifier
    ///                                  rejects it or decides nothing in time
    /// @throws InterruptedException     if the calling thread is interrupted; while a deferred verifier's decision is
    ///                                  pending, this rejects the peer
    /// @throws IllegalStateException    if a handshake already ran, the transport is closed, or a deferred verifier
    ///                                  already served a handshake
    DtlsSrtpKeys handshake(DtlsRole role, DtlsCertificateVerifier verifier, Duration timeout)
            throws DtlsException, InterruptedException;

    /// Runs the handshake without requiring SRTP, for a transport that carries only application data.
    ///
    /// Behaves as [#handshake(DtlsRole,List,Duration)] except that a handshake in which no SRTP profile is agreed
    /// succeeds; the profiles of [DtlsConfig#srtpProfiles()] are still offered, and [#srtpProfile()] tells whether one
    /// was agreed.
    ///
    /// @param role               the role of this endpoint
    /// @param remoteFingerprints the peer's `a=fingerprint` values
    /// @param timeout            the longest time the handshake may take
    /// @throws DtlsException            if the handshake fails
    /// @throws InterruptedException     if the calling thread is interrupted
    /// @throws IllegalArgumentException if `remoteFingerprints` is empty
    /// @throws IllegalStateException    if a handshake already ran or the transport is closed
    void handshakeWithoutSrtp(DtlsRole role, List<DtlsFingerprint> remoteFingerprints, Duration timeout)
            throws DtlsException, InterruptedException;

    /// Runs the handshake without requiring SRTP, accepting the peer's certificate by `verifier`.
    ///
    /// Behaves as [#handshake(DtlsRole,DtlsCertificateVerifier,Duration)] except that a handshake in which no SRTP
    /// profile is agreed succeeds, as [#handshakeWithoutSrtp(DtlsRole,List,Duration)] describes.
    ///
    /// @param role     the role of this endpoint
    /// @param verifier the verifier of the peer's certificate
    /// @param timeout  the longest time the handshake may take
    /// @throws DtlsException         if the handshake fails or the peer is rejected
    /// @throws InterruptedException  if the calling thread is interrupted
    /// @throws IllegalStateException if a handshake already ran, the transport is closed, or a deferred verifier
    ///                               already served a handshake
    void handshakeWithoutSrtp(DtlsRole role, DtlsCertificateVerifier verifier, Duration timeout)
            throws DtlsException, InterruptedException;

    /// {@return the current state}
    DtlsState state();

    /// {@return the error that moved the transport to [DtlsState#FAILED]: the alert this side or the peer sent, a
    /// fingerprint that did not match, a handshake that timed out; an empty optional while it has not failed}
    Optional<DtlsException> failure();

    /// {@return the handshake role, absent before the handshake started}
    Optional<DtlsRole> role();

    /// {@return the negotiated version, absent before the peer's hello settled it}
    Optional<DtlsVersion> negotiatedVersion();

    /// {@return the negotiated SRTP profile, absent before it was agreed or when none was}
    Optional<SrtpProfile> srtpProfile();

    /// {@return a copy of the SRTP keys the handshake exported, absent before it completed, when no SRTP profile was
    /// agreed, and once the transport closed or failed}
    ///
    /// They equal those [#handshake(DtlsRole,List,Duration)] returned; an SRTP layer created before the handshake
    /// reads them here once it completes. The transport wipes its own copy when it closes or fails; each call returns
    /// a new instance the caller owns.
    Optional<DtlsSrtpKeys> srtpKeys();

    /// {@return `length` bytes of keying material exported from the association under `label` and `context`}
    ///
    /// Both endpoints of one association compute the same bytes for the same label, context and length, and an
    /// endpoint of any other association computes unrelated ones, so the material keys a protocol bound to this
    /// association: end-to-end media keys, a group key's initial secret, a channel binding. Only the labels of
    /// [DtlsConfig#exporterLabels()] can be exported: a transport keeps the secrets they need once the handshake
    /// completed and wipes the rest, then wipes those too when it closes or fails.
    ///
    /// In DTLS 1.2 this is the RFC 5705 exporter, the PRF over the master secret, where a `null` context and an
    /// empty one give different material. In DTLS 1.3 it is the RFC 8446 section 7.5 exporter with the DTLS 1.3
    /// label prefix of RFC 9147, where a `null` context is the empty one. A DTLS 1.2 association whose peer did not
    /// negotiate the extended master secret exports nothing: without it an attacker that completes a handshake with
    /// each endpoint can give the two associations one master secret, so their material would be equal.
    ///
    /// The material is computed on the calling thread; it does not wait for the reader thread beyond a brief lock.
    /// Each call returns a new array the caller owns, and wipes once it keyed what it needed.
    ///
    /// @apiNote `EXTRACTOR-dtls_srtp` is the label of the SRTP keys the handshake already returns. A label of the
    /// application's own conventionally starts with `EXPERIMENTAL`, which RFC 5705 reserves for private use.
    ///
    /// @param label   the label, one of [DtlsConfig#exporterLabels()]
    /// @param context the context, at most 65,535 bytes, or `null` for none; not modified
    /// @param length  the number of bytes, 1 to 255 times the hash length of the negotiated cipher suite (8,160 bytes
    ///                for a SHA-256 suite, 12,240 for a SHA-384 one)
    /// @throws IllegalArgumentException if `label` is not configured, `context` is too long or `length` is out of
    ///                                  range
    /// @throws IllegalStateException    if the handshake has not completed, a deferred verifier has not confirmed the
    ///                                  peer yet, the transport closed or failed, or a DTLS 1.2 peer did not negotiate
    ///                                  the extended master secret
    /// @spec https://www.rfc-editor.org/rfc/rfc5705.html RFC 5705: Keying Material Exporters for Transport Layer Security (TLS)
    /// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    /// @spec https://www.rfc-editor.org/rfc/rfc7627.html RFC 7627: Transport Layer Security (TLS) Session Hash and Extended Master Secret Extension
    byte[] exportKeyingMaterial(String label, byte[] context, int length);

    /// {@return the peer's certificate, absent before it was received and verified}
    ///
    /// @see #remoteCertificates()
    Optional<X509Certificate> remoteCertificate();

    /// {@return the unmodifiable certificate chain the peer presented, leaf first, the leaf being
    /// [#remoteCertificate()]; empty before the handshake completed}
    ///
    /// Only the leaf is authenticated, by the signalled fingerprints: the certificates after it are reported as the
    /// peer sent them, without any path validation, up to the first entry that is not an X.509 certificate.
    List<X509Certificate> remoteCertificates();

    /// {@return the certificate this endpoint presented in the last completed handshake, absent before one completed
    /// and when it presented none}
    ///
    /// With several configured certificates the handshake presents the one that suits the peer's cipher suites and
    /// signature schemes, which need not be the first; a DTLS 1.2 client that has no certificate the server's
    /// request accepts presents none.
    Optional<X509Certificate> localCertificate();

    /// {@return the transport of DTLS application data, which an SCTP association runs over}
    ///
    /// Sending fails with a [java.nio.channels.ClosedChannelException] before the handshake completed or after the
    /// association ended.
    /// Its receiver is called on the lower transport's reader thread with the plaintext of each application data
    /// record. Closing it only detaches its receiver; the association stays open.
    DatagramTransport applicationData();

    /// {@return the path RTP and RTCP share with this association on the lower transport}
    ///
    /// Sending passes the datagram to the lower transport unchanged, at any time; the receiver is the
    /// [non-DTLS receiver][#setNonDtlsReceiver(PacketReceiver)]; the size budget is the lower transport's. Closing it
    /// only detaches its receiver.
    DatagramTransport mediaPath();

    /// Sets the receiver of the RTP and RTCP datagrams (first byte 128 to 191 by default), and of the custom classes of
    /// the [classifier][DtlsConfig#classifier()], that arrive on the lower transport, replacing the previous one; they
    /// are passed on unmodified and still protected.
    ///
    /// @param receiver the receiver
    void setNonDtlsReceiver(PacketReceiver receiver);

    /// Sets the listener of state changes, replacing the previous one.
    ///
    /// The listener is called after each change, on the thread that caused it, with no lock held.
    ///
    /// @param listener the listener
    void setStateListener(Consumer<? super DtlsState> listener);

    /// Updates this side's DTLS 1.3 sending keys with a `KeyUpdate` message.
    ///
    /// The new keys take effect once the peer acknowledges the message; until then records keep the current keys.
    /// DTLS 1.3 keeps one flight unacknowledged at a time, so while one is (a client's `Finished` until the server
    /// acknowledges it, about one round trip after [#handshake(DtlsRole,List,Duration)] returned, or a `KeyUpdate`
    /// the transport or the peer started), the message is queued and sent once that flight is acknowledged; this
    /// method returns without waiting, also when the retransmission timer gave up on that flight. A message the lower
    /// transport fails to send is treated as lost and sent again on the retransmission timer. A `KeyUpdate` the timer
    /// gave up on is sent again before any later one, since the peer may have taken it.
    /// The transport also updates its keys on its own once an epoch has protected 2^23 records, and refuses to
    /// protect more than 2^24 under one epoch, below the AES-GCM confidentiality limit of RFC 9147 section 4.5.3.
    /// Every update takes a 16-bit handshake message sequence number that is never reused; once all are used the
    /// transport stops updating on its own, and a peer that asks for another update ends the association.
    ///
    /// @param requestPeerUpdate whether to ask the peer to update its sending keys as well
    /// @throws IOException           if the message cannot be protected, because the current epoch protected its last
    ///                               record
    /// @throws IllegalStateException if the transport is not connected with DTLS 1.3, the `KeyUpdate` of an
    ///                               earlier call is still queued or not acknowledged yet, or every 16-bit handshake
    ///                               message sequence number of the association was used (RFC 9147 section 5.2
    ///                               never resets it, so about 65,000 updates exhaust it)
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    void updateKeys(boolean requestPeerUpdate) throws IOException;

    /// {@return a new transport over the same lower transport and settings, for a new association with the peer}
    ///
    /// This transport is closed with `close_notify` first; the new one owns the lower transport's receiver and has not
    /// started its handshake. RFC 8842 requires a new association when the peer's `a=tls-id`, its fingerprints or the roles change.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8842.html RFC 8842: Session Description Protocol (SDP) Offer/Answer Considerations for Datagram Transport Layer Security (DTLS) and Transport Layer Security (TLS)
    DtlsTransport restart();

    /// {@return a snapshot of the state and counters}
    DtlsTransportStatistics statistics();

    /// Closes the association: sends `close_notify` when connected, moves to [DtlsState#CLOSED], stops the timer
    /// thread and detaches from the lower transport, which stays open.
    ///
    /// A thread blocked in the handshake fails with a [DtlsException]. Calling this method again has no effect.
    @Override
    void close();
}
