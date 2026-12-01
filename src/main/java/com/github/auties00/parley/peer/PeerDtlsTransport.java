package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsException;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

/// A read-only view of a DTLS transport of a peer connection, the W3C `RTCDtlsTransport`: the transport the RTP of
/// a sender or receiver, or the SCTP association of the data channels, runs over.
///
/// The view reads the live transport: each call returns the current value. A connection bundling every section has
/// one; [RtpSender#transport()], [RtpReceiver#transport()] and [PeerSctpTransport#transport()] return it.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
public sealed interface PeerDtlsTransport permits PeerDtlsTransportView {
    /// {@return the ICE transport the DTLS transport runs over}
    PeerIceTransport iceTransport();

    /// {@return the DTLS state}
    DtlsState state();

    /// {@return the error that failed the transport, the W3C `RTCError` of its `error` event (`dtls-failure` with the
    /// received or sent alert, or `fingerprint-failure`), or an empty optional while it has not failed}
    ///
    /// A transport whose ICE failed before any handshake has no DTLS error: the ICE transport's state tells.
    Optional<DtlsException> failure();

    /// {@return the certificate chain the peer presented, the W3C `getRemoteCertificates`, leaf first; empty before
    /// the handshake completes}
    List<X509Certificate> remoteCertificates();

    /// {@return a stream of the DTLS state changes, the W3C `statechange` event; a change to `FAILED` stands for the
    /// W3C `error` event}
    ///
    /// The first stream opened also gets the changes raised since the transport was created; the streams end when
    /// the transport closes, after a change to `CLOSED`, the last one.
    EventStream<DtlsState> events();

    /// Calls `listener` with every state change of [#events()], in order, on a thread of the connection's configured
    /// factory; the first stream or listener of the transport also gets the changes raised before it.
    ///
    /// The listener queues at most [EventSource#DEFAULT_CAPACITY] changes it has not handled yet: one that
    /// falls further behind (blocked on a signaling write, a decoder or a lock) loses the oldest, which
    /// [Subscription#dropped()] counts.
    ///
    /// @param listener the listener; one that throws a [RuntimeException] is logged and keeps receiving the
    ///                 following changes
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if the configured factory refuses to create the thread
    Subscription addListener(Consumer<? super DtlsState> listener);
}
