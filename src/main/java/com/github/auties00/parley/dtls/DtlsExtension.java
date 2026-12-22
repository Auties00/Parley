package com.github.auties00.parley.dtls;

import java.util.Set;

/// A hello extension of the application's own, which a [DtlsTransport] carries in its handshake without
/// understanding it: offered in the `ClientHello`, answered in the DTLS 1.2 `ServerHello` or the DTLS 1.3
/// `EncryptedExtensions`.
///
/// It lets an application negotiate what this library does not implement: an experimental extension (an RFC 9146
/// connection ID, a record size limit, ALPN), or a `ClientHello` shaped to match another implementation's
/// (padding, reserved values). The extensions are set with [DtlsConfig#withExtensions(java.util.List)] and run at
/// handshake time only; no record after the handshake reaches them.
///
/// {@snippet lang = java :
/// // offers and accepts only the "webrtc" protocol with ALPN (RFC 7301, RFC 8833)
/// final class WebRtcAlpn implements DtlsExtension {
///     private static final byte[] WEBRTC = {0, 7, 6, 'w', 'e', 'b', 'r', 't', 'c'};
///
///     @Override
///     public int type() {
///         return 16;
///     }
///
///     @Override
///     public byte[] encodeClientHello(Set<DtlsVersion> versions) {
///         return WEBRTC;
///     }
///
///     @Override
///     public byte[] negotiate(DtlsVersion version, byte[] offered) {
///         return Arrays.equals(offered, WEBRTC) ? WEBRTC : null;
///     }
///
///     @Override
///     public void decodeServerResponse(DtlsVersion version, byte[] answered) throws DtlsException {
///         if (!Arrays.equals(answered, WEBRTC)) {
///             throw new DtlsException(DtlsAlert.NO_APPLICATION_PROTOCOL, "the server chose no protocol");
///         }
///     }
/// }
///
/// DtlsConfig config = DtlsConfig.of(certificate).withExtensions(List.of(new WebRtcAlpn()));
/// }
///
/// # Negotiation
///
/// A client calls [#encodeClientHello(Set)] once per handshake and sends the same data in every `ClientHello` of
/// it, the hellos answering a `HelloVerifyRequest` or a `HelloRetryRequest` included, since RFC 6347 and RFC 8446
/// require a second hello to repeat the first one's extensions. When it offered the extension, it calls
/// [#decodeServerResponse(DtlsVersion,byte\[\])] with the server's answer, or `null` when the server answered
/// none. A server's answer to an extension the client did not offer ends the handshake with `unsupported_extension`,
/// before any callback runs, as RFC 5246 and RFC 8446 require.
///
/// A server calls [#negotiate(DtlsVersion,byte\[\])] when it accepts a `ClientHello` (after its cookie, when
/// cookies are exchanged), with the client's data or `null` when the client offered none; the data it returns is the
/// answer, and `null` sends none. A server never answers an extension the client did not offer: returning data for
/// a `null` offer ends the handshake with `internal_error`. Neither a `HelloVerifyRequest` nor a `HelloRetryRequest`
/// carries an answer.
///
/// A message that arrives unprotected (every `ClientHello`, and the DTLS 1.2 `ServerHello`) may have been forged by
/// anyone who can reach the endpoint's address. When a callback refuses one, the handshake drops it and keeps waiting
/// for the genuine message until its timeout, as it does for any unprotected message it refuses: so
/// [#negotiate(DtlsVersion,byte\[\])] and, in DTLS 1.2, [#decodeServerResponse(DtlsVersion,byte\[\])] run once per
/// such message they are shown, and at most once without a refusal. A refusal of the DTLS 1.3 `EncryptedExtensions`,
/// which is protected, ends the handshake at once.
///
/// # Security
///
/// The data reaches the callbacks before the handshake authenticated it: both `Finished` messages cover the hellos
/// and the `EncryptedExtensions`, so tampered data fails the handshake, but only after the callback ran. A callback
/// therefore decides only what the handshake answers or whether it fails, and acts on the outcome once
/// [DtlsTransport#handshake(DtlsRole,DtlsCertificateVerifier,java.time.Duration)] returned. In DTLS 1.2 the data
/// travels in the clear; in DTLS 1.3 a server's answer is encrypted, an offer is not.
///
/// An extension changes nothing in how this library protects records or derives keys: one that would (a connection
/// ID that changes the record header, a record size limit) negotiated with a peer that applies it makes the two
/// sides disagree after the handshake. The types this library processes itself, and the types that would require
/// handshake messages or a key schedule it does not implement (session resumption, early data, certificate status),
/// are refused by [DtlsConfig]: see [#isReserved(int)].
///
/// # Threading
///
/// The callbacks run on the thread that drives the handshake, with the transport's internal lock held: they must not
/// block and must not call the transport. A [DtlsException] a callback throws ends the handshake with its alert, or
/// with `handshake_failure` when it names none; any other exception ends it with `internal_error`. The arrays passed
/// in are the callback's to keep; the arrays returned are copied before they are sent.
///
/// @implSpec An implementation returns the same `type()` on every call and is safe to call from any thread, since
/// several transports may share one configuration.
///
/// @spec https://www.rfc-editor.org/rfc/rfc5246.html RFC 5246: The Transport Layer Security (TLS) Protocol Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc9146.html RFC 9146: Connection Identifier for DTLS 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc7301.html RFC 7301: Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension
/// @spec https://www.rfc-editor.org/rfc/rfc8833.html RFC 8833: Application-Layer Protocol Negotiation (ALPN) for WebRTC
public interface DtlsExtension {
    /// The most bytes an extension's data may hold, the bound of its 16-bit length.
    int MAX_DATA_LENGTH = 0xFFFF;

    /// {@return the extension type, the IANA `ExtensionType` code, 0 to 65535 and not [reserved][#isReserved(int)]}
    int type();

    /// {@return the data a client offers in its `ClientHello`, or `null` to offer nothing; empty data offers the
    /// extension with no content}
    ///
    /// Called once per handshake, before the first `ClientHello` is sent.
    ///
    /// @implSpec The default offers nothing, for an extension only a server answers.
    ///
    /// @param versions the versions the client offers, unmodifiable
    /// @throws DtlsException to abort the handshake before anything is sent
    default byte[] encodeClientHello(Set<DtlsVersion> versions) throws DtlsException {
        return null;
    }

    /// {@return the data a server answers with, or `null` to answer nothing}
    ///
    /// Called when the server is about to accept a `ClientHello`: once per handshake, or again for a later hello when
    /// it refused one. The answer goes in the `ServerHello` in DTLS 1.2 and in the `EncryptedExtensions` in DTLS 1.3.
    ///
    /// @implSpec The default answers nothing, so an offer is ignored, as RFC 8446 section 4.2 requires of an
    /// extension a server does not recognize.
    ///
    /// @param version the negotiated version
    /// @param offered the client's data, or `null` when the client did not offer the extension; a server must then
    ///                return `null`
    /// @throws DtlsException to refuse the handshake, for an offer the server cannot accept
    default byte[] negotiate(DtlsVersion version, byte[] offered) throws DtlsException {
        return null;
    }

    /// Takes the server's answer to an extension this client offered.
    ///
    /// Called when the DTLS 1.2 `ServerHello` or the DTLS 1.3 `EncryptedExtensions` arrives, in a handshake that
    /// offered the extension: once, or again for a later DTLS 1.2 `ServerHello` when it refused one.
    ///
    /// @implSpec The default accepts any answer, or none.
    ///
    /// @param version  the negotiated version
    /// @param answered the server's data, or `null` when it answered nothing
    /// @throws DtlsException to refuse the answer, which ends the handshake
    default void decodeServerResponse(DtlsVersion version, byte[] answered) throws DtlsException {
    }

    /// {@return whether an extension type is reserved: this library processes it itself, or it requires handshake
    /// messages or a key schedule this library does not implement}
    ///
    /// The reserved types are `status_request` (5), `supported_groups` (10), `ec_point_formats` (11),
    /// `signature_algorithms` (13), `use_srtp` (14), `status_request_v2` (17), `signed_certificate_timestamp` (18),
    /// `extended_master_secret` (23), `cached_info` (25), `session_ticket` (35), `pre_shared_key` (41),
    /// `early_data` (42), `supported_versions` (43), `cookie` (44), `psk_key_exchange_modes` (45),
    /// `post_handshake_auth` (49), `signature_algorithms_cert` (50), `key_share` (51) and `renegotiation_info`
    /// (65281). The cipher suites, groups and schemes are configured through [DtlsConfig] instead.
    ///
    /// @param type the extension type
    static boolean isReserved(int type) {
        return switch (type) {
            case 5, 10, 11, 13, 14, 17, 18, 23, 25, 35, 41, 42, 43, 44, 45, 49, 50, 51, 0xFF01 -> true;
            default -> false;
        };
    }
}
