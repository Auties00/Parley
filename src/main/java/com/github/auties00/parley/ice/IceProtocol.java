package com.github.auties00.parley.ice;

import java.util.Locale;
import java.util.Optional;

/// The transport protocol of an ICE candidate, or of the connection to the TURN server of a relayed one.
///
/// A candidate itself is [#UDP] or [#TCP] (W3C `RTCIceProtocol`); [#TLS] appears only as the
/// [relay protocol][IceCandidate#relayProtocol()] of a candidate relayed through a `turns:` server (W3C
/// `RTCIceServerTransportProtocol`).
///
/// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
/// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
public enum IceProtocol {
    /// UDP.
    UDP,

    /// TCP, with RFC 4571 framing.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4571.html RFC 4571: Framing Real-time Transport Protocol (RTP) and RTP Control Protocol (RTCP) Packets over Connection-Oriented Transport
    TCP,

    /// TLS over TCP, only as the protocol to a TURN server.
    TLS;

    /// {@return the protocol token, `udp`, `tcp` or `tls`, which is also the W3C `RTCIceProtocol` or
    /// `RTCIceServerTransportProtocol` value}
    public String value() {
        return name().toLowerCase(Locale.ROOT);
    }

    /// {@return the protocol whose [#value()] is `value`, case-insensitively, or an empty optional when `value` is
    /// none of `udp`, `tcp` and `tls`}
    ///
    /// @param value the token
    public static Optional<IceProtocol> ofValue(String value) {
        return switch (value.toLowerCase(Locale.ROOT)) {
            case "udp" -> Optional.of(UDP);
            case "tcp" -> Optional.of(TCP);
            case "tls" -> Optional.of(TLS);
            default -> Optional.empty();
        };
    }
}
