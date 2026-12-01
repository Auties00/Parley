package com.github.auties00.parley.stats;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.ice.IceTransportState;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/// An ICE and DTLS transport, `transport`: one per BUNDLE group or unbundled media section.
///
/// Its states and DTLS role are the enumerations the transports themselves report ([IceTransportState],
/// [DtlsState], [DtlsRole]), so a statistic compares directly with a live transport's state; only the ICE role has a
/// type of its own, as the W3C `RTCIceRole` adds `unknown`.
///
/// @param id                           the identifier of this object
/// @param timestamp                    when the object was measured
/// @param packetsSent                  the packets sent over the transport
/// @param packetsReceived              the packets received over the transport
/// @param bytesSent                    the payload bytes sent, without IP, UDP or TURN overhead
/// @param bytesReceived                the payload bytes received, without IP, UDP or TURN overhead
/// @param iceRole                      the ICE role
/// @param iceLocalUsernameFragment     the local ICE username fragment in use, or an empty optional
/// @param iceState                     the ICE transport state
/// @param dtlsState                    the DTLS transport state
/// @param selectedCandidatePairId      the id of the selected [IceCandidatePairStats], or an empty optional before one is selected
/// @param selectedCandidatePairChanges how many times the selected pair changed
/// @param localCertificateId           the id of the local [CertificateStats], or an empty optional
/// @param remoteCertificateId          the id of the remote [CertificateStats], or an empty optional before the handshake
/// @param tlsVersion                   the negotiated DTLS version as the hex of its two wire bytes (`FEFD` for 1.2, `FEFC` for 1.3), or an empty optional
/// @param dtlsCipher                   the IANA name of the negotiated cipher suite, or an empty optional
/// @param dtlsRole                     the DTLS role, or an empty optional before it is known
/// @param srtpCipher                   the IANA name of the negotiated SRTP protection profile, such as
///                                     `SRTP_AES128_CM_HMAC_SHA1_80`, or an empty optional
/// @param ccfbMessagesSent             the RFC 8888 congestion control feedback messages sent on the transport, or
///                                     an empty optional when that feedback is not negotiated on it
/// @param ccfbMessagesReceived         the RFC 8888 congestion control feedback messages received on the transport,
///                                     or an empty optional when that feedback is not negotiated on it
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
public record TransportStats(String id, Instant timestamp, long packetsSent, long packetsReceived, long bytesSent,
                             long bytesReceived, IceRole iceRole, Optional<String> iceLocalUsernameFragment,
                             IceTransportState iceState, DtlsState dtlsState, Optional<String> selectedCandidatePairId,
                             long selectedCandidatePairChanges, Optional<String> localCertificateId,
                             Optional<String> remoteCertificateId, Optional<String> tlsVersion,
                             Optional<String> dtlsCipher, Optional<DtlsRole> dtlsRole,
                             Optional<String> srtpCipher, OptionalLong ccfbMessagesSent,
                             OptionalLong ccfbMessagesReceived) implements RtcStats {
    /// The ICE role of a transport, the W3C `RTCIceRole`.
    public enum IceRole {
        /// `unknown`: Not yet decided.
        UNKNOWN("unknown"),
        /// `controlling`: The controlling agent.
        CONTROLLING("controlling"),
        /// `controlled`: The controlled agent.
        CONTROLLED("controlled");

        /// The W3C enumeration value.
        private final String value;

        IceRole(String value) {
            this.value = value;
        }

        /// {@return the W3C enumeration value}
        public String value() {
            return value;
        }

        /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
        ///
        /// @param value the W3C enumeration value, as JavaScript writes it
        public static Optional<IceRole> ofValue(String value) {
            Objects.requireNonNull(value, "value cannot be null");
            for (var constant : values()) {
                if (constant.value().equals(value)) {
                    return Optional.of(constant);
                }
            }
            return Optional.empty();
        }
    }

    /// Creates the statistics object.
    public TransportStats {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(timestamp, "timestamp cannot be null");
        Objects.requireNonNull(iceRole, "iceRole cannot be null");
        Objects.requireNonNull(iceLocalUsernameFragment, "iceLocalUsernameFragment cannot be null");
        Objects.requireNonNull(iceState, "iceState cannot be null");
        Objects.requireNonNull(dtlsState, "dtlsState cannot be null");
        Objects.requireNonNull(selectedCandidatePairId, "selectedCandidatePairId cannot be null");
        Objects.requireNonNull(localCertificateId, "localCertificateId cannot be null");
        Objects.requireNonNull(remoteCertificateId, "remoteCertificateId cannot be null");
        Objects.requireNonNull(tlsVersion, "tlsVersion cannot be null");
        Objects.requireNonNull(dtlsCipher, "dtlsCipher cannot be null");
        Objects.requireNonNull(dtlsRole, "dtlsRole cannot be null");
        Objects.requireNonNull(srtpCipher, "srtpCipher cannot be null");
        Objects.requireNonNull(ccfbMessagesSent, "ccfbMessagesSent cannot be null");
        Objects.requireNonNull(ccfbMessagesReceived, "ccfbMessagesReceived cannot be null");
    }

    /// {@return `TRANSPORT`}
    @Override
    public RtcStatsType type() {
        return RtcStatsType.TRANSPORT;
    }
}
