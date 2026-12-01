package com.github.auties00.parley.stats;

import com.github.auties00.parley.media.MediaKind;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalLong;

/// The remote view of a sent RTP stream, `remote-inbound-rtp`, from the receiver reports of the peer.
///
/// @param id                        the identifier of this object
/// @param timestamp                 when the RTCP report it reflects arrived, not when it was read
/// @param ssrc                      the synchronization source of the stream, an unsigned 32-bit number
/// @param kind                      the media kind
/// @param transportId               the id of the [TransportStats] the stream flows over
/// @param codecId                   the id of the [CodecStats] of the codec in use, or an empty optional before the first packet
///                                  and while the matching [OutboundRtpStreamStats] names none
/// @param localId                   the id of the matching [OutboundRtpStreamStats]
/// @param packetsReceived           the packets the peer received, as the sender estimates it from the last receiver
///                                  report: the extended highest sequence number received minus the cumulative
///                                  packets lost, minus the first sequence number sent, plus one; `0` before a
///                                  report
/// @param packetsLost               the cumulative packets lost the peer reported
/// @param jitter                    the interarrival jitter the peer reported, in seconds
/// @param fractionLost              the fraction of packets lost since the previous report, `0` to `1`
/// @param roundTripTime             the last round-trip time, in seconds, or an empty optional before the first measurement
/// @param totalRoundTripTime        the sum of the round-trip times measured, in seconds
/// @param roundTripTimeMeasurements the round-trip times measured
/// @param packetsReportedAsLost     the packets the peer's RFC 8888 feedback reported not received, each once, or an
///                                  empty optional when that feedback was not negotiated
/// @param packetsReportedAsLostButRecovered the packets among `packetsReportedAsLost` a later feedback of the peer
///                                  reported received, or an empty optional as for `packetsReportedAsLost`
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
public record RemoteInboundRtpStreamStats(String id, Instant timestamp, long ssrc, MediaKind kind, String transportId,
                                          Optional<String> codecId, String localId, long packetsReceived,
                                          long packetsLost, double jitter, double fractionLost,
                                          OptionalDouble roundTripTime, double totalRoundTripTime,
                                          long roundTripTimeMeasurements, OptionalLong packetsReportedAsLost,
                                          OptionalLong packetsReportedAsLostButRecovered) implements RtcStats {
    /// Creates the statistics object.
    public RemoteInboundRtpStreamStats {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(timestamp, "timestamp cannot be null");
        Objects.requireNonNull(kind, "kind cannot be null");
        Objects.requireNonNull(transportId, "transportId cannot be null");
        Objects.requireNonNull(codecId, "codecId cannot be null");
        Objects.requireNonNull(localId, "localId cannot be null");
        Objects.requireNonNull(roundTripTime, "roundTripTime cannot be null");
        Objects.requireNonNull(packetsReportedAsLost, "packetsReportedAsLost cannot be null");
        Objects.requireNonNull(packetsReportedAsLostButRecovered, "packetsReportedAsLostButRecovered cannot be null");
    }

    /// {@return `REMOTE_INBOUND_RTP`}
    @Override
    public RtcStatsType type() {
        return RtcStatsType.REMOTE_INBOUND_RTP;
    }
}
