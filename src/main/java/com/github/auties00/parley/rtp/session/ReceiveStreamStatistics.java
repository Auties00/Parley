package com.github.auties00.parley.rtp.session;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/// A snapshot of the counters of one receive stream, and of what the remote sender reported: the data of the
/// `inbound-rtp` and `remote-outbound-rtp` statistics.
///
/// @param ssrc                         the media SSRC, once known
/// @param rtxSsrc                      the RTX SSRC, once known
/// @param mid                          the MID, if any
/// @param rid                          the RID, if any
/// @param packetsReceived              the media packets received, duplicates and RTX retransmissions (restored to the
///                                     media SSRC) included, as webrtc-stats counts them
/// @param bytesReceived                the payload bytes of those packets, an RTX packet's as restored
/// @param headerBytesReceived          the header and padding bytes of those packets, an RTX packet's as restored
/// @param packetsLost                  the cumulative packets lost (expected minus received, RFC 3550 A.3)
/// @param fractionLost                 the fraction lost in the last reported interval, in units of `1/256`
/// @param jitter                       the interarrival jitter (RFC 3550 A.8)
/// @param packetsDuplicated            the packets received more than once and dropped
/// @param packetsDiscarded             the packets dropped as too old to place
/// @param retransmittedPacketsReceived the packets that arrived as retransmissions (RTX or plain) of packets the
///                                     stream NACKed, a subset of `packetsReceived`; an RTX copy the sender sent on
///                                     its own (a bandwidth probe) is not one
/// @param retransmittedBytesReceived   the payload bytes of those packets
/// @param fecPacketsReceived           the FEC packets received
/// @param fecBytesReceived             the payload bytes of those packets (the RED block of a ULPFEC packet)
/// @param fecPacketsDiscarded          the FEC packets among `fecPacketsReceived` whose payload no recovery used: every
///                                     packet they protect had arrived or been recovered, they arrived too late or
///                                     were malformed, or the packet they rebuilt was dropped; it never decreases
/// @param fecSsrc                      the SSRC FEC travels on when it has its own (FlexFEC, a custom scheme);
///                                     empty for ULPFEC, which shares the media SSRC
/// @param packetsRecovered             the media packets rebuilt from FEC or RED redundancy
/// @param nackCount                    the NACK messages sent
/// @param pliCount                     the PLI messages sent
/// @param firCount                     the FIR messages sent
/// @param lastPacketReceivedNanos      when the last packet arrived, in nanoseconds of the session's clock
/// @param remoteSender                 what the remote sender last reported, once it sent a sender report
/// @param roundTripTime                the round-trip time measured as a receiver (RFC 3611 `DLRR`), if any
/// @param totalRoundTripTime           the sum of every round-trip time measured as a receiver
/// @param roundTripTimeMeasurements    how many round-trip times were measured as a receiver
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc3611.html RFC 3611: RTP Control Protocol Extended Reports (RTCP XR)
public record ReceiveStreamStatistics(OptionalLong ssrc, OptionalLong rtxSsrc, Optional<String> mid,
                                      Optional<String> rid, long packetsReceived, long bytesReceived,
                                      long headerBytesReceived, long packetsLost, int fractionLost, Duration jitter,
                                      long packetsDuplicated, long packetsDiscarded,
                                      long retransmittedPacketsReceived, long retransmittedBytesReceived,
                                      long fecPacketsReceived, long fecBytesReceived,
                                      long fecPacketsDiscarded, OptionalLong fecSsrc,
                                      long packetsRecovered, long nackCount, long pliCount,
                                      long firCount, OptionalLong lastPacketReceivedNanos,
                                      Optional<RemoteSender> remoteSender, Optional<Duration> roundTripTime,
                                      Duration totalRoundTripTime, long roundTripTimeMeasurements) {
    /// Checks the fields are not `null`.
    public ReceiveStreamStatistics {
        Objects.requireNonNull(ssrc, "ssrc cannot be null");
        Objects.requireNonNull(rtxSsrc, "rtxSsrc cannot be null");
        Objects.requireNonNull(mid, "mid cannot be null");
        Objects.requireNonNull(rid, "rid cannot be null");
        Objects.requireNonNull(jitter, "jitter cannot be null");
        Objects.requireNonNull(fecSsrc, "fecSsrc cannot be null");
        Objects.requireNonNull(lastPacketReceivedNanos, "lastPacketReceivedNanos cannot be null");
        Objects.requireNonNull(remoteSender, "remoteSender cannot be null");
        Objects.requireNonNull(roundTripTime, "roundTripTime cannot be null");
        Objects.requireNonNull(totalRoundTripTime, "totalRoundTripTime cannot be null");
    }

    /// The remote sender's last sender report.
    ///
    /// @param packetsSent     the packets it reported sending, modulo `2^32`
    /// @param bytesSent       the payload bytes it reported sending, modulo `2^32`
    /// @param remoteTimestamp its wall clock at the report
    /// @param reportsReceived the sender reports received
    /// @param receivedNanos   when the last report arrived, in nanoseconds of the session's clock
    public record RemoteSender(long packetsSent, long bytesSent, Instant remoteTimestamp, long reportsReceived,
                               long receivedNanos) {
        /// Checks `remoteTimestamp` is not `null`.
        public RemoteSender {
            Objects.requireNonNull(remoteTimestamp, "remoteTimestamp cannot be null");
        }
    }
}
