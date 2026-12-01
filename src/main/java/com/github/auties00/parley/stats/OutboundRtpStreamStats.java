package com.github.auties00.parley.stats;

import com.github.auties00.parley.media.MediaKind;

import java.time.Instant;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;

/// A sent RTP stream, `outbound-rtp`: one per encoding of a sender.
///
/// The frame counters, the frame size, the frame rate and the quality limitation members are defined for video only
/// and are empty for audio.
///
/// @param id                         the identifier of this object
/// @param timestamp                  when the object was measured
/// @param ssrc                       the synchronization source of the stream, an unsigned 32-bit number
/// @param kind                       the media kind
/// @param transportId                the id of the [TransportStats] the stream flows over
/// @param codecId                    the id of the [CodecStats] of the media codec in use, or an empty optional before the first packet and while a stream on hold last used a payload type the negotiation no longer has; audio wrapped in RED (RFC 2198) names the codec of the media it carries, not RED
/// @param mid                        the identification tag of the media section, or an empty optional
/// @param mediaSourceId              the id of the [MediaSourceStats] of the attached track, or an empty optional
/// @param remoteId                   the id of the matching [RemoteInboundRtpStreamStats], or an empty optional before the first receiver report
/// @param rid                        the RTP stream id of the encoding, or an empty optional
/// @param encodingIndex              the index of the encoding in the sender's parameters, or an empty optional for
///                                   audio
/// @param packetsSent                the RTP packets sent, retransmissions included
/// @param bytesSent                  the payload bytes sent, headers and padding excluded
/// @param headerBytesSent            the RTP header and padding bytes sent
/// @param retransmittedPacketsSent   the packets retransmitted
/// @param retransmittedBytesSent     the payload bytes retransmitted
/// @param rtxSsrc                    the synchronization source of the retransmission stream, or an empty optional
/// @param targetBitrate              the encoder's target, in bits per second, or an empty optional before the first
///                                   estimate: the encoding's share of the congestion controller's estimate less the
///                                   RTP headers and extensions, retransmissions and FEC its stream adds, the value
///                                   the track's encoder is told
/// @param totalPacketSendDelay       the total time packets waited in the pacer, in seconds
/// @param framesEncoded              the video frames the application wrote for the encoding while it was active, or an
///                                   empty optional for audio and for a forwarded track, which encodes nothing
/// @param keyFramesEncoded           the video key frames among them, or an empty optional for audio and for a
///                                   forwarded track
/// @param framesSent                 the video frames whose packets were all sent, or an empty optional for audio
/// @param frameWidth                 the width of the last frame in pixels, when the application stated it
/// @param frameHeight                the height of the last frame in pixels, when the application stated it
/// @param framesPerSecond            the frames sent in the last second, or an empty optional for audio
/// @param nackCount                  the NACK packets received
/// @param firCount                   the full intra requests received, or an empty optional for audio
/// @param pliCount                   the picture loss indications received, or an empty optional for audio
/// @param active                     whether the encoding is active, the `active` member of its parameters
/// @param scalabilityMode            the scalability mode of the encoding, such as `L1T3`, or an empty optional
/// @param qualityLimitationReason    the current quality limitation of a video encoding, or an empty optional for audio
/// @param qualityLimitationDurations the seconds a video encoding spent under each limitation reason, unmodifiable,
///                                   empty for audio
/// @param qualityLimitationResolutionChanges the times the size of the frames a video encoding sends changed while
///                                   its quality limitation reason was other than `NONE`, or an empty optional for
///                                   audio; the application sizes the frames, so a change it made for another reason
///                                   while the encoding was limited counts too
/// @param hugeFramesSent             the video frames sent whose size was more than 2.5 times the average frame
///                                   size, or an empty optional when not measured or for audio
/// @param totalEncodedBytesTarget    the sum over the encoded frames of the target frame size the encoder was given,
///                                   in bytes, or an empty optional when not measured or for audio
/// @param totalEncodeTime            the encoder time the application reported for the encoding, in seconds, or an
///                                   empty optional before its first report or for audio
/// @param qpSum                      the sum of the quantization parameters the encoder reported for the encoding, or
///                                   an empty optional before a report carried one or for audio
/// @param encoderImplementation      the encoder name the application set on the track, or an empty optional when
///                                   none is set or for audio
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
/// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
public record OutboundRtpStreamStats(String id, Instant timestamp, long ssrc, MediaKind kind, String transportId,
                                     Optional<String> codecId, Optional<String> mid, Optional<String> mediaSourceId,
                                     Optional<String> remoteId, Optional<String> rid, OptionalInt encodingIndex,
                                     long packetsSent, long bytesSent, long headerBytesSent,
                                     long retransmittedPacketsSent, long retransmittedBytesSent, OptionalLong rtxSsrc,
                                     OptionalLong targetBitrate, double totalPacketSendDelay,
                                     OptionalLong framesEncoded, OptionalLong keyFramesEncoded,
                                     OptionalLong framesSent, OptionalInt frameWidth, OptionalInt frameHeight,
                                     OptionalDouble framesPerSecond, long nackCount, OptionalLong firCount,
                                     OptionalLong pliCount,
                                     boolean active, Optional<String> scalabilityMode,
                                     Optional<QualityLimitationReason> qualityLimitationReason,
                                     Map<QualityLimitationReason, Double> qualityLimitationDurations,
                                     OptionalLong qualityLimitationResolutionChanges, OptionalLong hugeFramesSent, OptionalLong totalEncodedBytesTarget,
                                     OptionalDouble totalEncodeTime, OptionalLong qpSum,
                                     Optional<String> encoderImplementation)
        implements RtcStats {
    /// Creates the statistics object, copying the durations.
    public OutboundRtpStreamStats {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(timestamp, "timestamp cannot be null");
        Objects.requireNonNull(kind, "kind cannot be null");
        Objects.requireNonNull(transportId, "transportId cannot be null");
        Objects.requireNonNull(codecId, "codecId cannot be null");
        Objects.requireNonNull(mid, "mid cannot be null");
        Objects.requireNonNull(mediaSourceId, "mediaSourceId cannot be null");
        Objects.requireNonNull(remoteId, "remoteId cannot be null");
        Objects.requireNonNull(rid, "rid cannot be null");
        Objects.requireNonNull(encodingIndex, "encodingIndex cannot be null");
        Objects.requireNonNull(rtxSsrc, "rtxSsrc cannot be null");
        Objects.requireNonNull(targetBitrate, "targetBitrate cannot be null");
        Objects.requireNonNull(framesEncoded, "framesEncoded cannot be null");
        Objects.requireNonNull(keyFramesEncoded, "keyFramesEncoded cannot be null");
        Objects.requireNonNull(framesSent, "framesSent cannot be null");
        Objects.requireNonNull(frameWidth, "frameWidth cannot be null");
        Objects.requireNonNull(frameHeight, "frameHeight cannot be null");
        Objects.requireNonNull(framesPerSecond, "framesPerSecond cannot be null");
        Objects.requireNonNull(firCount, "firCount cannot be null");
        Objects.requireNonNull(pliCount, "pliCount cannot be null");
        Objects.requireNonNull(scalabilityMode, "scalabilityMode cannot be null");
        Objects.requireNonNull(qualityLimitationReason, "qualityLimitationReason cannot be null");
        qualityLimitationDurations = qualityLimitationDurations.isEmpty() ? Map.of()
                : java.util.Collections.unmodifiableMap(new EnumMap<>(qualityLimitationDurations));
        Objects.requireNonNull(qualityLimitationResolutionChanges, "qualityLimitationResolutionChanges cannot be null");
        Objects.requireNonNull(hugeFramesSent, "hugeFramesSent cannot be null");
        Objects.requireNonNull(totalEncodedBytesTarget, "totalEncodedBytesTarget cannot be null");
        Objects.requireNonNull(totalEncodeTime, "totalEncodeTime cannot be null");
        Objects.requireNonNull(qpSum, "qpSum cannot be null");
        Objects.requireNonNull(encoderImplementation, "encoderImplementation cannot be null");
    }

    /// {@return `OUTBOUND_RTP`}
    @Override
    public RtcStatsType type() {
        return RtcStatsType.OUTBOUND_RTP;
    }
}
