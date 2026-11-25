package com.github.auties00.parley.jitter;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;

/// A snapshot of a [VideoFrameAssembler]'s counters, in the vocabulary of the W3C `RTCInboundRtpStreamStats` where
/// one applies.
///
/// @param packetsReceived           the packets inserted, duplicates included
/// @param packetsDiscarded          the packets dropped: duplicate, malformed, too old, or beyond the packet limit
/// @param packetsRecovered          the packets that arrived after the assembler had asked for them
/// @param packetsLost               the packets the assembler gave up waiting for
/// @param nackCount                 the NACK requests sent, one per packet per request
/// @param keyFrameRequests          the key frame requests sent
/// @param framesReceived            the complete frames assembled
/// @param framesDropped             the complete frames dropped: undecodable, malformed, older than a released
///                                  one, or beyond the frame limit, released frames waiting for their hand-out time
///                                  included
/// @param keyFramesReleased         the key frames released
/// @param jitterBufferDelay         the sum, over frames handed out, of the time from their first packet's arrival to
///                                  the time they are handed out, including the hold that a jitter buffer target
///                                  ([VideoFrameAssembler#setJitterBufferTarget(Duration)]), a playout-delay minimum
///                                  or a [SyncGroup] imposes
/// @param jitterBufferTargetDelay   the sum, over frames handed out, of the delay the assembler aimed at for each: the
///                                  larger of the time it took to complete plus the [SyncGroup]'s lip-sync delay,
///                                  and the minimum the jitter buffer target or the playout-delay extension set; so
///                                  this less `jitterBufferMinimumDelay` is the delay those mechanisms added
/// @param jitterBufferMinimumDelay  the sum, over frames handed out, of the delay the network alone required of each:
///                                  the time from its first packet's arrival until it was complete and decodable
/// @param jitterBufferEmittedCount  the frames handed out
/// @param freezeCount               the freezes: gaps between two frames handed out at least three times the
///                                  average of the last 30 gaps, or that average plus 150 ms, whichever is larger,
///                                  and shorter than a pause
/// @param totalFreezesDuration      the total length of the freezes
/// @param frameWidth                the width of the last released frame whose metadata carries its size
/// @param frameHeight               the height of that frame
/// @param framesPerSecond           the frames handed out in the last second, or an empty optional before the first
/// @param estimatedPlayoutTimestamp the capture time, on the sender's clock, of the video showing now: that of the
///                                  last frame handed out advanced by the time since, or an empty optional before a
///                                  frame with a known capture time
/// @param synchronizationDelay      the extra delay the assembler's [SyncGroup] currently adds, zero without one
/// @param framesAssembledFromMultiplePackets the frames assembled from more than one packet; frames an interleaved
///                                  H.265 stream's deinterleaver cuts are not counted, their packets being shared
/// @param totalAssemblyTime         the sum, over those frames, of the time from the arrival of their first packet
///                                  to the arrival of their last
/// @param totalInterFrameDelay      the sum of the gaps between two consecutive frames handed out
/// @param totalSquaredInterFrameDelay the sum of the squares of those gaps, in seconds squared, from which with
///                                  `totalInterFrameDelay` and `jitterBufferEmittedCount` the variance of the gaps
///                                  follows
/// @param pauseCount                the pauses: gaps between two frames handed out of five seconds or more
/// @param totalPausesDuration       the total length of the pauses
/// @spec https://www.w3.org/TR/webrtc-stats/#inboundrtpstats-dict* W3C Identifiers for WebRTC's Statistics API: RTCInboundRtpStreamStats
public record VideoAssemblerStatistics(long packetsReceived, long packetsDiscarded, long packetsRecovered,
                                       long packetsLost, long nackCount, long keyFrameRequests, long framesReceived,
                                       long framesDropped, long keyFramesReleased, Duration jitterBufferDelay,
                                       Duration jitterBufferTargetDelay, Duration jitterBufferMinimumDelay,
                                       long jitterBufferEmittedCount, long freezeCount,
                                       Duration totalFreezesDuration, OptionalInt frameWidth,
                                       OptionalInt frameHeight, OptionalDouble framesPerSecond,
                                       Optional<Instant> estimatedPlayoutTimestamp, Duration synchronizationDelay,
                                       long framesAssembledFromMultiplePackets, Duration totalAssemblyTime,
                                       Duration totalInterFrameDelay, double totalSquaredInterFrameDelay,
                                       long pauseCount, Duration totalPausesDuration) {
    /// Creates the snapshot.
    public VideoAssemblerStatistics {
        Objects.requireNonNull(jitterBufferDelay, "jitterBufferDelay cannot be null");
        Objects.requireNonNull(jitterBufferTargetDelay, "jitterBufferTargetDelay cannot be null");
        Objects.requireNonNull(jitterBufferMinimumDelay, "jitterBufferMinimumDelay cannot be null");
        Objects.requireNonNull(totalFreezesDuration, "totalFreezesDuration cannot be null");
        Objects.requireNonNull(frameWidth, "frameWidth cannot be null");
        Objects.requireNonNull(frameHeight, "frameHeight cannot be null");
        Objects.requireNonNull(framesPerSecond, "framesPerSecond cannot be null");
        Objects.requireNonNull(estimatedPlayoutTimestamp, "estimatedPlayoutTimestamp cannot be null");
        Objects.requireNonNull(synchronizationDelay, "synchronizationDelay cannot be null");
        Objects.requireNonNull(totalAssemblyTime, "totalAssemblyTime cannot be null");
        Objects.requireNonNull(totalInterFrameDelay, "totalInterFrameDelay cannot be null");
        Objects.requireNonNull(totalPausesDuration, "totalPausesDuration cannot be null");
    }
}
