package com.github.auties00.parley.ice;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/// A snapshot of the counters of one candidate pair, the inputs of the webrtc-stats `candidate-pair` dictionary.
///
/// Packet and byte counts cover application data only (what [IceAgent#send(java.nio.ByteBuffer)] sent and what
/// reached the receiver), not STUN traffic. Times are [com.github.auties00.parley.net.MonotonicClock] readings.
///
/// @param pair                   the pair, its local candidate carrying the username fragment of the pair's generation
/// @param generation             the ICE generation of the agent the pair was formed in: `0` for the first, one more
///                               after each restart, so a pair of a later generation over the same candidates is told
///                               apart from an earlier one
/// @param state                  the checklist state
/// @param nominated              whether the pair is nominated
/// @param selected               whether the transport sends on the pair
/// @param packetsSent            the application packets sent on the pair; over a TCP pair, or a pair relayed over a
///                               TCP or TLS connection to the TURN server, those written to the connection, not those
///                               still queued
/// @param packetsReceived        the application packets received on the pair
/// @param bytesSent              the application bytes sent on the pair
/// @param bytesReceived          the application bytes received on the pair
/// @param packetsDiscardedOnSend the application packets the socket refused to send on the pair (a send that failed
///                               with an [java.io.IOException]), and over a TCP pair, or a pair relayed over a TCP or
///                               TLS connection, those the send queue dropped to make room for newer ones or
///                               discarded when the connection failed or closed; not counted in `packetsSent`
/// @param bytesDiscardedOnSend   the application bytes of those packets, not counted in `bytesSent`
/// @param currentRoundTripTime   the round-trip time of the last answered check, or an empty optional before one
/// @param totalRoundTripTime     the sum of the round-trip times of every answered check
/// @param requestsSent           the connectivity checks sent, consent checks included and retransmissions excluded
/// @param requestsReceived       the connectivity checks received
/// @param responsesSent          the responses sent to checks
/// @param responsesReceived      the responses received to checks, consent checks included
/// @param consentRequestsSent    the consent freshness checks sent, a subset of `requestsSent`
/// @param lastPacketSentNanos    when the last application packet was sent, or an empty optional before one
/// @param lastPacketReceivedNanos when the last application packet was received, or an empty optional before one
/// @param channelBindFailures    the TURN channel bindings that failed while a relayed pair was selected; the agent
///                               retries them, and until one succeeds the pair relays with Send and Data indications
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
public record IceCandidatePairStatistics(IceCandidatePair pair, long generation, IceCandidatePairState state,
                                         boolean nominated,
                                         boolean selected, long packetsSent, long packetsReceived, long bytesSent,
                                         long bytesReceived, long packetsDiscardedOnSend,
                                         long bytesDiscardedOnSend, Optional<Duration> currentRoundTripTime,
                                         Duration totalRoundTripTime, long requestsSent, long requestsReceived,
                                         long responsesSent, long responsesReceived, long consentRequestsSent,
                                         OptionalLong lastPacketSentNanos, OptionalLong lastPacketReceivedNanos,
                                         long channelBindFailures) {
    /// Creates a snapshot.
    ///
    /// @param pair                    the pair
    /// @param generation              the ICE generation
    /// @param state                   the checklist state
    /// @param nominated               whether the pair is nominated
    /// @param selected                whether the transport sends on the pair
    /// @param packetsSent             the application packets sent
    /// @param packetsReceived         the application packets received
    /// @param bytesSent               the application bytes sent
    /// @param bytesReceived           the application bytes received
    /// @param packetsDiscardedOnSend  the application packets the socket refused or a send queue dropped
    /// @param bytesDiscardedOnSend    the application bytes of those packets
    /// @param currentRoundTripTime    the last round-trip time
    /// @param totalRoundTripTime      the sum of the round-trip times
    /// @param requestsSent            the checks sent
    /// @param requestsReceived        the checks received
    /// @param responsesSent           the responses sent
    /// @param responsesReceived       the responses received
    /// @param consentRequestsSent     the consent checks sent
    /// @param lastPacketSentNanos     when the last packet was sent
    /// @param lastPacketReceivedNanos when the last packet was received
    /// @param channelBindFailures     the TURN channel bindings that failed
    /// @throws IllegalArgumentException if a counter or the generation is negative
    public IceCandidatePairStatistics {
        Objects.requireNonNull(pair, "pair cannot be null");
        Objects.requireNonNull(state, "state cannot be null");
        Objects.requireNonNull(currentRoundTripTime, "currentRoundTripTime cannot be null");
        Objects.requireNonNull(totalRoundTripTime, "totalRoundTripTime cannot be null");
        Objects.requireNonNull(lastPacketSentNanos, "lastPacketSentNanos cannot be null");
        Objects.requireNonNull(lastPacketReceivedNanos, "lastPacketReceivedNanos cannot be null");
        if (packetsSent < 0 || packetsReceived < 0 || bytesSent < 0 || bytesReceived < 0 || packetsDiscardedOnSend < 0
                || bytesDiscardedOnSend < 0 || requestsSent < 0 || requestsReceived < 0 || responsesSent < 0
                || responsesReceived < 0 || consentRequestsSent < 0 || channelBindFailures < 0 || generation < 0) {
            throw new IllegalArgumentException("negative counter");
        }
    }
}
