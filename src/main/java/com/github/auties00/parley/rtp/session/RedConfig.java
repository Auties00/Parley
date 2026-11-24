package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizerConfig;

/// Redundant audio (RED) for a send stream: every packet repeats the previous `distance` frames, so a receiver
/// recovers isolated losses without a retransmission round trip.
///
/// A packet repeats an earlier frame only while its RED payload stays within `maxPayloadSize`, the newest frames
/// first, so large frames are sent without redundancy rather than in packets a path or a receiver cannot carry.
///
/// @param payloadType    the payload type negotiated for `red`, `0..127`
/// @param distance       how many earlier frames each packet repeats, `0..8`; `0` sends RED without redundancy
/// @param maxPayloadSize the largest RED payload that carries redundancy, at least
///                       {@value PacketizerConfig#MIN_PAYLOAD_SIZE} bytes
/// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
public record RedConfig(int payloadType, int distance, int maxPayloadSize) {
    /// Validates the ranges.
    ///
    /// @throws IllegalArgumentException if a field is out of range
    public RedConfig {
        SessionChecks.payloadType(payloadType, "payloadType");
        if (distance < 0 || distance > 8) {
            throw new IllegalArgumentException("distance must be in 0..8: " + distance);
        }
        if (maxPayloadSize < PacketizerConfig.MIN_PAYLOAD_SIZE) {
            throw new IllegalArgumentException("max payload size below " + PacketizerConfig.MIN_PAYLOAD_SIZE + ": "
                    + maxPayloadSize);
        }
    }

    /// Creates settings whose RED payloads stay within [PacketizerConfig#AUDIO_PAYLOAD_SIZE], the largest audio
    /// payload, which fits every path in a 1500-byte MTU with the RTP header, the header extensions and the SRTP tag.
    ///
    /// @param payloadType the payload type negotiated for `red`, `0..127`
    /// @param distance    how many earlier frames each packet repeats, `0..8`
    /// @throws IllegalArgumentException if a field is out of range
    public RedConfig(int payloadType, int distance) {
        this(payloadType, distance, PacketizerConfig.AUDIO_PAYLOAD_SIZE);
    }
}
