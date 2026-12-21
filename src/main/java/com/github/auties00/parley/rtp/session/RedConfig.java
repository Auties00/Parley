package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizerConfig;

import java.util.Objects;

/// Redundant audio (RED) for a send stream: every packet repeats up to `distance` earlier frames, so a receiver
/// recovers isolated losses without a retransmission round trip.
///
/// The selector the stream creates from `selectorFactory` picks which of the remembered frames a packet repeats,
/// newest first; the default one, [RedundancySelector#NEWEST_FIRST], repeats all of them. Each stream creates a
/// selector of its own, so one configuration serves several streams without mixing their reception reports. A packet
/// repeats an earlier frame only while its RED payload stays within `maxPayloadSize`, so large frames are sent without
/// redundancy rather than in packets a path or a receiver cannot carry.
///
/// @param payloadType     the payload type negotiated for `red`, `0..127`
/// @param distance        how many earlier frames the stream remembers for its packets to repeat, `0..8`; `0` sends
///                        RED without redundancy
/// @param maxPayloadSize  the largest RED payload that carries redundancy, at least
///                        {@value PacketizerConfig#MIN_PAYLOAD_SIZE} bytes
/// @param selectorFactory creates the selector of each stream, which picks the remembered frames each packet repeats
///                        and when it stops
/// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
public record RedConfig(int payloadType, int distance, int maxPayloadSize,
                        RedundancySelector.Factory selectorFactory) {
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
        Objects.requireNonNull(selectorFactory, "selectorFactory cannot be null");
    }

    /// Creates settings that repeat every remembered frame that fits.
    ///
    /// @param payloadType    the payload type negotiated for `red`, `0..127`
    /// @param distance       how many earlier frames each packet repeats, `0..8`
    /// @param maxPayloadSize the largest RED payload that carries redundancy, at least
    ///                       {@value PacketizerConfig#MIN_PAYLOAD_SIZE} bytes
    /// @throws IllegalArgumentException if a field is out of range
    public RedConfig(int payloadType, int distance, int maxPayloadSize) {
        this(payloadType, distance, maxPayloadSize, RedundancySelector.Factory.NEWEST_FIRST);
    }

    /// Creates settings that repeat every remembered frame that fits, with RED payloads within
    /// [PacketizerConfig#AUDIO_PAYLOAD_SIZE], the largest audio payload, which fits every path in a 1500-byte MTU with
    /// the RTP header, the header extensions and the SRTP tag.
    ///
    /// @param payloadType the payload type negotiated for `red`, `0..127`
    /// @param distance    how many earlier frames each packet repeats, `0..8`
    /// @throws IllegalArgumentException if a field is out of range
    public RedConfig(int payloadType, int distance) {
        this(payloadType, distance, PacketizerConfig.AUDIO_PAYLOAD_SIZE);
    }

    /// {@return a copy whose streams repeat the frames the selectors `selectorFactory` creates pick}
    ///
    /// @param selectorFactory creates the selector of each stream
    public RedConfig withSelectorFactory(RedundancySelector.Factory selectorFactory) {
        return new RedConfig(payloadType, distance, maxPayloadSize, selectorFactory);
    }
}
