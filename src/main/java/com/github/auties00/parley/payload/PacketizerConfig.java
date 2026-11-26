package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.MediaKind;

/// The settings of a [Packetizer].
///
/// @param maxPayloadSize       the largest RTP payload the packetizer may produce, in bytes, at least
///                             {@value #MIN_PAYLOAD_SIZE}: the path MTU minus the IP, UDP, RTP header, header
///                             extension and SRTP overhead
/// @param dependencyDescriptor whether the session negotiated the AV1 dependency descriptor header extension, which
///                             the AV1 packetizer then writes on every packet ([PacketizedPayload#extensions()])
/// @spec https://aomediacodec.github.io/av1-rtp-spec/ RTP Payload Format For AV1 (v1.0.0)
public record PacketizerConfig(int maxPayloadSize, boolean dependencyDescriptor) {
    /// The smallest accepted payload size, room for the largest payload descriptor plus some media.
    public static final int MIN_PAYLOAD_SIZE = 64;

    /// The payload size of [#defaults()]: what remains of a 1280-byte IPv6 minimum MTU after the IPv6 and UDP
    /// headers, an RTP header with a few header extensions and an SRTP tag, rounded down.
    public static final int DEFAULT_PAYLOAD_SIZE = 1100;

    /// The payload size of [#defaults(MediaKind)] for audio, the largest audio frame a sender carries.
    ///
    /// An audio frame cannot be split across RTP packets, so the audio packetizers refuse a larger one instead of
    /// fragmenting it. The largest Opus packet of one frame is 1276 bytes (a TOC byte and a 1275-byte frame), which
    /// a 20 ms frame at 510 kbit/s produces; every single-frame packet fits. A packet of several frames (40 to 120 ms)
    /// fits only while its bitrate times its duration stays within this size: 60 ms up to about 173 kbit/s, 120 ms up
    /// to about 86 kbit/s, and a larger one (120 ms at 96 kbit/s is 1440 bytes) is refused. This size still fits
    /// every path a connection uses in a 1500-byte MTU: the smallest, an IPv6 TURN relay over TCP, carries 1436
    /// bytes, which leaves room for the RTP header, the header extensions and the SRTP tag.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc6716.html RFC 6716: Definition of the Opus Audio Codec
    /// @spec https://www.rfc-editor.org/rfc/rfc7587.html RFC 7587: RTP Payload Format for the Opus Speech and Audio Codec
    public static final int AUDIO_PAYLOAD_SIZE = 1300;

    /// Creates settings.
    ///
    /// @param maxPayloadSize       the largest payload
    /// @param dependencyDescriptor whether to write the dependency descriptor
    /// @throws IllegalArgumentException if `maxPayloadSize` is below {@value #MIN_PAYLOAD_SIZE}
    public PacketizerConfig {
        if (maxPayloadSize < MIN_PAYLOAD_SIZE) {
            throw new IllegalArgumentException("max payload size below " + MIN_PAYLOAD_SIZE + ": " + maxPayloadSize);
        }
    }

    /// {@return settings with a payload size of {@value #DEFAULT_PAYLOAD_SIZE} bytes, without the dependency
    /// descriptor, the video defaults}
    ///
    /// An audio packetizer built with them refuses frames larger than {@value #DEFAULT_PAYLOAD_SIZE} bytes;
    /// [#defaults(MediaKind)] gives each kind its own size.
    public static PacketizerConfig defaults() {
        return new PacketizerConfig(DEFAULT_PAYLOAD_SIZE, false);
    }

    /// {@return the default settings of a payload format of `kind`, without the dependency descriptor: a payload
    /// size of {@value #AUDIO_PAYLOAD_SIZE} bytes for audio, whose formats never split a frame, and of
    /// {@value #DEFAULT_PAYLOAD_SIZE} bytes for video}
    ///
    /// @param kind the kind of media the format carries
    public static PacketizerConfig defaults(MediaKind kind) {
        return new PacketizerConfig(switch (kind) {
            case AUDIO -> AUDIO_PAYLOAD_SIZE;
            case VIDEO -> DEFAULT_PAYLOAD_SIZE;
        }, false);
    }

    /// {@return a copy with another largest payload}
    ///
    /// @param size the largest payload, at least {@value #MIN_PAYLOAD_SIZE} bytes
    /// @throws IllegalArgumentException if `size` is below {@value #MIN_PAYLOAD_SIZE}
    public PacketizerConfig withMaxPayloadSize(int size) {
        return new PacketizerConfig(size, dependencyDescriptor);
    }

    /// {@return a copy that writes the dependency descriptor or not}
    ///
    /// @param enabled whether the session negotiated the extension
    public PacketizerConfig withDependencyDescriptor(boolean enabled) {
        return new PacketizerConfig(maxPayloadSize, enabled);
    }
}
