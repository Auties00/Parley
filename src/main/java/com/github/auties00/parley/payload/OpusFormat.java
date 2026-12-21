package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;

import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.OptionalInt;

/// The Opus payload format of RFC 7587: one Opus packet per RTP payload, at a 48 kHz RTP clock whatever the audio
/// bandwidth.
///
/// The format reads only the table-of-contents byte of a packet, to tell its duration and validity; it never decodes
/// audio. With a [profile][OpusRtpProfile] other than [OpusRtpProfile#RFC_7587], an interoperability mode outside
/// RFC 7587 for a peer that runs Opus on another RTP clock, the durations are scaled to the profile's clock.
///
/// @param codec   the Opus codec: `audio/opus` at the profile's clock rate and channel count, at 48 kHz with two
///                channels under RFC 7587
/// @param profile the RTP clock and channel count the stream runs at
/// @spec https://www.rfc-editor.org/rfc/rfc7587.html RFC 7587: RTP Payload Format for the Opus Speech and Audio Codec
/// @spec https://www.rfc-editor.org/rfc/rfc6716.html RFC 6716: Definition of the Opus Audio Codec
public record OpusFormat(Codec codec, OpusRtpProfile profile) implements PayloadFormat {
    /// The duration of one Opus frame of each configuration of the TOC byte, in 48 kHz samples.
    private static final int[] FRAME_SAMPLES = {
            480, 960, 1920, 2880, 480, 960, 1920, 2880, 480, 960, 1920, 2880,
            480, 960, 480, 960,
            120, 240, 480, 960, 120, 240, 480, 960, 120, 240, 480, 960, 120, 240, 480, 960
    };

    /// The longest Opus packet, 120 ms, in 48 kHz samples.
    private static final int MAX_PACKET_SAMPLES = 5760;

    /// Creates the format.
    ///
    /// @param codec   the codec
    /// @param profile the profile
    /// @throws IllegalArgumentException if the codec is not Opus at the profile's clock rate with its channel count
    public OpusFormat {
        Objects.requireNonNull(codec, "codec cannot be null");
        Objects.requireNonNull(profile, "profile cannot be null");
        if (!codec.name().equalsIgnoreCase("opus") || codec.clockRate() != profile.clockRate()
                || codec.channelCount() != profile.channels()) {
            throw new IllegalArgumentException("not opus/" + profile.clockRate() + "/" + profile.channels() + ": "
                    + codec);
        }
    }

    /// Creates the format of RFC 7587.
    ///
    /// @param codec the codec
    /// @throws IllegalArgumentException if the codec is not Opus at 48 kHz with two channels, the only form RFC 7587
    ///                                  allows in SDP
    public OpusFormat(Codec codec) {
        this(codec, OpusRtpProfile.RFC_7587);
    }

    /// {@return the format of [Codec#opus()]}
    public static OpusFormat defaults() {
        return new OpusFormat(Codec.opus());
    }

    /// {@return the format of an Opus codec on an RTP clock and channel count of its own}
    ///
    /// @param codec   the codec, `audio/opus` at the profile's clock rate and channel count
    /// @param profile the profile, [OpusRtpProfile#RFC_7587] for the format of RFC 7587
    /// @throws IllegalArgumentException if the codec is not Opus at the profile's clock rate with its channel count
    public static OpusFormat of(Codec codec, OpusRtpProfile profile) {
        return new OpusFormat(codec, profile);
    }

    /// {@return the Opus parameters of the codec's format parameters}
    public OpusParameters parameters() {
        return OpusParameters.parse(codec.formatParameters());
    }

    @Override
    public Packetizer packetizer(PacketizerConfig config) {
        return new AudioPacketizer(this, Objects.requireNonNull(config, "config cannot be null"));
    }

    @Override
    public Depacketizer depacketizer(DepacketizerConfig config) {
        return new AudioDepacketizer(codec, payload -> samples(payload) > 0,
                Objects.requireNonNull(config, "config cannot be null"));
    }

    /// {@return `true`: every Opus packet decodes on its own}
    ///
    /// @param payload the payload
    @Override
    public boolean isKeyFrame(ByteBuffer payload) {
        Objects.requireNonNull(payload, "payload cannot be null");
        return true;
    }

    /// {@return the duration of the Opus packet from its TOC byte and frame count, in ticks of the profile's clock
    /// (48 kHz samples under RFC 7587), or an empty optional for a malformed packet}
    ///
    /// @param payload the payload
    @Override
    public OptionalInt timestampDuration(ByteBuffer payload) {
        var samples = samples(payload);
        return samples > 0 ? OptionalInt.of(profile.ticks(samples)) : OptionalInt.empty();
    }

    /// {@return whether the payload is a discontinuous-transmission packet, as [#isDtx(ByteBuffer)] tells}
    ///
    /// @param buffer the buffer holding the payload
    /// @param offset the absolute index of the payload's first byte
    /// @param length the payload length in bytes
    @Override
    public boolean isSilence(ByteBuffer buffer, int offset, int length) {
        Objects.checkFromIndexSize(offset, length, buffer.limit());
        return length > 0 && length <= 2;
    }

    /// Tests whether an Opus packet is a discontinuous-transmission packet, which the encoder sends instead of audio
    /// during silence: one or two bytes, a TOC byte and at most one byte of comfort noise.
    ///
    /// @param payload the payload, from position to limit
    /// @return whether the payload is a DTX packet
    public static boolean isDtx(ByteBuffer payload) {
        return payload.hasRemaining() && payload.remaining() <= 2;
    }

    /// {@return the duration of an Opus packet in 48 kHz samples, or `-1` when the TOC is malformed or the packet
    /// exceeds 120 ms}
    static int samples(ByteBuffer payload) {
        if (!payload.hasRemaining()) {
            return -1;
        }
        var toc = payload.get(payload.position()) & 0xFF;
        var frameSamples = FRAME_SAMPLES[toc >>> 3];
        var frames = switch (toc & 0x03) {
            case 0 -> 1;
            case 1, 2 -> 2;
            default -> payload.remaining() < 2 ? -1 : payload.get(payload.position() + 1) & 0x3F;
        };
        if (frames <= 0) {
            return -1;
        }
        var total = frameSamples * frames;
        return total > MAX_PACKET_SAMPLES ? -1 : total;
    }
}
