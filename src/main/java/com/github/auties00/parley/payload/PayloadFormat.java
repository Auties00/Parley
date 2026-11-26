package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;

import java.nio.ByteBuffer;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/// An RTP payload format: how the frames of one codec travel in RTP payloads.
///
/// A format is an immutable value bound to a [Codec]; it makes the stateful [Packetizer] of an outgoing stream and
/// the [Depacketizer] of an incoming one, and answers per-packet questions (is this a key frame, how much media does
/// it carry) without state. Parley implements payload formats only: it never encodes or decodes media.
///
/// {@snippet lang = java :
/// var format = PayloadFormat.of(Codec.vp8());
/// var packetizer = format.packetizer(PacketizerConfig.defaults());
/// sendStream.send(packetizer.packetize(frame), frame.rtpTimestamp(), OutgoingPacketScheduler.Priority.VIDEO);
/// }
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
public sealed interface PayloadFormat permits OpusFormat, AudioFormat, ComfortNoiseFormat, TelephoneEventFormat,
        Vp8Format, Vp9Format, H264Format, H265Format, Av1Format, GenericFormat {
    /// {@return the payload format of a codec}
    ///
    /// | Codec name (any case) | Format |
    /// |---|---|
    /// | `opus` | [OpusFormat] |
    /// | `CN` | [ComfortNoiseFormat] |
    /// | `telephone-event` | [TelephoneEventFormat] |
    /// | `VP8`, `VP9`, `H264`, `H265`, `AV1` | [Vp8Format], [Vp9Format], [H264Format], [H265Format], [Av1Format] |
    /// | any other audio codec (`PCMU`, `PCMA`, `G722`, ...) | [AudioFormat], one frame per packet |
    /// | any other video codec | [GenericFormat], opaque frames split across packets |
    ///
    /// @param codec the codec
    /// @throws IllegalArgumentException if the codec is a repair or redundancy format (`rtx`, `red`, `ulpfec`,
    ///                                  `flexfec`, `flexfec-03`), which carries other packets rather than frames, or
    ///                                  if it violates its format (Opus at a clock rate other than 48 kHz)
    static PayloadFormat of(Codec codec) {
        var name = codec.name().toLowerCase(Locale.ROOT);
        return switch (name) {
            case "rtx", "red", "ulpfec", "flexfec", "flexfec-03" ->
                    throw new IllegalArgumentException(codec.mimeType() + " is a repair format, not a media format");
            case "opus" -> new OpusFormat(codec);
            case "cn" -> new ComfortNoiseFormat(codec);
            case "telephone-event" -> new TelephoneEventFormat(codec);
            case "vp8" -> new Vp8Format(codec);
            case "vp9" -> new Vp9Format(codec);
            case "h264" -> new H264Format(codec);
            case "h265" -> new H265Format(codec);
            case "av1" -> new Av1Format(codec);
            default -> codec.kind() == MediaKind.AUDIO ? new AudioFormat(codec) : new GenericFormat(codec);
        };
    }

    /// {@return the codec the format carries}
    Codec codec();

    /// {@return the kind of media the format carries}
    default MediaKind kind() {
        return codec().kind();
    }

    /// {@return a new packetizer for one outgoing stream}
    ///
    /// @param config the packetizer settings
    Packetizer packetizer(PacketizerConfig config);

    /// {@return a new packetizer for one outgoing stream with the [defaults][PacketizerConfig#defaults(MediaKind)] of
    /// the format's kind}
    default Packetizer packetizer() {
        return packetizer(PacketizerConfig.defaults(kind()));
    }

    /// {@return a new depacketizer for one incoming stream that reads no header extension}
    default Depacketizer depacketizer() {
        return depacketizer(DepacketizerConfig.none());
    }

    /// {@return a new depacketizer for one incoming stream}
    ///
    /// @param config the header extensions the depacketizer reads
    Depacketizer depacketizer(DepacketizerConfig config);

    /// {@return a new deinterleaver for one incoming stream whose packets interleave the units of several frames, or
    /// an empty optional when the format's frames are runs of packets, which the [Depacketizer] assembles}
    ///
    /// Only [H265Format] with decoding order numbers across access units (`sprop-max-don-diff` and
    /// `sprop-depack-buf-nalus` above zero) has one; a jitter buffer then cuts frames with it rather than by
    /// timestamp and marker bit.
    ///
    /// @param config the header extensions the depacketizer reads
    default Optional<Deinterleaver> deinterleaver(DepacketizerConfig config) {
        Objects.requireNonNull(config, "config cannot be null");
        return Optional.empty();
    }

    /// Tests whether one RTP payload belongs to a key frame, from that payload alone.
    ///
    /// Every audio payload is a key frame. A video payload is one when it shows the start of an intra frame (the
    /// first packet of a VP8 key frame, a packet with an H.264 IDR slice or an AV1 sequence header); packets after
    /// the first of a VP8 key frame tell nothing and return `false`.
    ///
    /// @param payload the payload, from position to limit; neither its position nor its content changes
    /// @return whether the payload belongs to a key frame; `false` for a malformed payload
    boolean isKeyFrame(ByteBuffer payload);

    /// Tests whether one RTP payload is the first packet of a key frame, the packet a decoder can start on, from that
    /// payload alone.
    ///
    /// Every audio payload starts a key frame. Unlike [#isKeyFrame(ByteBuffer)], a later packet of a key frame does
    /// not: an H.264 or H.265 key frame starts at the packet with its parameter sets, or at the first fragment of the
    /// first slice of its intra picture, never at a later fragment or slice of that picture, and an aggregation packet
    /// that carries parameter sets together with the slice of a predicted picture starts none. A packet that carries
    /// only a sequence parameter set starts one, since the picture that follows it is in another packet.
    ///
    /// @implSpec The default implementation returns [#isKeyFrame(ByteBuffer)], for formats that report only the
    /// first packet of a key frame there.
    /// @param payload the payload, from position to limit; neither its position nor its content changes
    /// @return whether the payload is the first packet of a key frame; `false` for a malformed payload
    default boolean startsKeyFrame(ByteBuffer payload) {
        return isKeyFrame(payload);
    }

    /// {@return the span of media one payload carries, in units of the codec's clock rate (the RTP timestamp step to
    /// the next payload), or an empty optional when the format does not tell (video, unknown codecs)}
    ///
    /// @param payload the payload, from position to limit; neither its position nor its content changes
    OptionalInt timestampDuration(ByteBuffer payload);
}
