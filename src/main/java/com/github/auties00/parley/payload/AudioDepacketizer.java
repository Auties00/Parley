package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.AudioFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.Predicate;

/// The depacketizer of the audio formats, one frame per payload.
///
/// The frame's metadata carries the contributing sources of the packet and, when the `ssrc-audio-level` extension
/// is negotiated, the level and voice activity flag of its one-byte value.
final class AudioDepacketizer implements Depacketizer {
    /// The test a payload must pass to be valid.
    private final Predicate<ByteBuffer> validity;

    /// The negotiated id of the audio level extension.
    private final OptionalInt audioLevelId;

    /// The codec of the format, which every frame names.
    private final Optional<Codec> codec;

    /// The header of every packet this depacketizer parses.
    private final RawPayload header;

    /// Creates a depacketizer.
    AudioDepacketizer(Codec codec, Predicate<ByteBuffer> validity, DepacketizerConfig config) {
        this.codec = Optional.of(codec);
        this.header = new RawPayload(codec);
        this.validity = validity;
        this.audioLevelId = config.audioLevelExtensionId();
    }

    @Override
    public ParsedPacket parse(RtpPacket packet) throws PayloadFormatException {
        if (!validity.test(packet.payload())) {
            throw new PayloadFormatException("malformed audio payload");
        }
        return new ParsedPacket(packet, true, true, true, true, 0, 0, Optional.empty(), header);
    }

    @Override
    public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
        Payloads.checkRun(packetsOfOneFrame);
        if (packetsOfOneFrame.size() != 1) {
            throw new PayloadFormatException("an audio frame is one packet, got " + packetsOfOneFrame.size());
        }
        var parsed = packetsOfOneFrame.getFirst();
        header.check(parsed);
        var packet = parsed.packet();
        var level = OptionalInt.empty();
        var voice = false;
        if (audioLevelId.isPresent()) {
            var b = packet.extensionByte(audioLevelId.getAsInt(), 0);
            if (b >= 0) {
                level = OptionalInt.of(b & 0x7F);
                voice = (b & 0x80) != 0;
            }
        }
        var metadata = new AudioFrameMetadata(level, voice, packet.csrcs());
        return new EncodedFrame(MediaKind.AUDIO, Payloads.copy(packet.payload()), packet.timestamp(), true,
                Optional.empty(), metadata, codec, VideoPresentation.none());
    }
}
