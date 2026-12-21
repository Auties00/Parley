package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.CustomFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.AudioDepacketizer;
import com.github.auties00.parley.payload.AudioPacketizer;
import com.github.auties00.parley.payload.CustomPayloadFormat;
import com.github.auties00.parley.payload.CustomPayloadHeader;
import com.github.auties00.parley.payload.Depacketizer;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.FrameDepacketizer;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.ParsedPacket;
import com.github.auties00.parley.payload.PayloadFormatException;
import com.github.auties00.parley.payload.VideoDepacketizer;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

/// Application-defined payload formats and transforms the extension tests drive through [RtpSession]: a speech codec
/// at 16 kHz with a one-byte comfort frame, a chunked video format with a one-byte payload header, and a sealing
/// transform with a header in the headroom and a checksum in the tailroom.
final class CustomFormats {
    private CustomFormats() {
    }

    /// The media type of [SpeechFormat].
    static final String SPEECH = "audio/x-speech";

    /// The media type of [ChunkFormat].
    static final String CHUNK = "video/x-chunk";

    /// A speech codec at 16 kHz: every payload lasts 20 ms (320 ticks), and a one-byte payload is a comfort frame.
    record SpeechFormat(Codec codec) implements CustomPayloadFormat {
        static final int FRAME_TICKS = 320;

        @Override
        public Packetizer packetizer(PacketizerConfig config) {
            return AudioPacketizer.of(this, config);
        }

        @Override
        public Depacketizer depacketizer(DepacketizerConfig config) {
            return AudioDepacketizer.of(codec, config);
        }

        @Override
        public boolean isKeyFrame(ByteBuffer payload) {
            return true;
        }

        @Override
        public OptionalInt timestampDuration(ByteBuffer payload) {
            return payload.hasRemaining() ? OptionalInt.of(FRAME_TICKS) : OptionalInt.empty();
        }

        @Override
        public boolean isSilence(ByteBuffer buffer, int offset, int length) {
            return length == 1;
        }
    }

    /// The metadata of a [ChunkFormat] frame: its temporal layer and the references the assembler resolves.
    record ChunkFrameMetadata(int temporalId, OptionalLong frameId, List<Long> dependencies)
            implements CustomFrameMetadata {
        static ChunkFrameMetadata of(int temporalId) {
            return new ChunkFrameMetadata(temporalId, OptionalLong.empty(), List.of());
        }

        @Override
        public MediaKind kind() {
            return MediaKind.VIDEO;
        }

        @Override
        public ChunkFrameMetadata withDependencies(long frameId, List<Long> dependencies) {
            return new ChunkFrameMetadata(temporalId, OptionalLong.of(frameId), List.copyOf(dependencies));
        }
    }

    /// A video format that splits a frame into chunks, each after a one-byte header: bit 7 starts a frame, bit 6 marks
    /// a key frame, the low four bits carry the temporal layer.
    record ChunkFormat(Codec codec) implements CustomPayloadFormat {
        @Override
        public Packetizer packetizer(PacketizerConfig config) {
            var chunk = config.maxPayloadSize() - 1;
            return frame -> {
                var data = frame.data();
                var temporal = frame.metadata() instanceof ChunkFrameMetadata metadata ? metadata.temporalId() : 0;
                var result = new ArrayList<PacketizedPayload>();
                for (var start = data.position(); start < data.limit(); start += chunk) {
                    var end = Math.min(data.limit(), start + chunk);
                    var first = start == data.position();
                    var header = ByteBuffer.wrap(new byte[]{(byte) ((first ? 0x80 : 0)
                            | (first && frame.keyFrame() ? 0x40 : 0) | temporal)});
                    result.add(PacketizedPayload.of(header, data.slice(start, end - start), end == data.limit()));
                }
                return result;
            };
        }

        @Override
        public Depacketizer depacketizer(DepacketizerConfig config) {
            return VideoDepacketizer.of(new ChunkDepacketizer(codec), config);
        }

        @Override
        public boolean isKeyFrame(ByteBuffer payload) {
            return payload.hasRemaining() && (payload.get(payload.position()) & 0xC0) == 0xC0;
        }

        @Override
        public OptionalInt timestampDuration(ByteBuffer payload) {
            return OptionalInt.empty();
        }
    }

    /// The depacketizer of [ChunkFormat].
    static final class ChunkDepacketizer implements FrameDepacketizer {
        /// The header every packet shares: the chunk's media starts after the one-byte header.
        static final CustomPayloadHeader HEADER = new CustomPayloadHeader() {
        };

        private final Codec codec;

        ChunkDepacketizer(Codec codec) {
            this.codec = codec;
        }

        @Override
        public ParsedPacket parse(RtpPacket packet, DependencyDescriptor descriptor)
                throws PayloadFormatException {
            if (packet.payloadLength() < 2) {
                throw new PayloadFormatException("chunk shorter than its header");
            }
            var flags = packet.payloadByte(0);
            var start = (flags & 0x80) != 0;
            return ParsedPacket.of(packet, start, packet.marker(), true, start && (flags & 0x40) != 0, 0,
                    flags & 0x0F, descriptor, HEADER);
        }

        @Override
        public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
            var total = 0;
            for (var parsed : packetsOfOneFrame) {
                if (parsed.header() != HEADER) {
                    throw new PayloadFormatException("parsed by another format");
                }
                total += parsed.packet().payloadLength() - 1;
            }
            var data = ByteBuffer.allocate(total);
            for (var parsed : packetsOfOneFrame) {
                var payload = parsed.packet().payload();
                data.put(payload.position(payload.position() + 1));
            }
            var first = packetsOfOneFrame.getFirst();
            return EncodedFrame.of(MediaKind.VIDEO, data.flip(), first.packet().timestamp(), first.keyFrame())
                    .withMetadata(ChunkFrameMetadata.of(first.temporalId())).withCodec(codec);
        }
    }

    /// The magic bytes [Seal] writes before the bytes it seals.
    static final int MAGIC = 0xC0DE;

    /// The key [Seal] masks the bytes with.
    static final byte KEY = 0x3C;

    /// Seals bytes: a two-byte magic in the headroom, the bytes masked with [#KEY], and a two-byte sum of the masked
    /// bytes in the tailroom.
    static final class Seal implements FrameTransform {
        @Override
        public int headroom() {
            return 2;
        }

        @Override
        public int tailroom() {
            return 2;
        }

        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            buffer.putShort(offset - 2, (short) MAGIC);
            var sum = 0;
            for (var index = offset; index < offset + length; index++) {
                var masked = (byte) (buffer.get(index) ^ KEY);
                buffer.put(index, masked);
                sum += masked & 0xFF;
            }
            buffer.putShort(offset + length, (short) sum);
            return FrameTransform.range(offset - 2, length + 4);
        }
    }

    /// Opens what [Seal] sealed, dropping anything without the magic or with a wrong sum.
    static final class Open implements FrameTransform {
        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            if (length < 4 || (buffer.getShort(offset) & 0xFFFF) != MAGIC) {
                return DROP;
            }
            var end = offset + length - 2;
            var sum = 0;
            for (var index = offset + 2; index < end; index++) {
                sum += buffer.get(index) & 0xFF;
                buffer.put(index, (byte) (buffer.get(index) ^ KEY));
            }
            if ((short) sum != buffer.getShort(end)) {
                return DROP;
            }
            return FrameTransform.range(offset + 2, length - 4);
        }
    }
}
