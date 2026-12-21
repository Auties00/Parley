package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.CustomFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the extension points of the payload package on their own: the questions every format answers in place of a
/// type test, the [OpusRtpProfile] interoperability mode, the [PayloadFormatRegistry], and a custom format built
/// from the public [FrameDepacketizer], [VideoDepacketizer] and [ParsedPacket] factories.
@DisplayName("payload extension points")
class PayloadExtensionPointsTest {
    @Nested
    @DisplayName("format questions")
    class Questions {
        @Test
        @DisplayName("tell silence: Opus DTX and comfort noise are, media is not")
        void silence() {
            var opus = OpusFormat.defaults();
            var buffer = ByteBuffer.wrap(new byte[]{9, 9, (byte) 0xF8, 0x01, 9, 9});
            assertTrue(opus.isSilence(buffer, 2, 1));
            assertTrue(opus.isSilence(buffer, 2, 2));
            assertFalse(opus.isSilence(buffer, 2, 3));
            assertFalse(opus.isSilence(buffer, 2, 0));
            assertTrue(PayloadFormat.of(Codec.of("audio/CN", 8000)).isSilence(buffer, 0, 1));
            assertFalse(PayloadFormat.of(Codec.of("audio/PCMU", 8000)).isSilence(buffer, 0, 1));
            assertFalse(PayloadFormat.of(Codec.vp8()).isSilence(buffer, 0, 6));
            assertThrows(IndexOutOfBoundsException.class, () -> opus.isSilence(buffer, 5, 2));
            assertEquals(0, buffer.position());
        }

        @Test
        @DisplayName("count two samples per tick for G.722 only")
        void samplesPerTick() {
            assertEquals(2, PayloadFormat.of(Codec.of("audio/G722", 8000)).samplesPerTimestampTick());
            assertEquals(1, PayloadFormat.of(Codec.of("audio/PCMU", 8000)).samplesPerTimestampTick());
            assertEquals(1, OpusFormat.defaults().samplesPerTimestampTick());
        }

        @Test
        @DisplayName("signal key frames, except the opaque passthrough")
        void keyFrames() {
            assertFalse(PayloadFormat.of(Codec.of("video/x-opaque", 90_000)).signalsKeyFrames());
            assertTrue(PayloadFormat.of(Codec.vp8()).signalsKeyFrames());
            assertTrue(OpusFormat.defaults().signalsKeyFrames());
        }
    }

    @Nested
    @DisplayName("Opus RTP profiles")
    class OpusProfiles {
        @ParameterizedTest(name = "{0} Hz: 2.5 ms is {1} ticks, 60 ms is {2}")
        @CsvSource({"8000, 20, 480", "16000, 40, 960", "24000, 60, 1440", "48000, 120, 2880", "11025, 28, 662"})
        @DisplayName("scale the table-of-contents durations to the clock, rounding to the nearest tick")
        void durations(int clockRate, int shortest, int sixty) {
            var profile = OpusRtpProfile.of(clockRate, 1);
            var format = OpusFormat.of(Codec.of("audio/opus", clockRate, 1), profile);
            // configuration 16 (CELT narrowband 2.5 ms), one frame
            assertEquals(OptionalInt.of(shortest), format.timestampDuration(ByteBuffer.wrap(new byte[]{(byte) 0x80})));
            // configuration 3 (SILK narrowband 60 ms), one frame
            assertEquals(OptionalInt.of(sixty), format.timestampDuration(ByteBuffer.wrap(new byte[]{0x18})));
            assertEquals(OptionalInt.empty(), format.timestampDuration(ByteBuffer.allocate(0)));
        }

        @Test
        @DisplayName("keep RFC 7587 as the only standard profile and the default")
        void standard() {
            assertSame(OpusRtpProfile.RFC_7587, OpusRtpProfile.of(48000, 2));
            assertTrue(OpusRtpProfile.RFC_7587.isStandard());
            assertFalse(OpusRtpProfile.of(16000, 1).isStandard());
            assertFalse(OpusRtpProfile.of(48000, 1).isStandard());
            assertEquals(OpusRtpProfile.RFC_7587, OpusFormat.defaults().profile());
            assertEquals(OptionalInt.of(960), OpusFormat.defaults().timestampDuration(ByteBuffer.wrap(
                    new byte[]{(byte) 0xF8})));
        }

        @Test
        @DisplayName("are chosen explicitly: the codec lookup accepts only Opus at 48 kHz with two channels")
        void explicit() {
            var codec = Codec.of("audio/opus", 16000, 1);
            assertThrows(IllegalArgumentException.class, () -> PayloadFormat.of(codec));
            assertThrows(IllegalArgumentException.class, () -> OpusFormat.of(codec, OpusRtpProfile.of(8000, 1)));
            assertThrows(IllegalArgumentException.class, () -> OpusFormat.of(codec, OpusRtpProfile.RFC_7587));
            assertThrows(IllegalArgumentException.class, () -> OpusRtpProfile.of(0, 1));
            assertThrows(IllegalArgumentException.class, () -> OpusRtpProfile.of(16000, 0));
            var registry = PayloadFormatRegistry.builder().register("audio/OPUS",
                    opus -> OpusFormat.of(opus, OpusRtpProfile.of(opus.clockRate(), opus.channelCount()))).build();
            var format = assertInstanceOf(OpusFormat.class, PayloadFormat.of(codec, registry));
            assertEquals(OpusRtpProfile.of(16000, 1), format.profile());
            assertEquals(OptionalInt.of(320), format.timestampDuration(ByteBuffer.wrap(new byte[]{(byte) 0xF8})));
        }
    }

    @Nested
    @DisplayName("registry")
    class Registry {
        @Test
        @DisplayName("falls back to the built-in formats for a media type it does not map")
        void fallback() {
            var registry = PayloadFormatRegistry.builder().register("video/x-other", GenericFormat::new).build();
            assertInstanceOf(Vp8Format.class, PayloadFormat.of(Codec.vp8(), registry));
            assertInstanceOf(Vp8Format.class, PayloadFormat.of(Codec.vp8(), PayloadFormatRegistry.empty()));
            assertTrue(registry.formatOf(Codec.vp8()).isEmpty());
            assertEquals(java.util.Set.of("video/x-other"), registry.mediaTypes());
        }

        @Test
        @DisplayName("takes precedence over a built-in format, matching the media type ignoring case")
        void precedence() {
            var registry = PayloadFormatRegistry.builder().register("VIDEO/vp8", GenericFormat::new).build();
            assertInstanceOf(GenericFormat.class, PayloadFormat.of(Codec.vp8(), registry));
        }

        @Test
        @DisplayName("rejects a factory that returns no format or a format of another codec")
        void badFactory() {
            var none = PayloadFormatRegistry.builder().register("video/x-a", codec -> null).build();
            assertThrows(IllegalStateException.class, () -> PayloadFormat.of(Codec.of("video/x-a", 90_000), none));
            var other = PayloadFormatRegistry.builder()
                    .register("video/x-a", codec -> new GenericFormat(Codec.of("video/x-b", 90_000))).build();
            assertThrows(IllegalStateException.class, () -> PayloadFormat.of(Codec.of("video/x-a", 90_000), other));
        }

        @Test
        @DisplayName("accepts only audio and video media types")
        void mediaTypes() {
            var builder = PayloadFormatRegistry.builder();
            assertThrows(IllegalArgumentException.class, () -> builder.register("application/x", GenericFormat::new));
            assertThrows(IllegalArgumentException.class, () -> builder.register("audio/", GenericFormat::new));
            assertSame(PayloadFormatRegistry.empty(), builder.build());
        }

        @Test
        @DisplayName("is equal to a registry of the same factories under the same media types")
        void equality() {
            java.util.function.Function<Codec, PayloadFormat> factory = GenericFormat::new;
            var first = PayloadFormatRegistry.builder().register("video/x-a", factory).build();
            var second = PayloadFormatRegistry.builder().register("VIDEO/X-A", factory).build();
            assertEquals(first, second);
            assertEquals(first.hashCode(), second.hashCode());
            assertNotEquals(first, PayloadFormatRegistry.builder().register("video/x-b", factory).build());
            assertNotEquals(first, PayloadFormatRegistry.empty());
        }
    }

    /// A video format of chunks after a one-byte flags header, built only from the public factories.
    record TaggedFormat(Codec codec) implements CustomPayloadFormat {
        static final CustomPayloadHeader HEADER = new CustomPayloadHeader() {
        };

        @Override
        public Packetizer packetizer(PacketizerConfig config) {
            return frame -> {
                var data = frame.data();
                var half = data.remaining() / 2;
                return List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{(byte) 0xC0}), data.slice(0, half),
                                false),
                        PacketizedPayload.of(ByteBuffer.wrap(new byte[]{0}), data.slice(half, data.remaining() - half),
                                true));
            };
        }

        @Override
        public Depacketizer depacketizer(DepacketizerConfig config) {
            return VideoDepacketizer.of(new FrameDepacketizer() {
                @Override
                public ParsedPacket parse(RtpPacket packet, DependencyDescriptor descriptor)
                        throws PayloadFormatException {
                    if (packet.payloadLength() < 2) {
                        throw new PayloadFormatException("short");
                    }
                    var start = (packet.payloadByte(0) & 0x80) != 0;
                    return ParsedPacket.of(packet, start, packet.marker(), true, start, 0, 0, descriptor, HEADER);
                }

                @Override
                public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) {
                    var out = ByteBuffer.allocate(4096);
                    for (var parsed : packetsOfOneFrame) {
                        var payload = parsed.packet().payload();
                        out.put(payload.position(1));
                    }
                    return EncodedFrame.of(MediaKind.VIDEO, out.flip(),
                            packetsOfOneFrame.getFirst().packet().timestamp(), packetsOfOneFrame.getFirst().keyFrame())
                            .withMetadata(new Meta(OptionalLong.empty(), List.of()));
                }
            }, config);
        }

        @Override
        public boolean isKeyFrame(ByteBuffer payload) {
            return payload.hasRemaining() && (payload.get(payload.position()) & 0x40) != 0;
        }

        @Override
        public OptionalInt timestampDuration(ByteBuffer payload) {
            return OptionalInt.empty();
        }
    }

    /// The metadata of [TaggedFormat] frames.
    record Meta(OptionalLong frameId, List<Long> dependencies) implements CustomFrameMetadata {
        @Override
        public MediaKind kind() {
            return MediaKind.VIDEO;
        }

        @Override
        public Meta withDependencies(long frameId, List<Long> dependencies) {
            return new Meta(OptionalLong.of(frameId), List.copyOf(dependencies));
        }
    }

    @Test
    @DisplayName("a custom video format round-trips a frame through its packetizer and the public depacketizers")
    void customVideoRoundTrip() throws Exception {
        var format = new TaggedFormat(Codec.of("video/x-tagged", 90_000));
        var data = new byte[1000];
        for (var index = 0; index < data.length; index++) {
            data[index] = (byte) index;
        }
        var payloads = format.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 900,
                true));
        var depacketizer = format.depacketizer();
        assertInstanceOf(VideoDepacketizer.class, depacketizer);
        var parsed = new ArrayList<ParsedPacket>();
        var sequence = 10;
        for (var payload : payloads) {
            var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(1500)).payloadType(96)
                    .sequence(sequence++).timestamp(900).ssrc(1).marker(payload.marker()).payload(payload.payload())
                    .finish());
            parsed.add(depacketizer.parse(packet));
        }
        assertTrue(parsed.getFirst().frameStart());
        assertTrue(parsed.getFirst().keyFrame());
        assertFalse(parsed.getLast().frameStart());
        assertTrue(parsed.getLast().frameEnd());
        assertSame(TaggedFormat.HEADER, parsed.getFirst().header());
        var frame = depacketizer.assemble(parsed);
        var out = new byte[frame.size()];
        frame.data().get(out);
        assertEquals(java.util.Arrays.toString(data), java.util.Arrays.toString(out));
        assertInstanceOf(Meta.class, frame.metadata());
        assertThrows(IllegalArgumentException.class, () -> ParsedPacket.of(parsed.getFirst().packet(), true, true,
                true, true, -1, 0, null, TaggedFormat.HEADER));
    }

    @Test
    @DisplayName("the public audio factories make a one-frame-per-payload format of any audio codec")
    void customAudio() throws Exception {
        var codec = Codec.of("audio/x-pcm", 16000);
        var depacketizer = AudioDepacketizer.of(codec, DepacketizerConfig.none());
        var packetizer = AudioPacketizer.of(PayloadFormat.of(codec), PacketizerConfig.defaults(MediaKind.AUDIO));
        var payloads = packetizer.packetize(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{1, 2, 3}),
                0, true));
        assertEquals(1, payloads.size());
        var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(100)).payloadType(97).sequence(1)
                .timestamp(0).ssrc(1).payload(payloads.getFirst().payload()).finish());
        var frame = depacketizer.assemble(List.of(depacketizer.parse(packet)));
        assertEquals(3, frame.size());
        assertEquals(Optional.of(codec), frame.codec());
        assertThrows(IllegalArgumentException.class, () -> AudioDepacketizer.of(Codec.vp8(),
                DepacketizerConfig.none()));
        assertThrows(IllegalArgumentException.class, () -> AudioPacketizer.of(PayloadFormat.of(Codec.vp8()),
                PacketizerConfig.defaults(MediaKind.AUDIO)));
    }
}
