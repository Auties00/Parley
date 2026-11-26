package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static com.github.auties00.parley.payload.TestPackets.packet;
import static com.github.auties00.parley.payload.TestPackets.packets;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The two-step depacketizer contract: a packet's payload header is parsed once, into a [ParsedPacket] whose header
/// locates the media, and assembly reads the media through it, so it works on copies, rejects packets parsed for
/// another format, and never parses a header extension or payload header again.
@DisplayName("the depacketizer contract")
class DepacketizerContractTest {
    /// {@return a frame of each video format, packetized into several packets}
    static Stream<Arguments> formats() {
        var data = new byte[4000];
        // seed: the frame's content is irrelevant, each format's header bytes are written over it
        new Random(5).nextBytes(data);
        var vp8 = data.clone();
        vp8[0] = 0x10;
        var vp9 = data.clone();
        var h264 = new byte[data.length + 5];
        System.arraycopy(new byte[]{0, 0, 0, 1, 0x41}, 0, h264, 0, 5);
        System.arraycopy(data, 0, h264, 5, data.length);
        var h265 = new byte[data.length + 6];
        System.arraycopy(new byte[]{0, 0, 0, 1, 0x02, 0x01}, 0, h265, 0, 6);
        System.arraycopy(data, 0, h265, 6, data.length);
        var av1 = new byte[data.length + 4];
        System.arraycopy(new byte[]{0x32, (byte) 0xA0, 0x1F, 0x30}, 0, av1, 0, 4);
        System.arraycopy(data, 0, av1, 4, data.length - 1);
        return Stream.of(
                Arguments.of("vp8", PayloadFormat.of(Codec.vp8()), vp8, null),
                Arguments.of("vp9", PayloadFormat.of(Codec.vp9()), vp9,
                        Vp9FrameMetadata.ofFlexible(false, List.of())),
                Arguments.of("h264", PayloadFormat.of(Codec.h264()), h264, null),
                Arguments.of("h265", PayloadFormat.of(Codec.h265()), h265, null),
                Arguments.of("av1", PayloadFormat.of(Codec.av1()), av1, Av1FrameMetadata.none()),
                Arguments.of("generic", new GenericFormat(Codec.of("video/x-custom", 90_000)), data, null));
    }

    /// {@return the packets of a frame of a format, numbered from `sequence`}
    private static List<RtpPacket> packetize(PayloadFormat format, byte[] data, Object metadata, int sequence) {
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 3000, false);
        if (metadata instanceof com.github.auties00.parley.media.FrameMetadata value) {
            frame = frame.withMetadata(value);
        }
        var payloads = format.packetizer(new PacketizerConfig(1000, false)).packetize(frame);
        return packets(payloads, 96, sequence, 3000);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("formats")
    @DisplayName("assembles copies of the parsed packets after the original bytes are overwritten")
    void copies(String name, PayloadFormat format, byte[] data, Object metadata) throws PayloadFormatException {
        var depacketizer = format.depacketizer();
        var originals = packetize(format, data, metadata, 10);
        assertTrue(originals.size() > 2, name);
        var expected = TestPackets.assemble(format.depacketizer(), originals);
        var copies = new ArrayList<ParsedPacket>();
        var backing = new ArrayList<byte[]>();
        for (var packet : originals) {
            // A packet over a buffer the caller reuses, as a transport hands one out
            var bytes = TestPackets.array(packet.buffer());
            backing.add(bytes);
            RtpPacket view;
            try {
                view = RtpPacket.parse(ByteBuffer.wrap(bytes));
            } catch (RtpFormatException exception) {
                throw new AssertionError(exception);
            }
            var parsed = depacketizer.parse(view);
            var copy = parsed.copy();
            assertNotSame(parsed.packet(), copy.packet());
            assertSame(copy, copy.copy(), "a parsed packet that owns its bytes is its own copy");
            assertEquals(parsed.header(), copy.header());
            assertEquals(parsed.frameStart(), copy.frameStart());
            assertEquals(parsed.frameEnd(), copy.frameEnd());
            assertEquals(parsed.keyFrame(), copy.keyFrame());
            copies.add(copy);
        }
        for (var bytes : backing) {
            java.util.Arrays.fill(bytes, 12, bytes.length, (byte) 0xEE);
        }
        var assembled = depacketizer.assemble(copies);
        assertArrayEquals(expected.toByteArray(), assembled.toByteArray(), name);
        assertEquals(expected.keyFrame(), assembled.keyFrame(), name);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("formats")
    @DisplayName("refuses to assemble packets another format parsed")
    void foreignHeaders(String name, PayloadFormat format, byte[] data, Object metadata)
            throws PayloadFormatException {
        var audio = PayloadFormat.of(Codec.opus()).depacketizer()
                .parse(packet(111, true, 1, 0, ByteBuffer.wrap(new byte[]{0x78, 1, 2})));
        var exception = assertThrows(PayloadFormatException.class,
                () -> format.depacketizer().assemble(List.of(audio)), name);
        assertTrue(exception.getMessage().contains("another format"), exception.getMessage());
        var video = PayloadFormat.of(Codec.vp8()).depacketizer()
                .parse(packet(96, true, 1, 0, ByteBuffer.wrap(new byte[]{0x10, 0x00, 1})));
        assertThrows(PayloadFormatException.class,
                () -> PayloadFormat.of(Codec.opus()).depacketizer().assemble(List.of(video)));
    }

    /// {@return every format of the cross-format matrix, video and audio, each with a frame to packetize (`null`
    /// for audio, whose packets are random payloads only)}
    static List<Arguments> everyFormat() {
        var all = new ArrayList<>(formats().toList());
        all.add(Arguments.of("opus", PayloadFormat.of(Codec.opus()), null, null));
        all.add(Arguments.of("pcmu", PayloadFormat.of(Codec.pcmu()), null, null));
        all.add(Arguments.of("pcma", PayloadFormat.of(Codec.pcma()), null, null));
        all.add(Arguments.of("g722", PayloadFormat.of(Codec.g722()), null, null));
        return all;
    }

    @Test
    @DisplayName("refuses, in every pair of formats, the packets one parsed when the other assembles them")
    void crossFormatMatrix() throws PayloadFormatException {
        var formats = everyFormat();
        var random = FuzzInputs.random(13);
        var violations = new ArrayList<String>();
        for (var source : formats) {
            var sourceName = (String) source.get()[0];
            var sourceFormat = (PayloadFormat) source.get()[1];
            var parser = sourceFormat.depacketizer();
            var parsed = new ArrayList<ParsedPacket>();
            if (source.get()[2] instanceof byte[] data) {
                for (var packet : packetize(sourceFormat, data, source.get()[3], 1)) {
                    parsed.add(parser.parse(packet));
                }
            }
            // Random payloads, of every packet type a format's parser accepts
            for (var attempt = 0; attempt < FuzzInputs.iterations(2000); attempt++) {
                var payload = new byte[1 + random.nextInt(48)];
                random.nextBytes(payload);
                try {
                    parsed.add(parser.parse(packet(96, random.nextBoolean(), attempt, 0, ByteBuffer.wrap(payload))));
                } catch (PayloadFormatException ignored) {
                    // not a payload of this format
                }
            }
            assertTrue(parsed.size() > 10, sourceName + " parsed " + parsed.size());
            for (var target : formats) {
                var targetName = (String) target.get()[0];
                if (targetName.equals(sourceName)) {
                    continue;
                }
                var depacketizer = ((PayloadFormat) target.get()[1]).depacketizer();
                var accepted = 0;
                String other = null;
                for (var packet : parsed) {
                    try {
                        depacketizer.assemble(List.of(packet));
                        accepted++;
                    } catch (PayloadFormatException exception) {
                        if (!exception.getMessage().contains("another format")) {
                            other = exception.getMessage();
                        }
                    } catch (RuntimeException exception) {
                        other = exception.toString();
                    }
                }
                if (accepted > 0 || other != null) {
                    violations.add(sourceName + " -> " + targetName + ": " + accepted + " of " + parsed.size()
                            + " assembled" + (other == null ? "" : ", other failure: " + other));
                }
            }
        }
        assertEquals(List.of(), violations);
    }

    @Test
    @DisplayName("refuses H.264 packets in the H.265 deinterleaver, counting them as malformed")
    void h264InH265Deinterleaver() throws PayloadFormatException {
        var deinterleaver = InterleavedH265.format(4, 8, 0).deinterleaver(DepacketizerConfig.none()).orElseThrow();
        var parsed = PayloadFormat.of(Codec.h264()).depacketizer()
                .parse(packet(96, true, 1, 0, ByteBuffer.wrap(new byte[]{0x65, (byte) 0x88, 1, 2, 3, 4})));
        assertEquals(List.of(), deinterleaver.add(parsed));
        assertEquals(List.of(), deinterleaver.flush());
        assertEquals(1, deinterleaver.statistics().malformedPackets());
    }

    @Test
    @DisplayName("assembles packets parsed by another depacketizer of a codec that matches its own")
    void matchingCodecs() throws PayloadFormatException {
        var payload = ByteBuffer.wrap(new byte[]{0x78, 1, 2});
        var pcmu = PayloadFormat.of(Codec.of("audio/PCMU", 8000, 1)).depacketizer()
                .parse(packet(0, true, 1, 0, payload));
        assertArrayEquals(new byte[]{0x78, 1, 2},
                PayloadFormat.of(Codec.pcmu()).depacketizer().assemble(List.of(pcmu)).toByteArray());
        var fec = Codec.opus().withFormatParameters(Map.of("useinbandfec", "1"));
        var opus = PayloadFormat.of(fec).depacketizer().parse(packet(111, true, 1, 0, payload));
        assertArrayEquals(new byte[]{0x78, 1, 2},
                PayloadFormat.of(Codec.opus()).depacketizer().assemble(List.of(opus)).toByteArray());
        var h264 = PayloadFormat.of(Codec.h264()).depacketizer()
                .parse(packet(96, true, 1, 0, ByteBuffer.wrap(new byte[]{0x41, (byte) 0x9A, 1, 2})));
        assertArrayEquals(new byte[]{0, 0, 0, 1, 0x41, (byte) 0x9A, 1, 2},
                PayloadFormat.of(Codec.h264()).depacketizer().assemble(List.of(h264)).toByteArray());
    }

    @Test
    @DisplayName("makes parsed packets only through a depacketizer, so a header always belongs to its packet")
    void noPublicConstructor() {
        assertEquals(0, ParsedPacket.class.getConstructors().length,
                "a public constructor pairs any packet with any header");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("formats")
    @DisplayName("reads each packet's dependency descriptor once, when the packet is parsed")
    void descriptorReadOnce(String name, PayloadFormat format, byte[] data, Object metadata)
            throws PayloadFormatException {
        var reads = new AtomicInteger();
        VideoDepacketizer.DescriptorReader reader = (value, latest) -> {
            reads.incrementAndGet();
            var flags = value.get(value.position()) & 0xFF;
            return new DependencyDescriptor((flags & 0x80) != 0, (flags & 0x40) != 0, 0, 7, Optional.empty(),
                    OptionalLong.empty(), 0, 0, List.of(), List.of(1), List.of());
        };
        var inner = ((VideoDepacketizer) format.depacketizer());
        var depacketizer = new VideoDepacketizer(innerOf(inner), OptionalInt.of(3), reader, Optional.empty());
        var originals = packetize(format, data, metadata, 1);
        var parsed = new ArrayList<ParsedPacket>();
        for (var index = 0; index < originals.size(); index++) {
            var original = originals.get(index);
            var flags = (index == 0 ? 0x80 : 0) | (index == originals.size() - 1 ? 0x40 : 0);
            var packet = packet(96, original.marker(), original.sequence(), original.timestamp(), 0x1234_5678L,
                    original.payload(), Map.of(3, new byte[]{(byte) flags}), List.of());
            parsed.add(depacketizer.parse(packet));
        }
        assertEquals(originals.size(), reads.get(), name);
        assertTrue(parsed.getFirst().frameStart() && parsed.getFirst().explicitStart());
        assertTrue(parsed.getLast().frameEnd());
        assertTrue(parsed.getFirst().dependencyDescriptor().isPresent());
        var frame = depacketizer.assemble(parsed);
        assertEquals(originals.size(), reads.get(), name + ": assembly read a descriptor again");
        assertEquals(OptionalLong.of(7 + 65_536), frame.metadata().frameId());
    }

    /// {@return the payload format half of a video depacketizer}
    private static FrameDepacketizer innerOf(VideoDepacketizer depacketizer) {
        try {
            var field = VideoDepacketizer.class.getDeclaredField("inner");
            field.setAccessible(true);
            return (FrameDepacketizer) field.get(depacketizer);
        } catch (ReflectiveOperationException exception) {
            throw new AssertionError(exception);
        }
    }

    @Test
    @DisplayName("unwraps a PACI packet around fragmentation units without copying its payload")
    void paciFragments() throws PayloadFormatException {
        var format = new H265Format(Codec.h265());
        var depacketizer = format.depacketizer();
        // PACI payload header, then A = 0, cType = 49 (FU) and no extension, then the FU header and data
        var first = packet(98, false, 1, 0,
                ByteBuffer.wrap(new byte[]{0x64, 0x01, 0x62, 0x00, (byte) 0x93, (byte) 0x81, 2}));
        var last = packet(98, true, 2, 0, ByteBuffer.wrap(new byte[]{0x64, 0x01, 0x62, 0x00, 0x53, 3}));
        var parsedFirst = depacketizer.parse(first);
        assertTrue(parsedFirst.frameStart());
        assertTrue(parsedFirst.keyFrame());
        var frame = depacketizer.assemble(List.of(parsedFirst, depacketizer.parse(last)));
        assertArrayEquals(new byte[]{0, 0, 0, 1, 0x26, 0x01, (byte) 0x81, 2, 3}, frame.toByteArray());
        var forbidden = packet(98, true, 1, 0, ByteBuffer.wrap(new byte[]{0x64, 0x01, (byte) 0xA6, 0x00, 1, 2}));
        assertFalse(TestPackets.valid(depacketizer, forbidden), "the A bit becomes the forbidden bit");
    }

    @Test
    @DisplayName("refuses a negative layer")
    void negativeLayer() {
        var packet = packet(96, true, 1, 0, ByteBuffer.wrap(new byte[]{1}));
        assertThrows(IllegalArgumentException.class, () -> new ParsedPacket(packet, true, true, true, false, -1, 0,
                Optional.empty(), new RawPayload(Codec.vp8())));
        assertThrows(IllegalArgumentException.class, () -> new ParsedPacket(packet, true, true, true, false, 0, -1,
                Optional.empty(), new RawPayload(Codec.vp8())));
    }
}
