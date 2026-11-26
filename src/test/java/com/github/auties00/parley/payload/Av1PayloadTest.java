package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.GenericFrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Random;

import static com.github.auties00.parley.payload.TestPackets.array;
import static com.github.auties00.parley.payload.TestPackets.bytes;
import static com.github.auties00.parley.payload.TestPackets.packet;
import static com.github.auties00.parley.payload.TestPackets.packets;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the AV1 payload format (aggregation header `Z`, `Y`, `W`, `N`, OBU size stripping and restoring,
/// sequence header parsing), the dependency descriptor integration of the video depacketizers, and the passthrough
/// format.
@DisplayName("AV1 and passthrough payload formats")
class Av1PayloadTest {
    /// The format under test.
    private static final Av1Format FORMAT = new Av1Format(Codec.av1());

    /// A sequence header payload declaring a 1280x720 maximum frame size.
    static final byte[] SEQUENCE_HEADER = new TestPackets.BitWriter()
            .bits(0, 3).bits(0, 1).bits(0, 1)
            .bits(0, 1).bits(0, 1).bits(0, 5)
            .bits(0, 12).bits(8, 5).bits(0, 1)
            .bits(10, 4).bits(9, 4).bits(1279, 11).bits(719, 10)
            .bits(0x5A, 8)
            .toBytes();

    /// {@return an OBU in low-overhead format: header, optional extension, size, payload}
    static byte[] obu(int type, int temporalId, int spatialId, boolean extension, byte[] payload) {
        var out = new ByteArrayOutputStream();
        out.write(type << 3 | (extension ? 0x04 : 0) | 0x02);
        if (extension) {
            out.write(temporalId << 5 | spatialId << 3);
        }
        Obus.writeLeb128(out, payload.length);
        out.writeBytes(payload);
        return out.toByteArray();
    }

    /// Writes a `leb128` value padded to `width` bytes with continuation bytes, as an encoder that reserves a size
    /// field does.
    static void writePaddedLeb128(ByteArrayOutputStream out, long value, int width) {
        for (var i = 0; i < width - 1; i++) {
            out.write((int) (value & 0x7F) | 0x80);
            value >>>= 7;
        }
        out.write((int) value);
    }

    /// {@return a payload of a length whose first byte marks a shown key frame (or not)}
    static byte[] framePayload(int length, boolean key, long seed) {
        var data = new byte[length];
        // seed: a fixture of the given seed, filler the payload format does not read
        new Random(seed).nextBytes(data);
        data[0] = (byte) (key ? 0x10 : 0x30);
        return data;
    }

    /// {@return the concatenation of byte arrays}
    static byte[] concat(byte[]... parts) {
        var out = new ByteArrayOutputStream();
        for (var part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    @Nested
    @DisplayName("OBU plumbing")
    class Plumbing {
        @ParameterizedTest
        @ValueSource(longs = {0, 1, 127, 128, 16383, 16384, 2097151, 2097152, 0xFFFFFFFFL})
        @DisplayName("round-trips leb128 values in their minimal form")
        void leb128(long value) throws PayloadFormatException {
            var out = new ByteArrayOutputStream();
            Obus.writeLeb128(out, value);
            var bytes = out.toByteArray();
            assertEquals(Obus.leb128Size(value), bytes.length);
            var field = Obus.readLeb128(ByteBuffer.wrap(bytes), 0, bytes.length);
            assertEquals(value, Obus.leb128Value(field));
            assertEquals(bytes.length, Obus.leb128Width(field));
        }

        @Test
        @DisplayName("reads leb128 values padded with continuation bytes, which the AV1 specification allows")
        void paddedLeb128() throws PayloadFormatException {
            var padded = Obus.readLeb128(bytes(0x85, 0x80, 0x80, 0x00), 0, 4);
            assertEquals(5, Obus.leb128Value(padded));
            assertEquals(4, Obus.leb128Width(padded));
            var zero = Obus.readLeb128(bytes(0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00), 0, 8);
            assertEquals(0, Obus.leb128Value(zero));
            assertEquals(8, Obus.leb128Width(zero));
            var max = Obus.readLeb128(bytes(0xFF, 0xFF, 0xFF, 0xFF, 0x8F, 0x00), 0, 6);
            assertEquals(0xFFFFFFFFL, Obus.leb128Value(max));
            assertEquals(6, Obus.leb128Width(max));
        }

        @Test
        @DisplayName("rejects truncated, oversized and over-long leb128 values")
        void leb128Errors() {
            assertThrows(PayloadFormatException.class, () -> Obus.readLeb128(bytes(0x80), 0, 1));
            assertThrows(PayloadFormatException.class,
                    () -> Obus.readLeb128(bytes(0x80, 0x80, 0x80, 0x80, 0x90, 0x00), 0, 6));
            assertThrows(PayloadFormatException.class,
                    () -> Obus.readLeb128(bytes(0xFF, 0xFF, 0xFF, 0xFF, 0x7F), 0, 5));
            assertThrows(PayloadFormatException.class,
                    () -> Obus.readLeb128(bytes(0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01), 0, 9));
        }

        @Test
        @DisplayName("reads the maximum frame size of a sequence header")
        void sequenceHeader() {
            var info = Obus.parseSequenceHeader(ByteBuffer.wrap(SEQUENCE_HEADER)).orElseThrow();
            assertFalse(info.reducedStillPictureHeader());
            assertEquals(Optional.of(new Resolution(1280, 720)), info.maxResolution());
            var reduced = new TestPackets.BitWriter().bits(0, 3).bits(1, 1).bits(1, 1).bits(1, 5)
                    .bits(7, 4).bits(7, 4).bits(255, 8).bits(127, 8).toBytes();
            var still = Obus.parseSequenceHeader(ByteBuffer.wrap(reduced)).orElseThrow();
            assertTrue(still.reducedStillPictureHeader());
            assertEquals(Optional.of(new Resolution(256, 128)), still.maxResolution());
            assertTrue(Obus.parseSequenceHeader(bytes(0)).isEmpty());
        }

        @Test
        @DisplayName("parses a temporal unit and rejects malformed ones")
        void temporalUnit() {
            var unit = ByteBuffer.wrap(concat(obu(2, 0, 0, false, new byte[0]), obu(6, 1, 2, true, new byte[]{1, 2})));
            var obus = Obus.parseTemporalUnit(unit);
            assertEquals(2, obus.size());
            assertEquals(1, obus.get(1).temporalId());
            assertEquals(2, obus.get(1).spatialId());
            assertThrows(IllegalArgumentException.class, () -> Obus.parseTemporalUnit(bytes(0x32, 5, 1)));
            assertThrows(IllegalArgumentException.class, () -> Obus.parseTemporalUnit(bytes(0xB2, 0)));
        }

        @Test
        @DisplayName("parses a temporal unit whose OBU sizes are padded leb128 fields")
        void paddedTemporalUnit() {
            var unit = bytes(0x12, 0x80, 0x00, 0x32, 0x82, 0x80, 0x80, 0x00, 1, 2, 0x32, 0x81, 0x00, 7);
            var obus = Obus.parseTemporalUnit(unit);
            assertEquals(3, obus.size());
            assertEquals(0, obus.get(0).payload().remaining());
            assertArrayEquals(new byte[]{1, 2}, array(obus.get(1).payload()));
            assertArrayEquals(new byte[]{7}, array(obus.get(2).payload()));
        }
    }

    @Nested
    @DisplayName("packetization")
    class Packetization {
        @ParameterizedTest(name = "max payload {0}")
        @ValueSource(ints = {64, 65, 129, 300, 1100})
        @DisplayName("round-trips a key frame temporal unit across payload sizes")
        void roundTrip(int maxPayload) throws PayloadFormatException {
            var sequence = obu(1, 0, 0, false, SEQUENCE_HEADER);
            var frame = obu(6, 0, 0, false, framePayload(3000, true, maxPayload));
            var metadata = obu(5, 0, 0, false, new byte[]{1, 2, 3});
            var unit = concat(obu(2, 0, 0, false, new byte[0]), sequence, metadata, frame,
                    obu(15, 0, 0, false, new byte[]{9}));
            var payloads = FORMAT.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(maxPayload)).packetize(
                    EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(unit), 0, true)
                            .withMetadata(Av1FrameMetadata.none()));
            for (var payload : payloads) {
                assertTrue(payload.payload().remaining() <= maxPayload);
            }
            assertEquals(0x08, payloads.getFirst().payload().get(0) & 0x08);
            for (var i = 1; i < payloads.size(); i++) {
                assertEquals(0, payloads.get(i).payload().get(0) & 0x08);
            }
            var rtp = packets(payloads, 45, 7, 0);
            var depacketizer = FORMAT.depacketizer();
            assertTrue(TestPackets.parse(depacketizer, rtp.getFirst()).keyFrame());
            assertTrue(TestPackets.parse(depacketizer, rtp.getFirst()).frameStart());
            assertTrue(FORMAT.isKeyFrame(rtp.getFirst().payload()));
            var assembled = TestPackets.assemble(depacketizer, rtp);
            assertArrayEquals(concat(obu(2, 0, 0, false, new byte[0]), sequence, metadata, frame),
                    assembled.toByteArray(), "the temporal delimiter the packetizer dropped is restored");
            assertTrue(assembled.keyFrame());
            assertEquals(Optional.of(Codec.av1()), assembled.codec(), "a depacketized frame names its codec");
            var read = (Av1FrameMetadata) assembled.metadata();
            assertTrue(read.sequenceHeader());
            assertTrue(read.newCodedVideoSequence());
            assertEquals(Optional.of(new Resolution(1280, 720)), read.resolution());
        }

        @Test
        @DisplayName("aggregates small OBUs with W and fragments large ones with Z and Y")
        void aggregationHeader() {
            var a = obu(6, 0, 0, false, new byte[]{1, 2, 3});
            var b = obu(6, 0, 0, false, new byte[]{4, 5});
            var small = FORMAT.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO,
                    ByteBuffer.wrap(concat(a, b)), 0, false));
            assertEquals(1, small.size());
            assertArrayEquals(new byte[]{0x20, 4, 0x30, 1, 2, 3, 0x30, 4, 5}, array(small.getFirst().payload()));
            var many = new ArrayList<byte[]>();
            for (var i = 0; i < 5; i++) {
                many.add(obu(6, 0, 0, false, new byte[]{(byte) i}));
            }
            var four = FORMAT.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO,
                    ByteBuffer.wrap(concat(many.toArray(byte[][]::new))), 0, false));
            assertEquals(0, four.getFirst().payload().get(0) & 0x30);
            var large = FORMAT.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(64)).packetize(EncodedFrame.of(MediaKind.VIDEO,
                    ByteBuffer.wrap(obu(6, 0, 0, false, new byte[200])), 0, false));
            assertEquals(4, large.size());
            assertEquals(0x40, large.getFirst().payload().get(0) & 0xC0);
            assertEquals(0xC0, large.get(1).payload().get(0) & 0xC0);
            assertEquals(0x80, large.getLast().payload().get(0) & 0xC0);
            assertTrue(large.getLast().marker());
        }

        @Test
        @DisplayName("keeps OBU extension layers and reads them back")
        void layers() throws PayloadFormatException {
            var unit = obu(6, 2, 1, true, framePayload(500, false, 3));
            var rtp = packets(FORMAT.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(128)).packetize(EncodedFrame.of(MediaKind.VIDEO,
                    ByteBuffer.wrap(unit), 0, false)), 45, 1, 0);
            var depacketizer = FORMAT.depacketizer();
            assertEquals(2, TestPackets.parse(depacketizer, rtp.getFirst()).temporalId());
            assertEquals(1, TestPackets.parse(depacketizer, rtp.getFirst()).spatialId());
            var frame = TestPackets.assemble(depacketizer, rtp);
            assertArrayEquals(unit, frame.toByteArray());
            assertFalse(frame.keyFrame());
            var metadata = (Av1FrameMetadata) frame.metadata();
            assertEquals(2, metadata.temporalId());
            assertEquals(1, metadata.spatialId());
        }

        @Test
        @DisplayName("joins OBUs fragmented after their first byte, inside a sequence header or with a size field")
        void fragmentBoundaries() throws PayloadFormatException {
            var payload = framePayload(40, false, 11);
            var layered = List.of(
                    packet(45, false, 1, 0, bytes(0x50, 0x34)),
                    packet(45, false, 2, 0, ByteBuffer.wrap(concat(new byte[]{(byte) 0xD0, 0x48},
                            Arrays.copyOfRange(payload, 0, 15)))),
                    packet(45, true, 3, 0, ByteBuffer.wrap(concat(new byte[]{(byte) 0x90},
                            Arrays.copyOfRange(payload, 15, 40)))));
            assertArrayEquals(obu(6, 2, 1, true, payload), TestPackets.assemble(FORMAT.depacketizer(), layered).toByteArray());

            var key = framePayload(30, true, 12);
            var keyed = List.of(
                    packet(45, false, 1, 0, ByteBuffer.wrap(concat(new byte[]{0x50, 0x08},
                            Arrays.copyOfRange(SEQUENCE_HEADER, 0, 4)))),
                    packet(45, false, 2, 0, ByteBuffer.wrap(concat(new byte[]{(byte) 0xE0,
                                    (byte) (SEQUENCE_HEADER.length - 4)},
                            Arrays.copyOfRange(SEQUENCE_HEADER, 4, SEQUENCE_HEADER.length), new byte[]{0x30},
                            Arrays.copyOfRange(key, 0, 10)))),
                    packet(45, true, 3, 0, ByteBuffer.wrap(concat(new byte[]{(byte) 0x90},
                            Arrays.copyOfRange(key, 10, 30)))));
            var frame = TestPackets.assemble(FORMAT.depacketizer(), keyed);
            assertArrayEquals(concat(obu(2, 0, 0, false, new byte[0]), obu(1, 0, 0, false, SEQUENCE_HEADER),
                    obu(6, 0, 0, false, key)), frame.toByteArray());
            assertTrue(frame.keyFrame());
            assertEquals(Optional.of(new Resolution(1280, 720)), ((Av1FrameMetadata) frame.metadata()).resolution());

            var sized = List.of(packet(45, false, 1, 0, bytes(0x50, 0x32, 3, 1)),
                    packet(45, true, 2, 0, bytes(0x90, 2, 3, 99, 99)));
            assertArrayEquals(concat(obu(2, 0, 0, false, new byte[0]), obu(6, 0, 0, false, new byte[]{1, 2, 3})),
                    TestPackets.assemble(FORMAT.depacketizer(), sized).toByteArray());
        }

        @Test
        @DisplayName("sends a temporal unit with padded OBU sizes, restoring them in their minimal form")
        void paddedSend() throws PayloadFormatException {
            var payload = framePayload(300, true, 5);
            var out = new ByteArrayOutputStream();
            out.write(0x0A);
            writePaddedLeb128(out, SEQUENCE_HEADER.length, 4);
            out.writeBytes(SEQUENCE_HEADER);
            out.write(0x32);
            writePaddedLeb128(out, payload.length, 8);
            out.writeBytes(payload);
            var rtp = packets(FORMAT.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100)).packetize(
                    EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), 0, true)), 45, 1, 0);
            var frame = TestPackets.assemble(FORMAT.depacketizer(), rtp);
            assertArrayEquals(concat(obu(2, 0, 0, false, new byte[0]), obu(1, 0, 0, false, SEQUENCE_HEADER),
                    obu(6, 0, 0, false, payload)), frame.toByteArray());
            assertTrue(frame.keyFrame());
        }

        @Test
        @DisplayName("receives aggregation element lengths written as padded leb128 fields")
        void paddedElementLengths() throws PayloadFormatException {
            var aggregated = packet(45, true, 1, 0, bytes(0x00, 0x83, 0x80, 0x00, 0x30, 1, 2, 0x82, 0x00, 0x30, 9));
            var depacketizer = FORMAT.depacketizer();
            assertTrue(TestPackets.valid(depacketizer, aggregated));
            assertArrayEquals(concat(obu(2, 0, 0, false, new byte[0]), obu(6, 0, 0, false, new byte[]{1, 2}),
                    obu(6, 0, 0, false, new byte[]{9})), TestPackets.assemble(depacketizer, List.of(aggregated)).toByteArray());
            var sequence = new ByteArrayOutputStream();
            sequence.write(0x00);
            writePaddedLeb128(sequence, SEQUENCE_HEADER.length + 1, 3);
            sequence.write(0x08);
            sequence.writeBytes(SEQUENCE_HEADER);
            assertTrue(FORMAT.isKeyFrame(ByteBuffer.wrap(sequence.toByteArray())));
        }

        @Test
        @DisplayName("ignores the temporal delimiter and tile list OBUs a sender kept, as a receiver must")
        void ignoresDelimitersAndTileLists() throws PayloadFormatException {
            var expected = concat(obu(2, 0, 0, false, new byte[0]), obu(6, 0, 0, false, new byte[]{1, 2, 3}));
            var depacketizer = FORMAT.depacketizer();
            var tileList = packet(45, true, 1, 0, bytes(0x20, 4, 0x30, 1, 2, 3, 0x40, 0xAA, 0xBB));
            assertArrayEquals(expected, TestPackets.assemble(depacketizer, List.of(tileList)).toByteArray());
            var trailing = packet(45, true, 2, 0, bytes(0x20, 4, 0x30, 1, 2, 3, 0x10));
            assertArrayEquals(expected, TestPackets.assemble(depacketizer, List.of(trailing)).toByteArray());
            var leading = packet(45, true, 3, 0, bytes(0x20, 1, 0x10, 0x30, 1, 2, 3));
            assertTrue(TestPackets.parse(depacketizer, leading).frameStart());
            assertArrayEquals(expected, TestPackets.assemble(depacketizer, List.of(leading)).toByteArray());

            var sequence = new ByteArrayOutputStream();
            sequence.write(0x30);
            sequence.write(1);
            sequence.write(0x10);
            Obus.writeLeb128(sequence, SEQUENCE_HEADER.length + 1);
            sequence.write(0x08);
            sequence.writeBytes(SEQUENCE_HEADER);
            sequence.write(0x30);
            sequence.write(0x10);
            var keyed = packet(45, true, 4, 0, ByteBuffer.wrap(sequence.toByteArray()));
            assertTrue(TestPackets.parse(depacketizer, keyed).keyFrame(), "a delimiter does not hide the sequence header");
            var frame = TestPackets.assemble(depacketizer, List.of(keyed));
            assertArrayEquals(concat(obu(2, 0, 0, false, new byte[0]), obu(1, 0, 0, false, SEQUENCE_HEADER),
                    obu(6, 0, 0, false, new byte[]{0x10})), frame.toByteArray());

            // A tile list fragmented across two packets is dropped whole
            var first = packet(45, false, 5, 0, bytes(0x60, 3, 0x30, 7, 8, 0x40, 1, 2));
            var second = packet(45, true, 6, 0, bytes(0x90, 3, 4));
            assertArrayEquals(concat(obu(2, 0, 0, false, new byte[0]), obu(6, 0, 0, false, new byte[]{7, 8})),
                    TestPackets.assemble(depacketizer, List.of(first, second)).toByteArray());
        }

        @Test
        @DisplayName("assembles random temporal units into their OBUs without any delimiter or tile list but its own")
        void ignoredObuFuzz() throws PayloadFormatException {
            var random = FuzzInputs.random(2201);
            var types = new int[]{Obus.TEMPORAL_DELIMITER, Obus.TILE_LIST, Obus.FRAME, Obus.FRAME_HEADER, 4, 5,
                    Obus.PADDING};
            for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
                var depacketizer = FORMAT.depacketizer();
                var count = 1 + random.nextInt(6);
                var elements = new ArrayList<byte[]>();
                var expected = new ByteArrayOutputStream();
                expected.writeBytes(obu(2, 0, 0, false, new byte[0]));
                for (var e = 0; e < count; e++) {
                    var type = types[random.nextInt(types.length)];
                    var payload = new byte[type == Obus.TEMPORAL_DELIMITER ? 0 : random.nextInt(40)];
                    random.nextBytes(payload);
                    var element = new byte[payload.length + 1];
                    element[0] = (byte) (type << 3);
                    System.arraycopy(payload, 0, element, 1, payload.length);
                    elements.add(element);
                    if (type != Obus.TEMPORAL_DELIMITER && type != Obus.TILE_LIST) {
                        expected.writeBytes(obu(type, 0, 0, false, payload));
                    }
                }
                // Split one element at a random byte, so the unit spans two packets
                var split = random.nextInt(count);
                var at = 1 + random.nextInt(elements.get(split).length);
                var head = new ByteArrayOutputStream();
                var continues = at < elements.get(split).length;
                head.write(continues ? 0x40 : 0x00);
                for (var e = 0; e <= split; e++) {
                    var element = e == split ? Arrays.copyOf(elements.get(e), at) : elements.get(e);
                    Obus.writeLeb128(head, element.length);
                    head.writeBytes(element);
                }
                var tail = new ByteArrayOutputStream();
                tail.write(continues ? 0x80 : 0x00);
                if (continues) {
                    var rest = Arrays.copyOfRange(elements.get(split), at, elements.get(split).length);
                    Obus.writeLeb128(tail, rest.length);
                    tail.writeBytes(rest);
                }
                for (var e = split + 1; e < count; e++) {
                    Obus.writeLeb128(tail, elements.get(e).length);
                    tail.writeBytes(elements.get(e));
                }
                var packets = new ArrayList<RtpPacket>();
                var tailed = tail.size() > 1;
                packets.add(packet(45, !tailed, 1, 0, ByteBuffer.wrap(head.toByteArray())));
                if (tailed) {
                    packets.add(packet(45, true, 2, 0, ByteBuffer.wrap(tail.toByteArray())));
                }
                var assembled = TestPackets.assemble(depacketizer, packets).toByteArray();
                var round = i;
                assertArrayEquals(expected.toByteArray(), assembled, () -> "iteration " + round);
            }
        }

        @Test
        @DisplayName("rejects broken continuity, mismatched W and empty elements")
        void rejects() {
            var depacketizer = FORMAT.depacketizer();
            assertThrows(PayloadFormatException.class,
                    () -> TestPackets.assemble(depacketizer, List.of(packet(45, true, 1, 0, bytes(0x90, 0x30, 1)))));
            assertThrows(PayloadFormatException.class,
                    () -> TestPackets.assemble(depacketizer, List.of(packet(45, true, 1, 0, bytes(0x50, 0x30, 1)))));
            assertFalse(TestPackets.valid(depacketizer, packet(45, true, 1, 0, bytes(0x20, 1, 0x30))));
            assertFalse(TestPackets.valid(depacketizer, packet(45, true, 1, 0, bytes(0x00, 0, 0x30))));
            assertFalse(TestPackets.valid(depacketizer, packet(45, true, 1, 0, bytes(0x88, 0x30))));
            var first = packet(45, false, 1, 0, bytes(0x50, 0x30, 1));
            var unrelated = packet(45, true, 2, 0, bytes(0x10, 0x30, 1));
            assertThrows(PayloadFormatException.class, () -> TestPackets.assemble(depacketizer, List.of(first, unrelated)));
            assertThrows(IllegalArgumentException.class, () -> FORMAT.packetizer().packetize(
                    EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(obu(2, 0, 0, false, new byte[0])), 0, true)));
        }
    }

    @Nested
    @DisplayName("dependency descriptor")
    class Descriptor {
        /// A reader that decodes a test encoding: flags byte (start, end, structure), 16-bit frame number, then one
        /// frame difference per byte.
        private static final VideoDepacketizer.DescriptorReader READER = (value, latest) -> {
            if (value.remaining() < 3) {
                throw new RtpFormatException("short");
            }
            var position = value.position();
            var flags = value.get(position) & 0xFF;
            var number = value.getShort(position + 1) & 0xFFFF;
            var diffs = new ArrayList<Integer>();
            for (var i = position + 3; i < value.limit(); i++) {
                diffs.add(value.get(i) & 0xFF);
            }
            return new DependencyDescriptor((flags & 0x80) != 0, (flags & 0x40) != 0, 0, number, Optional.empty(),
                    java.util.OptionalLong.empty(), 0, 0, List.of(), diffs, List.of());
        };

        @Test
        @DisplayName("takes boundaries, frame ids and dependencies from the descriptor")
        void boundaries() throws PayloadFormatException {
            var depacketizer = new VideoDepacketizer(new Av1Depacketizer(Codec.av1()), OptionalInt.of(4), READER,
                    Optional.empty());
            var unit = obu(6, 0, 0, false, framePayload(10, false, 1));
            var payload = FORMAT.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(unit), 0,
                    false)).getFirst();
            var start = packet(45, false, 10, 0, 1, payload.payload(), Map.of(4, new byte[]{(byte) 0x80, 0, 9, 1, 3}),
                    List.of());
            var boundaries = TestPackets.parse(depacketizer, start);
            assertTrue(boundaries.frameStart() && boundaries.explicitStart());
            assertFalse(boundaries.frameEnd());
            var frame = TestPackets.assemble(depacketizer, List.of(start));
            var id = frame.metadata().frameId().orElseThrow();
            assertEquals(List.of(id - 1, id - 3), frame.metadata().dependencies());
            var next = packet(45, true, 11, 0, 1, payload.payload(), Map.of(4, new byte[]{(byte) 0xC0, 0, 10, 1}),
                    List.of());
            assertEquals(OptionalLong.of(id + 1), TestPackets.assemble(depacketizer, List.of(next)).metadata().frameId());
            var malformed = packet(45, true, 12, 0, 1, payload.payload(), Map.of(4, new byte[]{1}), List.of());
            assertFalse(TestPackets.parse(depacketizer, malformed).explicitStart());
            var bare = packet(45, true, 13, 0, payload.payload());
            assertTrue(TestPackets.valid(depacketizer, bare));
        }

        @Test
        @DisplayName("lets the passthrough format group frames by descriptor")
        void passthrough() throws PayloadFormatException {
            var generic = new GenericFormat(Codec.of("video/x-custom", 90000));
            var base = generic.depacketizer();
            var wrapped = new VideoDepacketizer(new GenericDepacketizer(generic.codec()), OptionalInt.of(2), READER,
                    Optional.empty());
            var start = packet(127, false, 1, 0, 1, bytes(1, 2), Map.of(2, new byte[]{(byte) 0x80, 0, 1}), List.of());
            assertTrue(TestPackets.parse(wrapped, start).frameStart());
            assertFalse(TestPackets.parse(base, start).frameStart());
            var frame = TestPackets.assemble(wrapped, List.of(start));
            assertTrue(frame.metadata() instanceof GenericFrameMetadata metadata && metadata.frameId().isPresent());
            assertTrue(generic.depacketizer(DepacketizerConfig.none().withDependencyDescriptorExtensionId(2))
                    instanceof VideoDepacketizer);
        }
    }

    @Test
    @DisplayName("passes opaque frames through, split by the payload size and closed by the marker")
    void generic() throws PayloadFormatException {
        var generic = new GenericFormat(Codec.of("video/x-custom", 90000));
        var data = new byte[2500];
        // seed: filler the generic format does not read
        new Random(1).nextBytes(data);
        var payloads = generic.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 5, false));
        assertEquals(3, payloads.size());
        assertTrue(payloads.getLast().marker());
        var rtp = packets(payloads, 127, 1, 5);
        assertFalse(TestPackets.parse(generic.depacketizer(), rtp.getFirst()).frameStart());
        assertTrue(TestPackets.parse(generic.depacketizer(), rtp.getLast()).frameEnd());
        assertArrayEquals(data, TestPackets.assemble(generic.depacketizer(), rtp).toByteArray());
        assertFalse(generic.isKeyFrame(rtp.getFirst().payload()));
        assertTrue(generic.timestampDuration(rtp.getFirst().payload()).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> generic.packetizer().packetize(
                EncodedFrame.of(MediaKind.AUDIO, bytes(1), 0, true)));
    }

    @Test
    @DisplayName("survives random payloads: parse and assemble only throw PayloadFormatException")
    void fuzz() {
        var random = FuzzInputs.random(1);
        for (var i = 0; i < FuzzInputs.iterations(5000); i++) {
            var depacketizer = FORMAT.depacketizer();
            var run = new ArrayList<RtpPacket>();
            var count = 1 + random.nextInt(3);
            for (var p = 0; p < count; p++) {
                var data = new byte[random.nextInt(30)];
                random.nextBytes(data);
                run.add(packet(45, p == count - 1, p, 0, ByteBuffer.wrap(data)));
                TestPackets.valid(depacketizer, run.getLast());
                FORMAT.isKeyFrame(ByteBuffer.wrap(data));
            }
            try {
                TestPackets.assemble(depacketizer, run);
            } catch (PayloadFormatException expected) {
                // Malformed input is reported this way and only this way.
            }
        }
    }

    /// What a reference parse of the aggregation header and every element finds in one packet, to check the parse
    /// against.
    ///
    /// @param start    whether the packet starts a frame
    /// @param keyFrame whether it belongs to a key frame
    /// @param spatial  the spatial layer
    /// @param temporal the temporal layer
    private record Reference(boolean start, boolean keyFrame, int spatial, int temporal) {
        /// {@return what a parsed packet says, in the same form}
        static Reference of(ParsedPacket parsed) {
            assertFalse(parsed.explicitStart());
            assertEquals(parsed.packet().marker(), parsed.frameEnd());
            return new Reference(parsed.frameStart(), parsed.keyFrame(), parsed.spatialId(), parsed.temporalId());
        }
    }

    /// {@return what a reference parse of the aggregation header and every element finds in a packet, or empty when
    /// the packet is malformed}
    private static Optional<Reference> referenceParse(RtpPacket packet) {
        var payload = packet.payload();
        if (payload.remaining() < 2) {
            return Optional.empty();
        }
        var header = payload.get(0) & 0xFF;
        var count = (header >>> 4) & 0x03;
        var newSequence = (header & 0x08) != 0;
        var continuation = (header & 0x80) != 0;
        if (newSequence && continuation) {
            return Optional.empty();
        }
        var elements = new ArrayList<ByteBuffer>();
        var offset = 1;
        while (offset < payload.limit()) {
            int length;
            if (count != 0 && elements.size() == count - 1) {
                length = payload.limit() - offset;
            } else {
                long value;
                try {
                    var field = Obus.readLeb128(payload, offset, payload.limit());
                    value = Obus.leb128Value(field);
                    offset += Obus.leb128Width(field);
                } catch (PayloadFormatException exception) {
                    return Optional.empty();
                }
                if (value > payload.limit() - offset) {
                    return Optional.empty();
                }
                length = (int) value;
            }
            if (length == 0) {
                return Optional.empty();
            }
            elements.add(payload.slice(offset, length));
            offset += length;
        }
        if (elements.isEmpty() || count != 0 && elements.size() != count) {
            return Optional.empty();
        }
        var keyFrame = newSequence;
        var start = false;
        var temporal = 0;
        var spatial = 0;
        if (!continuation) {
            // Temporal delimiters a sender kept start the temporal unit but say nothing else about it
            var index = 0;
            while (index + 1 < elements.size() && ((elements.get(index).get(0) >>> 3) & 0x0F) == Obus.TEMPORAL_DELIMITER) {
                index++;
            }
            var first = elements.get(index);
            var obuHeader = first.get(0) & 0xFF;
            var type = (obuHeader >>> 3) & 0x0F;
            keyFrame |= type == Obus.SEQUENCE_HEADER;
            start = newSequence || index > 0 || type == Obus.TEMPORAL_DELIMITER || type == Obus.SEQUENCE_HEADER
                    || type == Obus.FRAME_HEADER || type == Obus.FRAME;
            if ((obuHeader & 0x04) != 0 && first.remaining() > 1) {
                var ext = first.get(1) & 0xFF;
                temporal = ext >>> 5;
                spatial = (ext >>> 3) & 0x03;
            }
        }
        return Optional.of(new Reference(start, keyFrame, spatial, temporal));
    }

    @Test
    @DisplayName("parses random aggregations into the boundaries a reference parse finds")
    void parseFuzz() {
        var random = FuzzInputs.random(77);
        var depacketizer = FORMAT.depacketizer();
        for (var i = 0; i < FuzzInputs.iterations(50_000); i++) {
            var out = new ByteArrayOutputStream();
            out.write(random.nextInt(256));
            var elements = random.nextInt(4);
            for (var e = 0; e < elements; e++) {
                var length = random.nextInt(6) == 0 ? 0 : 1 + random.nextInt(random.nextBoolean() ? 4 : 200);
                if (random.nextInt(4) != 0) {
                    var written = length + (random.nextInt(10) == 0 ? random.nextInt(3) - 1 : 0);
                    if (random.nextInt(5) == 0) {
                        writePaddedLeb128(out, written, Obus.leb128Size(written) + 1 + random.nextInt(3));
                    } else {
                        Obus.writeLeb128(out, written);
                    }
                }
                var element = new byte[length];
                random.nextBytes(element);
                out.writeBytes(element);
            }
            if (random.nextInt(8) == 0) {
                out.writeBytes(new byte[]{(byte) 0x80, (byte) 0x80});
            }
            var packet = packet(45, random.nextBoolean(), i & 0xFFFF, 0, ByteBuffer.wrap(out.toByteArray()));
            var parsed = TestPackets.valid(depacketizer, packet)
                    ? Optional.of(Reference.of(TestPackets.parse(depacketizer, packet))) : Optional.<Reference>empty();
            assertEquals(referenceParse(packet), parsed, () -> "for " + packet);
        }
    }

    @Test
    @DisplayName("parses a packet into the bounds of its elements without a view of each")
    void parseAllocation() {
        var unit = concat(obu(6, 1, 0, true, framePayload(300, false, 3)), obu(5, 0, 0, false, new byte[]{1, 2}),
                obu(15, 0, 0, false, new byte[]{9}));
        var rtp = packets(FORMAT.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(unit), 0, false)
                .withMetadata(Av1FrameMetadata.none())), 45, 7, 0);
        assertEquals(1, rtp.size());
        var packet = rtp.getFirst();
        var depacketizer = FORMAT.depacketizer();
        assertTrue(TestPackets.parse(depacketizer, packet).frameStart());
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var sink = 0;
        for (var i = 0; i < 50_000; i++) {
            sink += TestPackets.parse(depacketizer, packet).temporalId();
        }
        var before = threads.getCurrentThreadAllocatedBytes();
        for (var i = 0; i < 10_000; i++) {
            sink += TestPackets.parse(depacketizer, packet).temporalId();
        }
        var perCall = (threads.getCurrentThreadAllocatedBytes() - before) / 10_000.0;
        assertEquals(60_000, sink);
        // The parsed packet, the aggregation record, its array of bounds and the payload view the packet hands out;
        // a list of one slice per element, as assembly used to build, would add 200
        assertTrue(perCall <= 160, "parse allocated " + perCall + " bytes per call");
    }
    @Test
    @DisplayName("hands out each packet's frame OBU bytes as a view of the frame, not a copy")
    void packetizeSharesFrameBytes() throws PayloadFormatException {
        var payload = framePayload(5000, false, 21);
        var unit = concat(obu(2, 0, 0, false, new byte[0]), obu(6, 0, 0, false, payload));
        var payloads = FORMAT.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(unit), 0,
                false));
        assertTrue(payloads.size() > 1);
        var bodies = 0;
        for (var packet : payloads) {
            // The aggregation header, a leb128 length and at most the OBU header sit before the body
            assertTrue(packet.header().remaining() <= 4, () -> "header of " + packet);
            bodies += packet.body().remaining();
        }
        assertEquals(payload.length, bodies);
        Arrays.fill(unit, (byte) 0x7E);
        for (var packet : payloads) {
            var body = packet.body();
            while (body.hasRemaining()) {
                assertEquals(0x7E, body.get());
            }
        }
    }

    @Test
    @DisplayName("packetizes a frame allocating less than the frame's own size")
    void packetizeAllocatesBelowFrameSize() {
        var unit = concat(obu(2, 0, 0, false, new byte[0]), obu(6, 0, 0, false, framePayload(5000, false, 22)));
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(unit), 0, false)
                .withMetadata(Av1FrameMetadata.none());
        var packetizer = FORMAT.packetizer();
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var sink = 0;
        for (var i = 0; i < 20_000; i++) {
            sink += packetizer.packetize(frame).size();
        }
        var before = threads.getCurrentThreadAllocatedBytes();
        for (var i = 0; i < 5_000; i++) {
            sink += packetizer.packetize(frame).size();
        }
        var perCall = (threads.getCurrentThreadAllocatedBytes() - before) / 5_000.0;
        assertTrue(sink > 0);
        // Copying the frame OBU even once costs its 5,000 bytes; the packet headers, payload records and views of
        // the five packets come to about 2,000
        assertTrue(perCall < 5000, "packetize allocated " + perCall + " bytes per call");
    }
}
