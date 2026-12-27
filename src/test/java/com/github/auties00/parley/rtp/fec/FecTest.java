package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers RTX wrapping, RED encoding and decoding, and ULPFEC and FlexFEC recovery under random loss.
@DisplayName("repair formats")
class FecTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final long SSRC = 0x11223344L;

    static RtpPacket media(Random random, int sequence, boolean extension) throws RtpFormatException {
        var payload = new byte[random.nextInt(1, 300)];
        random.nextBytes(payload);
        var writer = RtpPacketWriter.into(ByteBuffer.allocate(512)).payloadType(96).ssrc(SSRC).sequence(sequence)
                .timestamp(90_000L * sequence & 0xFFFFFFFFL).marker(random.nextInt(5) == 0)
                .padding(random.nextInt(6) == 0 ? random.nextInt(1, 20) : 0).payload(ByteBuffer.wrap(payload));
        if (extension) {
            writer.extension(3, ByteBuffer.wrap(new byte[]{(byte) sequence, 7}));
        }
        if (random.nextBoolean()) {
            writer.csrcs(List.of(5L, 6L));
        }
        return RtpPacket.parse(writer.finish()).copy();
    }

    static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }

    @Nested
    @DisplayName("RTX")
    class RtxFormat {
        @Test
        @DisplayName("prefixes the original sequence number and restores the original packet")
        void roundTrip() throws RtpFormatException {
            // seed: a fixture packet
            var original = media(new Random(1), 4660, true);
            var payload = Rtx.payloadOf(original);
            assertEquals(0x1234, payload.getShort(0) & 0xFFFF);
            var rtx = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(600)).payloadType(97).ssrc(99)
                    .sequence(7).timestamp(original.timestamp()).marker(original.marker())
                    .extension(3, original.extension(3).orElseThrow()).payload(payload).finish());
            assertEquals(4660, Rtx.originalSequence(rtx));
            var restored = Rtx.restore(rtx, 96, SSRC);
            assertEquals(96, restored.payloadType());
            assertEquals(SSRC, restored.ssrc());
            assertEquals(4660, restored.sequence());
            assertEquals(original.timestamp(), restored.timestamp());
            assertArrayEquals(bytes(original.payload()), bytes(restored.payload()));
            assertArrayEquals(bytes(original.extension(3).orElseThrow()), bytes(restored.extension(3).orElseThrow()));
        }

        @Test
        @DisplayName("rejects a payload without the original sequence number")
        void tooShort() throws RtpFormatException {
            var rtx = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payload(ByteBuffer.allocate(1))
                    .finish());
            assertThrows(RtpFormatException.class, () -> Rtx.restore(rtx, 96, 1));
        }
    }

    @Nested
    @DisplayName("RED")
    class RedFormat {
        @Test
        @DisplayName("encodes the RFC 2198 example layout")
        void vector() throws RtpFormatException {
            var payload = Red.encode(List.of(new Red.Redundant(0, 160, ByteBuffer.wrap(new byte[]{1, 2}))), 111,
                    ByteBuffer.wrap(new byte[]{3}));
            assertEquals("80028002" + "6f" + "0102" + "03", HEX.formatHex(bytes(payload)));
            var blocks = Red.decode(payload, 1000);
            assertEquals(2, blocks.size());
            assertEquals(840, blocks.get(0).timestamp());
            assertEquals(0, blocks.get(0).payloadType());
            assertArrayEquals(new byte[]{1, 2}, bytes(blocks.get(0).data()));
            assertTrue(blocks.get(1).primary());
            assertEquals(111, blocks.get(1).payloadType());
            assertArrayEquals(new byte[]{3}, bytes(blocks.get(1).data()));
        }

        @ParameterizedTest
        @ValueSource(ints = {-1, 128, 200, 255, 256, 1 << 20})
        @DisplayName("rejects a payload type the 7-bit block field cannot carry, so every encoded header reads back")
        void payloadTypeRange(int payloadType) throws RtpFormatException {
            var data = ByteBuffer.wrap(new byte[]{1, 2, 3, 4, 5});
            assertThrows(IllegalArgumentException.class, () -> new Red.Redundant(payloadType, 160, data));
            assertThrows(IllegalArgumentException.class, () -> Red.encode(List.of(), payloadType, data));
            assertThrows(IllegalArgumentException.class, () -> Red.encodeHeader(List.of(), payloadType));
            var encoder = new RedEncoder(2, 1300);
            encoder.encode(111, 0, data);
            assertThrows(IllegalArgumentException.class, () -> encoder.encode(payloadType, 960, data));
            assertThrows(IllegalArgumentException.class, () -> encoder.encodeHeader(payloadType, 960, data));
            var destination = ByteBuffer.allocate(64);
            assertThrows(IllegalArgumentException.class,
                    () -> encoder.writeHeader(payloadType, 960, data.remaining(), destination));
            assertEquals(0, destination.position(), "a rejected header wrote bytes");
            assertThrows(IllegalArgumentException.class,
                    () -> encoder.remember(payloadType, 960, ByteBuffer.allocate(0), data));
            // The rejected calls left the history as it was: the next frame repeats only the first one
            var blocks = Red.decode(encoder.encode(111, 960, data), 960);
            assertEquals(2, blocks.size());
            assertEquals(0, blocks.getFirst().timestamp());
            assertThrows(IllegalArgumentException.class, () -> new Red.Redundant(0, -1, data));
            assertThrows(IllegalArgumentException.class, () -> new Red.Redundant(0, 1 << 14, data)); // RFC 2198: a 14-bit offset
            assertThrows(NullPointerException.class, () -> new Red.Redundant(0, 0, null));
        }

        @Test
        @DisplayName("reads back every payload type the encoders accept, at the edges of the 7-bit field")
        void payloadTypeEdges() throws RtpFormatException {
            for (var payloadType : new int[]{0, 1, 63, 64, 126, 127}) {
                var payload = Red.encode(List.of(new Red.Redundant(payloadType, (1 << 14) - 1,
                        ByteBuffer.wrap(new byte[]{9}))), 127 - payloadType, ByteBuffer.wrap(new byte[]{7}));
                var blocks = Red.decode(payload, 1L << 20);
                assertEquals(2, blocks.size());
                assertEquals(payloadType, blocks.get(0).payloadType());
                assertEquals((1L << 20) - ((1 << 14) - 1), blocks.get(0).timestamp());
                assertEquals(127 - payloadType, blocks.get(1).payloadType());
                assertArrayEquals(new byte[]{7}, bytes(blocks.get(1).data()));
            }
        }

        @Test
        @DisplayName("repeats the previous frames up to the distance")
        void encoder() throws RtpFormatException {
            var encoder = new RedEncoder(2, 1300);
            for (var i = 0; i < 5; i++) {
                var payload = encoder.encode(111, 960L * i, ByteBuffer.wrap(new byte[]{(byte) i}));
                var blocks = Red.decode(payload, 960L * i);
                assertEquals(Math.min(i, 2) + 1, blocks.size());
                for (var b = 0; b < blocks.size(); b++) {
                    var frame = i - (blocks.size() - 1 - b);
                    assertEquals(960L * frame, blocks.get(b).timestamp());
                    assertEquals(frame, blocks.get(b).data().get(0));
                }
            }
        }

        @Test
        @DisplayName("leaves out a redundant frame that would take the payload past its largest size")
        void budget() throws RtpFormatException {
            var encoder = new RedEncoder(1, 1300);
            // Two 1020-byte frames would make a 2045-byte payload, past the 2048-byte packet receivers accept once
            // the RTP header and the SRTP tag are added
            for (var i = 0; i < 4; i++) {
                var frame = ByteBuffer.wrap(new byte[1020]);
                frame.put(0, (byte) i);
                var payload = encoder.encode(111, 960L * i, frame);
                assertEquals(1021, payload.remaining(), "frame " + i);
                var blocks = Red.decode(payload, 960L * i);
                assertEquals(1, blocks.size());
                assertEquals(i, blocks.getFirst().data().get(0));
            }
            // A small frame after a large one still carries it when both fit
            var payload = encoder.encode(111, 960L * 4, ByteBuffer.wrap(new byte[100]));
            assertEquals(1 + 4 + 1020 + 100, payload.remaining());
            assertEquals(2, Red.decode(payload, 960L * 4).size());
        }

        @Test
        @DisplayName("repeats the newest earlier frames first, skipping one that does not fit in the room left")
        void budgetNewestFirst() throws RtpFormatException {
            var encoder = new RedEncoder(3, 1300);
            int[] sizes = {200, 600, 700};
            for (var i = 0; i < sizes.length; i++) {
                var frame = ByteBuffer.wrap(new byte[sizes[i]]);
                frame.put(0, (byte) i);
                encoder.encode(111, 960L * i, frame);
            }
            // Room for 1300 - 1 - 300 = 999 bytes of blocks: the 700-byte frame (704), then not the 600-byte one
            // (604), then the 200-byte one (204)
            var frame = ByteBuffer.wrap(new byte[300]);
            var header = encoder.encodeHeader(111, 960L * 3, frame);
            var payload = ByteBuffer.allocate(header.remaining() + frame.remaining()).put(header).put(frame).flip();
            assertTrue(payload.remaining() <= 1300);
            var blocks = Red.decode(payload, 960L * 3);
            assertEquals(3, blocks.size());
            assertEquals(0, blocks.get(0).data().get(0));
            assertEquals(200, blocks.get(0).data().remaining());
            assertEquals(2, blocks.get(1).data().get(0));
            assertEquals(700, blocks.get(1).data().remaining());
            assertTrue(blocks.get(2).primary());
        }

        @Test
        @DisplayName("keeps every payload within its largest size for random frame sizes and budgets")
        void budgetRandom() throws RtpFormatException {
            var random = FuzzInputs.random(0x4ED0L);
            for (var round = FuzzInputs.iterations(200); round > 0; round--) {
                var budget = random.nextInt(64, 2000);
                var encoder = new RedEncoder(random.nextInt(0, 9), budget);
                for (var i = 0; i < 20; i++) {
                    var frame = ByteBuffer.wrap(new byte[random.nextInt(1, 1300)]);
                    random.nextBytes(frame.array());
                    var payload = encoder.encode(111, 960L * i, frame);
                    var blocks = Red.decode(payload, 960L * i);
                    if (blocks.size() > 1) {
                        assertTrue(payload.remaining() <= budget, payload.remaining() + " > " + budget);
                    } else {
                        assertEquals(1 + frame.capacity(), payload.remaining());
                    }
                    assertEquals(frame.rewind(), blocks.getLast().data());
                }
            }
        }

        @Test
        @DisplayName("rejects truncated payloads and throws nothing else on random bytes")
        void malformed() {
            assertThrows(RtpFormatException.class, () -> Red.decode(ByteBuffer.wrap(HEX.parseHex("8000")), 0));
            assertThrows(RtpFormatException.class, () -> Red.decode(ByteBuffer.wrap(HEX.parseHex("800003ff6f")), 0));
            assertThrows(RtpFormatException.class, () -> Red.decode(ByteBuffer.allocate(0), 0));
            var random = FuzzInputs.random(0xFEC0L);
            for (var i = FuzzInputs.iterations(5_000); i > 0; i--) {
                var data = new byte[random.nextInt(40)];
                random.nextBytes(data);
                try {
                    Red.decode(ByteBuffer.wrap(data), random.nextLong(1L << 32));
                } catch (RtpFormatException expected) {
                    // malformed payloads are reported, never anything else
                }
            }
        }

        /// The block list of a RED payload as RFC 2198 lays it out, read the straightforward way: the reference the
        /// layout parse is checked against.
        private static List<Red.Block> reference(ByteBuffer payload, long timestamp) throws RtpFormatException {
            var buffer = payload.duplicate();
            var headers = new ArrayList<int[]>();
            while (true) {
                if (!buffer.hasRemaining()) {
                    throw new RtpFormatException("no primary");
                }
                var first = buffer.get() & 0xFF;
                if ((first & 0x80) == 0) {
                    headers.add(new int[]{first, 0, -1});
                    break;
                }
                if (buffer.remaining() < 3) {
                    throw new RtpFormatException("truncated");
                }
                var rest = (buffer.get() & 0xFF) << 16 | (buffer.get() & 0xFF) << 8 | buffer.get() & 0xFF;
                headers.add(new int[]{first & 0x7F, rest >>> 10, rest & 0x3FF});
            }
            var blocks = new ArrayList<Red.Block>();
            for (var header : headers) {
                var length = header[2] < 0 ? buffer.remaining() : header[2];
                if (length > buffer.remaining()) {
                    throw new RtpFormatException("overrun");
                }
                blocks.add(new Red.Block(header[0], (timestamp - header[1]) & 0xFFFFFFFFL,
                        buffer.slice(buffer.position(), length), header[2] < 0));
                buffer.position(buffer.position() + length);
            }
            return blocks;
        }

        @Test
        @DisplayName("parses random payloads at any offset of a larger buffer as the block list reads them")
        void layoutFuzz() {
            var random = FuzzInputs.random(0x4ED1L);
            var layout = new Red.Layout();
            for (var round = FuzzInputs.iterations(20_000); round > 0; round--) {
                byte[] payload;
                if (random.nextBoolean()) {
                    var redundant = new ArrayList<Red.Redundant>();
                    for (var i = random.nextInt(6); i > 0; i--) {
                        var data = new byte[random.nextInt(40)];
                        random.nextBytes(data);
                        redundant.add(new Red.Redundant(random.nextInt(128), random.nextInt(1 << 14),
                                ByteBuffer.wrap(data)));
                    }
                    var primary = new byte[random.nextInt(60)];
                    random.nextBytes(primary);
                    payload = bytes(Red.encode(redundant, random.nextInt(128), ByteBuffer.wrap(primary)));
                    if (payload.length > 0 && random.nextInt(3) == 0) {
                        payload[random.nextInt(payload.length)] ^= (byte) (1 << random.nextInt(8));
                    }
                } else {
                    payload = new byte[random.nextInt(48)];
                    random.nextBytes(payload);
                }
                var prefix = random.nextInt(16);
                var buffer = ByteBuffer.allocate(prefix + payload.length + random.nextInt(16));
                random.nextBytes(buffer.array());
                buffer.put(prefix, payload);
                var timestamp = random.nextLong(1L << 32);
                List<Red.Block> expected;
                try {
                    expected = reference(ByteBuffer.wrap(payload), timestamp);
                } catch (RtpFormatException malformed) {
                    expected = null;
                }
                try {
                    var count = layout.parse(buffer, prefix, prefix + payload.length);
                    assertTrue(expected != null, "parsed a payload the reference refuses");
                    assertEquals(expected.size(), count);
                    assertEquals(count, layout.count());
                    for (var i = 0; i < count; i++) {
                        var block = expected.get(i);
                        assertEquals(block.payloadType(), layout.payloadType(i));
                        assertEquals(block.timestamp(), layout.timestamp(i, timestamp));
                        assertEquals(block.data(), buffer.slice(layout.start(i), layout.length(i)));
                    }
                } catch (RtpFormatException exception) {
                    assertEquals(null, expected, "refused a payload the reference parses");
                    assertEquals(0, layout.count());
                }
                try {
                    var decoded = Red.decode(ByteBuffer.wrap(payload), timestamp);
                    assertEquals(expected, decoded);
                } catch (RtpFormatException exception) {
                    assertEquals(null, expected);
                }
            }
        }

        @Test
        @DisplayName("parses a single-block and a redundant payload into a reused layout without allocating")
        void layoutAllocation() throws RtpFormatException {
            var single = ByteBuffer.allocate(1001).put(0, (byte) 100);
            var redundant = Red.encode(List.of(new Red.Redundant(111, 960, ByteBuffer.allocate(120))), 111,
                    ByteBuffer.allocate(120));
            var layout = new Red.Layout();
            var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
            var thread = Thread.currentThread().threadId();
            var sum = 0L;
            for (var index = 0; index < 50_000; index++) {
                sum += layout.parse(single, 0, single.limit()) + layout.parse(redundant, 0, redundant.limit());
            }
            var calls = 200_000;
            var before = bean.getThreadAllocatedBytes(thread);
            for (var index = 0; index < calls; index++) {
                sum += layout.parse(single, 0, single.limit()) + layout.parse(redundant, 0, redundant.limit());
                sum += layout.start(layout.count() - 1);
            }
            var perCall = (double) (bean.getThreadAllocatedBytes(thread) - before) / calls;
            assertTrue(sum > 0);
            assertTrue(perCall < 1, "a layout parse allocates " + perCall + " bytes");
        }
    }

    @Nested
    @DisplayName("FEC")
    class Fec {
        @ParameterizedTest
        @EnumSource(FecFormat.class)
        @DisplayName("drops a repair payload that misses no packet without copying its parity body")
        void nothingMissingAllocatesNothing(FecFormat format) throws RtpFormatException {
            // seed: fixture packets; the test measures allocation, not content
            var random = new Random(11);
            var packets = new ArrayList<RtpPacket>();
            for (var i = 0; i < 10; i++) {
                var payload = new byte[1100];
                random.nextBytes(payload);
                packets.add(RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(1200)).payloadType(96)
                        .ssrc(SSRC).sequence(i).timestamp(3000L * i).payload(ByteBuffer.wrap(payload)).finish()));
            }
            var encoder = new FecEncoder(format, SSRC, 50);
            packets.forEach(encoder::add);
            var repairs = encoder.flush();
            var decoder = new FecDecoder(format, SSRC);
            packets.forEach(decoder::addMedia);
            var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
            var thread = Thread.currentThread().threadId();
            for (var i = 0; i < 20_000; i++) {
                assertTrue(decoder.addFec(repairs.get(i % repairs.size())).isEmpty());
            }
            var calls = 20_000;
            var before = bean.getThreadAllocatedBytes(thread);
            for (var i = 0; i < calls; i++) {
                decoder.addFec(repairs.get(i % repairs.size()));
            }
            var perCall = (double) (bean.getThreadAllocatedBytes(thread) - before) / calls;
            assertEquals(40_000, decoder.discardedCount());
            // A copy of the parity body alone is about 1,100 bytes per payload
            assertTrue(perCall < 64, "a payload that misses no packet allocates " + perCall + " bytes");
        }

        @ParameterizedTest
        @EnumSource(FecFormat.class)
        @DisplayName("recovers any single loss of a fully protected frame")
        void singleLoss(FecFormat format) throws RtpFormatException {
            // seed: every single loss is tried, so the payloads are fixtures
            var random = new Random(42);
            var packets = new ArrayList<RtpPacket>();
            for (var i = 0; i < 10; i++) {
                packets.add(media(random, 65530 + i & 0xFFFF, i % 2 == 0));
            }
            for (var lost = 0; lost < packets.size(); lost++) {
                var encoder = new FecEncoder(format, SSRC, 10);
                packets.forEach(encoder::add);
                var fec = encoder.flush();
                assertEquals(1, fec.size());
                var decoder = new FecDecoder(format, SSRC);
                var recovered = new ArrayList<RtpPacket>();
                for (var i = 0; i < packets.size(); i++) {
                    if (i != lost) {
                        recovered.addAll(decoder.addMedia(packets.get(i)));
                    }
                }
                recovered.addAll(decoder.addFec(fec.getFirst()));
                assertEquals(1, recovered.size());
                assertArrayEquals(bytes(packets.get(lost).buffer()), bytes(recovered.getFirst().buffer()));
            }
        }

        @ParameterizedTest
        @EnumSource(FecFormat.class)
        @DisplayName("reads the stamped ranges as zero when only the later packets carry them")
        void stampedRangesFromALaterPacket(FecFormat format) throws RtpFormatException {
            // seed: fixture payloads; the stamped ranges are what the test varies
            var random = new Random(7);
            var packets = new ArrayList<byte[]>();
            for (var i = 0; i < 10; i++) {
                var payload = new byte[random.nextInt(1, 200)];
                random.nextBytes(payload);
                // The two bytes of extension 3 are what a sender stamps after computing its FEC, so they are zero here
                packets.add(bytes(RtpPacketWriter.into(ByteBuffer.allocate(512)).payloadType(96).ssrc(SSRC)
                        .sequence(100 + i).timestamp(3000L * i).extension(3, ByteBuffer.wrap(new byte[2]))
                        .payload(ByteBuffer.wrap(payload)).finish()));
            }
            // A one-byte header extension: 12 fixed bytes, 4 of extension header, the element header 0x31, the value
            var stamped = new int[]{17, 2};
            assertEquals(0x31, packets.getFirst()[16]);
            for (var lost : new int[]{1, 8}) {
                var encoder = new FecEncoder(format, SSRC, 10);
                for (var packet : packets) {
                    encoder.add(RtpPacket.parse(ByteBuffer.wrap(packet)));
                }
                var fec = encoder.flush();
                var decoder = new FecDecoder(format, SSRC);
                var recovered = new ArrayList<RtpPacket>();
                for (var i = 0; i < packets.size(); i++) {
                    if (i == lost) {
                        continue;
                    }
                    if (i < 3) {
                        recovered.addAll(decoder.addOwned(packets.get(i).clone()));
                    } else {
                        var received = packets.get(i).clone();
                        received[17] = (byte) (i + 1);
                        received[18] = (byte) 0xA5;
                        recovered.addAll(decoder.addShared(received, stamped));
                    }
                }
                recovered.addAll(decoder.addFec(fec.getFirst()));
                assertEquals(1, recovered.size(), "lost " + lost);
                assertArrayEquals(packets.get(lost), bytes(recovered.getFirst().buffer()), "lost " + lost);
            }
        }

        @ParameterizedTest
        @EnumSource(FecFormat.class)
        @DisplayName("recovers when the FEC packet arrives before the media")
        void fecFirst(FecFormat format) throws RtpFormatException {
            // seed: fixture packets of a fixed arrival order
            var random = new Random(7);
            var packets = List.of(media(random, 1, false), media(random, 2, true), media(random, 3, false));
            var encoder = new FecEncoder(format, SSRC, 30);
            packets.forEach(encoder::add);
            var fec = encoder.flush();
            assertEquals(1, fec.size());
            var decoder = new FecDecoder(format, SSRC);
            assertTrue(decoder.addFec(fec.getFirst()).isEmpty());
            assertTrue(decoder.addMedia(packets.get(0)).isEmpty());
            var recovered = decoder.addMedia(packets.get(2));
            assertEquals(1, recovered.size());
            assertArrayEquals(bytes(packets.get(1).buffer()), bytes(recovered.getFirst().buffer()));
            assertEquals(1, decoder.recoveredCount());
        }

        @ParameterizedTest
        @EnumSource(FecFormat.class)
        @DisplayName("recovers random losses with full protection across wide frames")
        void randomLoss(FecFormat format) throws RtpFormatException {
            var random = FuzzInputs.random(format.ordinal());
            for (var round = 0; round < FuzzInputs.iterations(30); round++) {
                var count = random.nextInt(2, format.maxProtected() + 20);
                var base = random.nextInt(65536);
                var packets = new ArrayList<RtpPacket>();
                for (var i = 0; i < count; i++) {
                    packets.add(media(random, (base + i) & 0xFFFF, random.nextBoolean()));
                }
                var encoder = new FecEncoder(format, SSRC, 50);
                packets.forEach(encoder::add);
                var fec = encoder.flush();
                var lost = new HashSet<Integer>();
                for (var i = 0; i < count; i++) {
                    if (random.nextInt(10) == 0) {
                        lost.add(i);
                    }
                }
                var decoder = new FecDecoder(format, SSRC);
                var recovered = new ArrayList<RtpPacket>();
                for (var i = 0; i < count; i++) {
                    if (!lost.contains(i)) {
                        recovered.addAll(decoder.addMedia(packets.get(i)));
                    }
                }
                for (var payload : fec) {
                    recovered.addAll(decoder.addFec(payload));
                }
                for (var packet : recovered) {
                    var index = (packet.sequence() - base) & 0xFFFF;
                    assertTrue(lost.contains(index));
                    assertArrayEquals(bytes(packets.get(index).buffer()), bytes(packet.buffer()));
                }
            }
        }

        @ParameterizedTest
        @EnumSource(FecFormat.class)
        @DisplayName("counts as discarded only the FEC payloads that recover nothing, and never lowers the count")
        void discarded(FecFormat format) throws RtpFormatException {
            // seed: fixture packets of a fixed arrival order
            var random = new Random(11);
            var decoder = new FecDecoder(format, SSRC);
            // A payload missing two packets waits, then recovers the last once the second arrives
            var waiting = List.of(media(random, 1, false), media(random, 2, true), media(random, 3, false));
            var encoder = new FecEncoder(format, SSRC, 30);
            waiting.forEach(encoder::add);
            assertTrue(decoder.addMedia(waiting.get(0)).isEmpty());
            assertTrue(decoder.addFec(encoder.flush().getFirst()).isEmpty());
            assertEquals(0, decoder.discardedCount());
            assertEquals(1, decoder.pendingCount());
            assertEquals(1, decoder.addMedia(waiting.get(1)).size());
            assertEquals(1, decoder.recoveredCount());
            assertEquals(0, decoder.discardedCount(), "the payload repaired a packet");
            assertEquals(0, decoder.pendingCount());
            // A payload whose packets all arrived repairs nothing
            var held = List.of(media(random, 4, false), media(random, 5, false), media(random, 6, false));
            held.forEach(decoder::addMedia);
            held.forEach(encoder::add);
            assertTrue(decoder.addFec(encoder.flush().getFirst()).isEmpty());
            assertEquals(1, decoder.discardedCount());
            // A payload whose packets never come leaves the window without repairing one
            var lost = List.of(media(random, 7, false), media(random, 8, false), media(random, 9, false));
            lost.forEach(encoder::add);
            assertTrue(decoder.addFec(encoder.flush().getFirst()).isEmpty());
            assertEquals(1, decoder.discardedCount(), "a waiting payload may still repair");
            assertTrue(decoder.addMedia(media(random, 9 + FecDecoder.MEDIA_WINDOW + 1, false)).isEmpty());
            assertEquals(2, decoder.discardedCount());
            assertEquals(0, decoder.pendingCount());
            // A malformed payload is discarded too
            assertThrows(RtpFormatException.class, () -> decoder.addFec(ByteBuffer.wrap(new byte[3])));
            assertEquals(3, decoder.discardedCount());
            assertEquals(1, decoder.recoveredCount());
        }

        @Test
        @DisplayName("ignores FlexFEC draft 03 packets protecting another SSRC")
        void otherSsrc() throws RtpFormatException {
            // seed: a fixture packet
            var random = new Random(3);
            var encoder = new FecEncoder(FecFormat.FLEXFEC_03, 1234, 100);
            var packet = media(random, 1, false);
            encoder.add(packet);
            var decoder = new FecDecoder(FecFormat.FLEXFEC_03, SSRC);
            assertTrue(decoder.addFec(encoder.flush().getFirst()).isEmpty());
        }

        @ParameterizedTest
        @EnumSource(FecFormat.class)
        @DisplayName("throws only RtpFormatException on random FEC payloads")
        void fuzz(FecFormat format) {
            var random = FuzzInputs.random(0xFEC1L + format.ordinal());
            for (var i = FuzzInputs.iterations(5_000); i > 0; i--) {
                var data = new byte[random.nextInt(60)];
                random.nextBytes(data);
                var decoder = new FecDecoder(format, SSRC);
                try {
                    decoder.addFec(ByteBuffer.wrap(data));
                } catch (RtpFormatException expected) {
                    // malformed payloads are reported, never anything else
                }
            }
        }

        @ParameterizedTest
        @EnumSource(FecFormat.class)
        @DisplayName("throws only RtpFormatException on mutated FEC payloads protecting the media the decoder holds")
        void recoveryFuzz(FecFormat format) throws RtpFormatException {
            var random = FuzzInputs.random(0xFEC8L + format.ordinal());
            for (var round = FuzzInputs.iterations(1_500); round > 0; round--) {
                var count = random.nextInt(2, 24);
                var base = random.nextInt(65536);
                var packets = new ArrayList<RtpPacket>();
                for (var i = 0; i < count; i++) {
                    packets.add(media(random, (base + i) & 0xFFFF, random.nextBoolean()));
                }
                var encoder = new FecEncoder(format, SSRC, 50);
                packets.forEach(encoder::add);
                var decoder = new FecDecoder(format, SSRC);
                for (var i = 0; i < count; i++) {
                    if (random.nextInt(4) != 0) {
                        decoder.addMedia(packets.get(i));
                    }
                }
                for (var fec : encoder.flush()) {
                    var data = new byte[fec.remaining() + random.nextInt(-Math.min(8, fec.remaining()), 9)];
                    fec.get(fec.position(), data, 0, Math.min(data.length, fec.remaining()));
                    for (var flips = random.nextInt(1, 6); flips > 0; flips--) {
                        // the header (length recovery, mask, base sequence) is where the parser reads fields from
                        var index = random.nextInt(Math.max(1, Math.min(data.length, 40)));
                        if (index < data.length) {
                            data[index] ^= (byte) (1 << random.nextInt(8));
                        }
                    }
                    try {
                        for (var recovered : decoder.addFec(ByteBuffer.wrap(data))) {
                            recovered.payload();
                            assertTrue(recovered.length() >= 12); // RFC 3550 section 5.1: the fixed header
                        }
                    } catch (RtpFormatException expected) {
                        // malformed payloads are reported, never anything else
                    }
                }
            }
        }
    }

    @Nested
    @DisplayName("ULPFEC over packets carried in RED")
    class RedCarried {
        /// {@return the plain packet and the RED packet wrapping it, with payload type 100 and the same header}
        static ByteBuffer[] pair(Random random, int sequence) {
            var payload = new byte[random.nextInt(1, 300)];
            random.nextBytes(payload);
            var buffers = new ByteBuffer[2];
            for (var red = 0; red < 2; red++) {
                var body = ByteBuffer.allocate(payload.length + red);
                if (red == 1) {
                    body.put((byte) 96);
                }
                body.put(payload).flip();
                var writer = RtpPacketWriter.into(ByteBuffer.allocate(512)).payloadType(red == 1 ? 100 : 96)
                        .ssrc(SSRC).sequence(sequence).timestamp(3000L * sequence)
                        .marker(sequence % 4 == 3).payload(body);
                if (sequence % 3 != 0) {
                    writer.extension(3, ByteBuffer.wrap(new byte[]{(byte) sequence, 7, 9}));
                }
                if (sequence % 2 == 0) {
                    writer.csrcs(List.of(5L, 6L));
                }
                var written = writer.finish();
                buffers[red] = ByteBuffer.wrap(bytes(written));
            }
            return buffers;
        }

        @Test
        @DisplayName("protects the packet a RED packet wraps exactly as the plain packet, read in place or copied")
        void sameParity() {
            var random = FuzzInputs.random(11);
            var plain = FecEncoder.create(FecFormat.ULPFEC, SSRC, 60);
            var wrapped = FecEncoder.create(FecFormat.ULPFEC, SSRC, 60);
            for (var batch = 0; batch < FuzzInputs.iterations(50); batch++) {
                for (var index = 0; index < 1 + random.nextInt(12); index++) {
                    var packets = pair(random, batch * 16 + index);
                    plain.add(packets[0]);
                    switch (random.nextInt(3)) {
                        case 0 -> wrapped.addOwnedRed(packets[1]);
                        case 1 -> wrapped.addRed(packets[1]);
                        default -> wrapped.add(packets[0]);
                    }
                }
                var expected = plain.flush();
                var actual = wrapped.flush();
                assertEquals(expected.size(), actual.size());
                for (var index = 0; index < expected.size(); index++) {
                    assertArrayEquals(bytes(expected.get(index)), bytes(actual.get(index)), "batch " + batch);
                }
            }
        }

        @Test
        @DisplayName("rejects a packet that is not RED of a primary block, and a FlexFEC encoder")
        void rejects() {
            // seed: fixture packets
            var packets = pair(new Random(3), 4);
            var flexfec = FecEncoder.create(FecFormat.FLEXFEC, SSRC, 50);
            assertThrows(IllegalStateException.class, () -> flexfec.addRed(packets[1]));
            var ulpfec = FecEncoder.create(FecFormat.ULPFEC, SSRC, 50);
            var redundant = packets[1].duplicate();
            // Two CSRCs and an 8-byte extension block end the header at byte 28; F=1 marks a redundant block
            redundant.put(28, (byte) (0x80 | 96));
            assertThrows(IllegalArgumentException.class, () -> ulpfec.addRed(redundant));
            assertThrows(IllegalArgumentException.class, () -> ulpfec.addRed(ByteBuffer.allocate(12)));
        }
    }
}
