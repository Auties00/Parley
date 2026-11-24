package com.github.auties00.parley.rtp.rtcp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the bounds RTCP parsing puts on peer-chosen counts: transport-wide feedback status counts, repeated NACK
/// sequence numbers and congestion control feedback metric counts, with a fuzz pass over each; and the bound the
/// constructors put on a packet's size, the 65536 words its length field describes.
@DisplayName("RTCP parsing bounds")
class RtcpBoundsTest {
    private static final HexFormat HEX = HexFormat.of();

    /// A 24-byte transport-wide feedback claiming `count` statuses in one run-length chunk of lost packets.
    private static ByteBuffer amplifying(int count) {
        return ByteBuffer.allocate(24).put((byte) 0x8F).put((byte) 205).putShort((short) 5).putInt(1).putInt(2)
                .putShort((short) 0).putShort((short) count).putInt(0).putShort((short) 0x1FFF).putShort((short) 0)
                .flip();
    }

    @Test
    @DisplayName("rejects transport-wide feedback reporting more than 0x7FFF packets (correctness-m2 probe)")
    void twccCount() throws RtcpFormatException {
        assertThrows(RtcpFormatException.class, () -> RtcpPacket.parseCompound(amplifying(0xFFFF)));
        assertThrows(RtcpFormatException.class, () -> RtcpPacket.parseCompound(amplifying(0x8000)));
        var parsed = (TransportFeedback) RtcpPacket.parseCompound(amplifying(0x1FFF)).getFirst();
        assertEquals(0x1FFF, parsed.results().size());
    }

    @Test
    @DisplayName("builds at most 0x7FFF results, the count its own parser accepts, and parses back what it builds")
    void twccBuildBound() throws RtcpFormatException {
        var full = TransportFeedback.builder(1, 2, 100, 5, 0).lost(TransportFeedback.MAX_STATUS_COUNT - 1)
                .received(250).build();
        assertEquals(TransportFeedback.MAX_STATUS_COUNT, full.results().size());
        assertEquals(full, RtcpPacket.parseCompound(RtcpPacket.encodeCompound(List.of(full), 0)).getFirst());
        // The probe of round 14 built 40,001 results, which the parser refused
        assertThrows(IllegalArgumentException.class, () -> TransportFeedback.builder(1, 2, 100, 5, 0).lost(40_000));
        var builder = TransportFeedback.builder(1, 2, 100, 5, 0).lost(TransportFeedback.MAX_STATUS_COUNT);
        assertThrows(IllegalArgumentException.class, () -> builder.received(250));
        assertThrows(IllegalArgumentException.class, () -> builder.lost(1));
        var tooMany = new ArrayList<TransportFeedback.PacketResult>();
        for (var i = 0; i <= TransportFeedback.MAX_STATUS_COUNT; i++) {
            tooMany.add(TransportFeedback.PacketResult.lost(i & 0xFFFF));
        }
        assertThrows(IllegalArgumentException.class, () -> new TransportFeedback(1, 2, 0, 0, 0, tooMany));
    }

    @Test
    @DisplayName("parses back every feedback the builder accepts, for random runs up to past the bound")
    void twccBuildFuzz() throws RtcpFormatException {
        var random = FuzzInputs.random(0x7FFF);
        for (var round = 0; round < FuzzInputs.iterations(300); round++) {
            var builder = TransportFeedback.builder(random.nextLong(1L << 32), random.nextLong(1L << 32),
                    random.nextInt(0x10000), random.nextInt(1 << 23), random.nextInt(256));
            var refused = false;
            var target = random.nextInt(1, 2 * TransportFeedback.MAX_STATUS_COUNT);
            while (builder.size() < target && !refused) {
                try {
                    if (random.nextBoolean()) {
                        builder.lost(random.nextInt(0, random.nextBoolean() ? 20 : 20_000));
                    } else {
                        builder.received(random.nextInt(-8_000_000, 8_000_000) / 250 * 250);
                    }
                } catch (IllegalArgumentException exception) {
                    refused = true;
                }
            }
            assertTrue(builder.size() <= TransportFeedback.MAX_STATUS_COUNT, "built " + builder.size());
            if (builder.size() == 0) {
                continue;
            }
            var built = builder.build();
            assertEquals(built, RtcpPacket.parseCompound(RtcpPacket.encodeCompound(List.of(built), 0)).getFirst());
        }
    }

    @Test
    @DisplayName("holds 32,767 lost packets from 32 bytes in arrays sized by the packet, visiting them as one run")
    void twccLostRuns() throws RtcpFormatException {
        var packet = ByteBuffer.allocate(32).put((byte) 0x8F).put((byte) 205).putShort((short) 7).putInt(1).putInt(2)
                .putShort((short) 0xFFF0).putShort((short) TransportFeedback.MAX_STATUS_COUNT).putInt(0);
        for (var chunk = 0; chunk < 5; chunk++) {
            packet.putShort((short) 0x1FFF);
        }
        var parsed = (TransportFeedback) RtcpPacket.parseCompound(packet.putShort((short) 0).flip()).getFirst();
        assertEquals(TransportFeedback.MAX_STATUS_COUNT, parsed.results().size());
        assertEquals(TransportFeedback.PacketResult.lost(0xFFF0 + 20 & 0xFFFF), parsed.results().get(20));
        var runs = new ArrayList<int[]>();
        parsed.forEachResult(new TransportFeedback.ResultVisitor() {
            @Override
            public void received(int transportSequence, long receiveDeltaMicros) {
                runs.add(new int[]{transportSequence, -1});
            }

            @Override
            public void lost(int firstTransportSequence, int count) {
                runs.add(new int[]{firstTransportSequence, count});
            }
        });
        assertEquals(1, runs.size());
        assertArrayEquals(new int[]{0xFFF0, TransportFeedback.MAX_STATUS_COUNT}, runs.getFirst());
        assertTrue(retainedArrayLength(parsed.results()) < 64, "the results hold arrays of "
                + retainedArrayLength(parsed.results()) + " elements");
    }

    @Test
    @DisplayName("parses random chunk and delta layouts consistently across the list, the visitor and re-encoding")
    void twccLayoutFuzz() throws RtcpFormatException {
        var random = FuzzInputs.random(0x51DE);
        for (var round = 0; round < FuzzInputs.iterations(5_000); round++) {
            var count = random.nextInt(1, 2_000);
            var body = ByteBuffer.allocate(16 + 8 * count + 64).putInt(1).putInt(2)
                    .putShort((short) random.nextInt(0x10000)).putShort((short) count).putInt(random.nextInt());
            var statuses = 0;
            var deltaBytes = 0;
            while (statuses < count) {
                int chunk;
                switch (random.nextInt(3)) {
                    case 0 -> {
                        var symbol = random.nextInt(3);
                        var run = random.nextInt(0, 3 * count);
                        chunk = symbol << 13 | Math.min(run, 0x1FFF);
                        var used = Math.min(Math.min(run, 0x1FFF), count - statuses);
                        deltaBytes += used * symbol;
                        statuses += used;
                    }
                    case 1 -> {
                        chunk = 0x8000 | random.nextInt(0x4000);
                        for (var i = 13; i >= 0 && statuses < count; i--, statuses++) {
                            deltaBytes += (chunk >>> i) & 1;
                        }
                    }
                    default -> {
                        chunk = 0xC000;
                        for (var i = 6; i >= 0; i--) {
                            var symbol = random.nextInt(3);
                            chunk |= symbol << (2 * i);
                            if (statuses < count) {
                                deltaBytes += symbol;
                                statuses++;
                            }
                        }
                    }
                }
                body.putShort((short) chunk);
            }
            for (var i = 0; i < deltaBytes; i++) {
                body.put((byte) random.nextInt());
            }
            body.flip();
            var parsed = TransportFeedback.parse(body);
            var visited = new ArrayList<TransportFeedback.PacketResult>();
            parsed.forEachResult(new TransportFeedback.ResultVisitor() {
                @Override
                public void received(int transportSequence, long receiveDeltaMicros) {
                    visited.add(TransportFeedback.PacketResult.received(transportSequence, receiveDeltaMicros));
                }

                @Override
                public void lost(int firstTransportSequence, int count) {
                    for (var i = 0; i < count; i++) {
                        visited.add(TransportFeedback.PacketResult.lost(firstTransportSequence + i & 0xFFFF));
                    }
                }
            });
            assertEquals(count, parsed.results().size());
            assertEquals(List.copyOf(parsed.results()), visited);
            var again = (TransportFeedback) RtcpPacket.parseCompound(RtcpPacket.encodeCompound(List.of(parsed), 0))
                    .getFirst();
            assertEquals(parsed, again);
            assertEquals(parsed, new TransportFeedback(parsed.senderSsrc(), parsed.mediaSsrc(),
                    parsed.baseSequence(), parsed.referenceTime64ms(), parsed.feedbackCount(),
                    List.copyOf(parsed.results())));
        }
    }

    /// {@return the elements of every array field of `value`, its superclasses' included}
    private static long retainedArrayLength(Object value) {
        var total = 0L;
        for (Class<?> type = value.getClass(); type != null && type != Object.class; type = type.getSuperclass()) {
            for (var field : type.getDeclaredFields()) {
                if (field.getType().isArray() && !java.lang.reflect.Modifier.isStatic(field.getModifiers())) {
                    try {
                        field.setAccessible(true);
                        var array = field.get(value);
                        total += array == null ? 0 : java.lang.reflect.Array.getLength(array);
                    } catch (ReflectiveOperationException | RuntimeException exception) {
                        throw new AssertionError("cannot read " + field, exception);
                    }
                }
            }
        }
        return total;
    }

    @Test
    @DisplayName("drops repeated NACK sequence numbers so the packet round-trips (correctness-m5 fuzz input)")
    void nackDuplicates() throws RtcpFormatException {
        var nack = (Nack) RtcpPacket.parseCompound(ByteBuffer.wrap(HEX.parseHex("81cd00040000000100000002000100000001"
                + "0000"))).getFirst();
        assertEquals(List.of(1), nack.sequences());
        var again = (Nack) RtcpPacket.parseCompound(RtcpPacket.encodeCompound(List.of(nack), 0)).getFirst();
        assertEquals(nack, again);
    }

    @Test
    @DisplayName("orders NACK sequence numbers in wrap order from the first packet id")
    void nackWrapOrder() throws RtcpFormatException {
        var body = ByteBuffer.allocate(24).put((byte) 0x81).put((byte) 205).putShort((short) 5).putInt(1).putInt(2)
                .putShort((short) 0xFFFE).putShort((short) 0).putShort((short) 1).putShort((short) 0)
                .putShort((short) 0xFFFF).putShort((short) 0x0001).flip();
        var nack = (Nack) RtcpPacket.parseCompound(body).getFirst();
        assertEquals(List.of(0xFFFE, 0xFFFF, 0, 1), nack.sequences());
    }

    /// {@return the NACK numbers of `items` (`PID << 16 | BLP` each) as the specification orders them: repeats
    /// dropped, by distance from the first `PID` modulo 65536}
    private static List<Integer> nackReference(int[] items) {
        var seen = new java.util.BitSet(0x10000);
        for (var item : items) {
            var pid = item >>> 16;
            seen.set(pid);
            for (var bit = 0; bit < 16; bit++) {
                if ((item & (1 << bit)) != 0) {
                    seen.set((pid + bit + 1) & 0xFFFF);
                }
            }
        }
        var first = items[0] >>> 16;
        var out = new ArrayList<Integer>();
        for (var distance = 0; distance < 0x10000; distance++) {
            if (seen.get((first + distance) & 0xFFFF)) {
                out.add((first + distance) & 0xFFFF);
            }
        }
        return out;
    }

    private static ByteBuffer nackOf(int[] items) {
        var packet = ByteBuffer.allocate(12 + 4 * items.length).put((byte) 0x81).put((byte) 205)
                .putShort((short) (2 + items.length)).putInt(1).putInt(2);
        for (var item : items) {
            packet.putInt(item);
        }
        return packet.flip();
    }

    @Test
    @DisplayName("unpacks random NACK items, overlapping and wrapping ones included, as the specification orders them")
    void nackFuzz() throws RtcpFormatException {
        var random = FuzzInputs.random(0x4ACC);
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            var items = new int[random.nextInt(1, 40)];
            var near = random.nextInt(0x10000);
            for (var index = 0; index < items.length; index++) {
                var pid = random.nextInt(4) == 0 ? random.nextInt(0x10000) : (near + random.nextInt(-40, 40)) & 0xFFFF;
                var blp = switch (random.nextInt(3)) {
                    case 0 -> 0;
                    case 1 -> 0xFFFF;
                    default -> random.nextInt(0x10000);
                };
                items[index] = pid << 16 | blp;
            }
            var nack = (Nack) RtcpPacket.parseCompound(nackOf(items)).getFirst();
            var reference = nackReference(items);
            assertEquals(reference, nack.sequences());
            for (var index = 0; index < reference.size(); index++) {
                assertEquals(reference.get(index), nack.sequence(index));
            }
            assertEquals(nack, RtcpPacket.parseCompound(RtcpPacket.encodeCompound(List.of(nack), 0)).getFirst());
        }
    }

    @Test
    @DisplayName("parses a 20-byte NACK with an allocation in proportion to its bytes, not to the sequence space")
    void nackAllocation() {
        var packet = nackOf(new int[]{100 << 16 | 0x0003, 140 << 16});
        var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var thread = Thread.currentThread().threadId();
        Runnable parse = () -> {
            try {
                RtcpPacket.parseCompound(packet.duplicate());
            } catch (RtcpFormatException exception) {
                throw new AssertionError(exception);
            }
        };
        for (var index = 0; index < 20_000; index++) {
            parse.run();
        }
        var calls = 100_000;
        var before = bean.getThreadAllocatedBytes(thread);
        for (var index = 0; index < calls; index++) {
            parse.run();
        }
        var perCall = (double) (bean.getThreadAllocatedBytes(thread) - before) / calls;
        assertTrue(perCall < 1_024, "a 20-byte NACK allocates " + perCall + " bytes per parse");
    }

    @Test
    @DisplayName("parses a NACK of 5,100 numbers with one int per number, not one boxed Integer and two arrays")
    void nackFullAllocation() throws RtcpFormatException {
        // 300 items 17 apart with every BLP bit set: 1,212 bytes naming 5,100 distinct numbers, the shape whose parse
        // allocated about 141 KB when each number was boxed and copied twice (round 24 perf probe NackAlloc)
        var items = new int[300];
        for (var index = 0; index < items.length; index++) {
            items[index] = (1000 + 17 * index) << 16 | 0xFFFF;
        }
        var packet = nackOf(items);
        var nack = (Nack) RtcpPacket.parseCompound(packet.duplicate()).getFirst();
        assertEquals(5_100, nack.sequences().size());
        assertEquals(nackReference(items), nack.sequences());
        var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var thread = Thread.currentThread().threadId();
        Runnable parse = () -> {
            try {
                RtcpPacket.parseCompound(packet.duplicate());
            } catch (RtcpFormatException exception) {
                throw new AssertionError(exception);
            }
        };
        for (var index = 0; index < 5_000; index++) {
            parse.run();
        }
        var calls = 5_000;
        var before = bean.getThreadAllocatedBytes(thread);
        for (var index = 0; index < calls; index++) {
            parse.run();
        }
        var perCall = (double) (bean.getThreadAllocatedBytes(thread) - before) / calls;
        // The int[] of 5,100 numbers is 20,416 bytes; a boxed Integer per number alone would add 81,600
        assertTrue(perCall < 24_000, "a NACK of 5,100 numbers allocates " + perCall + " bytes per parse");
    }

    @Test
    @DisplayName("reads every NACK number unboxed in the order of the sequences view")
    void nackUnboxedAccess() throws RtcpFormatException {
        var nack = (Nack) RtcpPacket.parseCompound(nackOf(new int[]{0xFFFE << 16 | 0x0005, 40 << 16})).getFirst();
        assertEquals(List.of(0xFFFE, 0xFFFF, 1, 40), nack.sequences());
        for (var index = 0; index < nack.sequences().size(); index++) {
            assertEquals(nack.sequences().get(index), nack.sequence(index));
        }
        assertThrows(IndexOutOfBoundsException.class, () -> nack.sequence(4));
        assertThrows(IndexOutOfBoundsException.class, () -> nack.sequence(-1));
        assertThrows(UnsupportedOperationException.class, () -> nack.sequences().set(0, 7));
        var built = new Nack(1, 2, new ArrayList<>(List.of(0xFFFE, 0xFFFF, 1, 40)));
        assertEquals(built, nack);
        assertEquals(nack, built);
        assertEquals(nack.hashCode(), built.hashCode());
        assertEquals(List.of(0xFFFE, 0xFFFF, 1, 40).hashCode(), nack.sequences().hashCode());
        assertEquals(nack.sequences(), new Nack(3, 4, nack.sequences()).sequences());
        assertThrows(NullPointerException.class, () -> new Nack(1, 2, java.util.Arrays.asList(1, null)));
        assertThrows(IllegalArgumentException.class, () -> new Nack(1, 2, List.of(0x10000)));
        assertThrows(IllegalArgumentException.class, () -> new Nack(1, 2, List.of()));
    }

    /// A congestion control feedback whose one report block claims `count` metrics and carries them, each the
    /// random 16 bits `random` draws.
    private static ByteBuffer congestionFeedback(int count, java.util.random.RandomGenerator random) {
        var metricBytes = 2 * count + (count % 2 == 0 ? 0 : 2);
        var length = 4 + 4 + 8 + metricBytes + 4;
        var packet = ByteBuffer.allocate(length).put((byte) (0x80 | CongestionControlFeedback.FORMAT))
                .put((byte) 205).putShort((short) (length / 4 - 1)).putInt(1).putInt(2).putShort((short) 7)
                .putShort((short) count);
        for (var i = 0; i < count; i++) {
            packet.putShort((short) random.nextInt(0x10000));
        }
        if (count % 2 != 0) {
            packet.putShort((short) 0);
        }
        return packet.putInt(0x12345678).flip();
    }

    @Test
    @DisplayName("builds and writes at most 16384 metrics per stream, the RFC 8888 limit, and parses back what it writes")
    void ccfbBuildBound() throws RtcpFormatException {
        var max = CongestionControlFeedback.StreamReport.MAX_METRICS;
        assertEquals(16_384, max);
        var full = new CongestionControlFeedback(1, List.of(new CongestionControlFeedback.StreamReport(2, 65_000,
                java.util.Collections.nCopies(max, CongestionControlFeedback.Metric.lost()))), 0);
        assertEquals(full, RtcpPacket.parseCompound(RtcpPacket.encodeCompound(List.of(full), 0)).getFirst());
        // The round 22 finding built and wrote a 40,000-metric report
        for (var count : new int[]{max + 1, 40_000, 0xFFFF}) {
            assertThrows(IllegalArgumentException.class, () -> new CongestionControlFeedback.StreamReport(2, 0,
                    java.util.Collections.nCopies(count, CongestionControlFeedback.Metric.lost())));
        }
    }

    @Test
    @DisplayName("refuses a peer's report block of more than 16384 metrics with RtcpFormatException")
    void ccfbParseBound() throws RtcpFormatException {
        var random = FuzzInputs.random(0xCCFB);
        var max = CongestionControlFeedback.StreamReport.MAX_METRICS;
        var parsed = (CongestionControlFeedback) RtcpPacket.parseCompound(congestionFeedback(max, random)).getFirst();
        assertEquals(max, parsed.reports().getFirst().metrics().size());
        for (var count : new int[]{max + 1, 40_000, 0xFFFF}) {
            assertThrows(RtcpFormatException.class, () -> RtcpPacket.parseCompound(congestionFeedback(count, random)));
        }
    }

    @Test
    @DisplayName("parses random congestion control feedback around the metric limit within it or refuses it")
    void ccfbFuzz() {
        var random = FuzzInputs.random(0x8888);
        var max = CongestionControlFeedback.StreamReport.MAX_METRICS;
        for (var round = 0; round < FuzzInputs.iterations(200); round++) {
            var count = random.nextBoolean() ? random.nextInt(max - 64, max + 64) : random.nextInt(0x10000);
            var bytes = congestionFeedback(count, random).array();
            if (random.nextInt(4) == 0) {
                bytes[14 + random.nextInt(2)] = (byte) random.nextInt();
            }
            try {
                var parsed = RtcpPacket.parseCompound(ByteBuffer.wrap(bytes));
                for (var packet : parsed) {
                    if (packet instanceof CongestionControlFeedback feedback) {
                        for (var report : feedback.reports()) {
                            assertTrue(report.metrics().size() <= max, "parsed " + report.metrics().size());
                        }
                        assertEquals(parsed, RtcpPacket.parseCompound(RtcpPacket.encodeCompound(parsed, 0)));
                    }
                }
            } catch (RtcpFormatException expected) {
                // an oversized or malformed report block is refused, never anything else
            }
        }
    }

    @Test
    @DisplayName("parses random feedback without other failures than RtcpFormatException, re-encoding stably")
    void fuzz() throws RtcpFormatException {
        var random = FuzzInputs.random(0x7CC);
        for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
            var packet = random.nextBoolean() ? amplifying(random.nextInt(0x10000)) : ByteBuffer.allocate(24)
                    .put((byte) 0x81).put((byte) 205).putShort((short) 5).putInt(1).putInt(2)
                    .putInt(random.nextInt()).putInt(random.nextInt()).putInt(random.nextInt()).flip();
            var bytes = packet.array();
            if (random.nextBoolean()) {
                bytes[12 + random.nextInt(12)] = (byte) random.nextInt();
            }
            try {
                var parsed = RtcpPacket.parseCompound(ByteBuffer.wrap(bytes));
                var again = RtcpPacket.parseCompound(RtcpPacket.encodeCompound(parsed, 0));
                assertEquals(parsed, again);
            } catch (RtcpFormatException expected) {
                // malformed or amplifying input is refused, never anything else
            }
        }
    }

    /// {@return the packet encoded alone and parsed back, after checking its length field describes its size}
    private static RtcpPacket roundTrip(RtcpPacket packet) throws RtcpFormatException {
        var encoded = RtcpPacket.encodeCompound(List.of(packet), 0);
        assertEquals(encoded.remaining(), 4 * ((encoded.getShort(2) & 0xFFFF) + 1), "length field");
        var parsed = RtcpPacket.parseCompound(encoded);
        assertEquals(1, parsed.size());
        return parsed.getFirst();
    }

    /// {@return `count` sequence numbers alternating between 0 and 100, which share no PID/BLP pair}
    private static List<Integer> scattered(int count) {
        var out = new ArrayList<Integer>(count);
        for (var index = 0; index < count; index++) {
            out.add(index % 2 == 0 ? 0 : 100);
        }
        return out;
    }

    /// {@return a source description of one chunk holding `items` notes of 255 bytes each}
    private static SourceDescription sdesOf(int items) {
        var item = new SourceDescription.Item(SourceDescription.Item.NOTE, "x".repeat(255));
        return new SourceDescription(List.of(new SourceDescription.Chunk(1, Collections.nCopies(items, item))));
    }

    @Test
    @DisplayName("builds every packet up to the 65536 words its length field describes and refuses one word more (round 26 probe P2)")
    void encodeLengthBound() throws RtcpFormatException {
        var max = RtcpPacket.MAX_LENGTH;
        assertEquals(262_144, max);

        var app = new App(0, 1, "TEST", ByteBuffer.allocate(max - 12));
        assertEquals(max, app.encodedLength());
        assertEquals(app, roundTrip(app));
        assertThrows(IllegalArgumentException.class, () -> new App(0, 1, "TEST", ByteBuffer.allocate(max - 8)));
        // The probe's packet, which encoded to 262,156 bytes with a length field of 2
        assertThrows(IllegalArgumentException.class, () -> new App(0, 1, "TEST", ByteBuffer.allocate(max)));

        var unknown = new UnknownRtcp(210, 3, ByteBuffer.allocate(max - 4));
        assertEquals(unknown, roundTrip(unknown));
        assertThrows(IllegalArgumentException.class, () -> new UnknownRtcp(210, 3, ByteBuffer.allocate(max)));

        var maxData = ExtendedReport.UnknownBlock.MAX_DATA_LENGTH;
        assertEquals(4 * 0xFFFF, maxData);
        var block = new ExtendedReport.UnknownBlock(9, 0, ByteBuffer.allocate(maxData));
        assertThrows(IllegalArgumentException.class, () -> new ExtendedReport.UnknownBlock(9, 0,
                ByteBuffer.allocate(maxData + 4)));
        assertThrows(IllegalArgumentException.class, () -> new ExtendedReport(1, List.of(block)));
        var fullReport = new ExtendedReport(1, List.of(new ExtendedReport.UnknownBlock(9, 0,
                ByteBuffer.allocate(max - 12))));
        assertEquals(fullReport, roundTrip(fullReport));
        assertThrows(IllegalArgumentException.class, () -> new ExtendedReport(1, List.of(
                new ExtendedReport.UnknownBlock(9, 0, ByteBuffer.allocate(max - 12)),
                new ExtendedReport.ReceiverReferenceTime(5))));
        var entry = new ExtendedReport.DlrrEntry(1, 2, 3);
        var dlrr = new ExtendedReport.Dlrr(Collections.nCopies(ExtendedReport.Dlrr.MAX_ENTRIES, entry));
        assertEquals(4 * 0xFFFF, dlrr.encodedLength() - 4);
        assertThrows(IllegalArgumentException.class, () -> new ExtendedReport.Dlrr(
                Collections.nCopies(ExtendedReport.Dlrr.MAX_ENTRIES + 1, entry)));

        // Seven full report blocks of 32,776 bytes and one of 16,346 metrics fill the packet to the byte
        var lost = CongestionControlFeedback.Metric.lost();
        var fullBlock = new CongestionControlFeedback.StreamReport(2, 0,
                Collections.nCopies(CongestionControlFeedback.StreamReport.MAX_METRICS, lost));
        var reports = new ArrayList<>(Collections.nCopies(7, fullBlock));
        reports.add(new CongestionControlFeedback.StreamReport(3, 0, Collections.nCopies(16_346, lost)));
        var ccfb = new CongestionControlFeedback(1, reports, 0);
        assertEquals(max, ccfb.encodedLength());
        assertEquals(ccfb, roundTrip(ccfb));
        reports.set(7, new CongestionControlFeedback.StreamReport(3, 0, Collections.nCopies(16_347, lost)));
        assertThrows(IllegalArgumentException.class, () -> new CongestionControlFeedback(1, reports, 0));

        // 1,019 items of 257 bytes fit; 1,020 take the chunk past the limit
        var sdes = sdesOf(1_019);
        assertEquals(sdes, roundTrip(sdes));
        assertThrows(IllegalArgumentException.class, () -> sdesOf(1_020));

        assertEquals(65_533, Nack.MAX_ITEMS);
        var nack = new Nack(1, 2, scattered(Nack.MAX_ITEMS));
        assertEquals(max, nack.encodedLength());
        var parsed = (Nack) roundTrip(nack);
        // The parse keeps the two numbers once each, in wrap order
        assertEquals(List.of(0, 100), parsed.sequences());
        assertThrows(IllegalArgumentException.class, () -> new Nack(1, 2, scattered(Nack.MAX_ITEMS + 1)));
        // The probe's NACK, which encoded to 280,012 bytes with a length field of 4466
        assertThrows(IllegalArgumentException.class, () -> new Nack(1, 2, scattered(70_000)));
        var numbers = new int[70_000];
        for (var index = 1; index < numbers.length; index += 2) {
            numbers[index] = 100;
        }
        assertThrows(IllegalArgumentException.class, () -> Nack.of(1, 2, numbers, 0, numbers.length));
        assertEquals(nack, Nack.of(1, 2, numbers, 0, Nack.MAX_ITEMS));
        // Numbers sharing pairs are not bounded by their count: 70,000 repeats of one number are one pair
        assertEquals(16, new Nack(1, 2, Collections.nCopies(70_000, 7)).encodedLength());

        // The header writer refuses a length it cannot describe, whichever packet asks
        assertThrows(IllegalArgumentException.class, () -> RtcpCodec.writeHeader(ByteBuffer.allocate(4), 0,
                RtcpPacket.APP, max + 4));
    }

    @Test
    @DisplayName("builds random packets around the length limit that either refuse construction or round-trip")
    void encodeLengthFuzz() throws RtcpFormatException {
        var random = FuzzInputs.random(0x26B0);
        var max = RtcpPacket.MAX_LENGTH;
        for (var round = 0; round < FuzzInputs.iterations(60); round++) {
            var words = random.nextInt(-8, 8);
            RtcpPacket packet;
            try {
                packet = switch (random.nextInt(4)) {
                    case 0 -> new App(random.nextInt(32), 1, "TEST", ByteBuffer.allocate(max - 12 + 4 * words));
                    case 1 -> new UnknownRtcp(210, random.nextInt(32), ByteBuffer.allocate(max - 4 + 4 * words));
                    case 2 -> new ExtendedReport(1, List.of(new ExtendedReport.UnknownBlock(9, 0,
                            ByteBuffer.allocate(max - 12 + 4 * Math.min(words, 2)))));
                    default -> new Nack(1, 2, scattered(Nack.MAX_ITEMS + words));
                };
            } catch (IllegalArgumentException refused) {
                assertTrue(words > 0, "refused a packet within the limit: " + refused.getMessage());
                continue;
            }
            assertTrue(words <= 0, "built a packet of " + words + " words past the limit");
            assertTrue(packet.encodedLength() <= max, "built " + packet.encodedLength() + " bytes");
            var parsed = roundTrip(packet);
            if (packet instanceof Nack) {
                assertEquals(List.of(0, 100), ((Nack) parsed).sequences());
            } else {
                assertEquals(packet, parsed);
            }
        }
    }

    @Test
    @DisplayName("packs a built NACK once, so sizing and writing it allocate nothing")
    void nackEncodeAllocation() {
        var sequences = new int[800];
        for (var index = 0; index < sequences.length; index++) {
            sequences[index] = 1 + 2 * index;
        }
        var nack = Nack.of(1, 2, sequences, 0, sequences.length);
        assertEquals(new Nack(1, 2, Arrays.stream(sequences).boxed().toList()), nack);
        var destination = ByteBuffer.allocate(nack.encodedLength());
        var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var thread = Thread.currentThread().threadId();
        Runnable encode = () -> {
            // The session sizes the compound packet, the encoder sizes it again and then writes it
            var length = nack.encodedLength() + nack.encodedLength();
            nack.writeTo(destination.clear());
            if (length != 2 * destination.position()) {
                throw new AssertionError(length);
            }
        };
        for (var index = 0; index < 20_000; index++) {
            encode.run();
        }
        var calls = 20_000;
        var before = bean.getThreadAllocatedBytes(thread);
        for (var index = 0; index < calls; index++) {
            encode.run();
        }
        var perCall = (double) (bean.getThreadAllocatedBytes(thread) - before) / calls;
        // Packing on every pass allocated two int arrays per pass, about 10 KB for these 800 numbers
        assertTrue(perCall < 64, "sizing and writing a NACK of 800 numbers allocates " + perCall + " bytes");
    }

    @Test
    @DisplayName("builds a NACK from an int range as from the equal list, refusing bad ranges and numbers")
    void nackOfRange() {
        var numbers = new int[]{9, 0xFFFE, 0xFFFF, 1, 40, 9};
        var nack = Nack.of(1, 2, numbers, 1, 5);
        assertEquals(new Nack(1, 2, List.of(0xFFFE, 0xFFFF, 1, 40)), nack);
        numbers[2] = 3;
        assertEquals(0xFFFF, nack.sequence(1), "the numbers are copied");
        assertThrows(IllegalArgumentException.class, () -> Nack.of(1, 2, numbers, 2, 2));
        assertThrows(IndexOutOfBoundsException.class, () -> Nack.of(1, 2, numbers, 4, 2));
        assertThrows(IndexOutOfBoundsException.class, () -> Nack.of(1, 2, numbers, 0, 7));
        assertThrows(IllegalArgumentException.class, () -> Nack.of(1, 2, new int[]{0x10000}, 0, 1));
        assertThrows(IllegalArgumentException.class, () -> Nack.of(1, 2, new int[]{-1}, 0, 1));
        assertThrows(NullPointerException.class, () -> Nack.of(1, 2, null, 0, 0));
    }
}
