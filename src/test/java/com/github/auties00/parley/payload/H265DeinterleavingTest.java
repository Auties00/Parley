package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.payload.InterleavedH265.Unit;
import static com.github.auties00.parley.payload.InterleavedH265.annexB;
import static com.github.auties00.parley.payload.InterleavedH265.format;
import static com.github.auties00.parley.payload.InterleavedH265.idr;
import static com.github.auties00.parley.payload.InterleavedH265.packets;
import static com.github.auties00.parley.payload.InterleavedH265.stream;
import static com.github.auties00.parley.payload.InterleavedH265.trail;
import static com.github.auties00.parley.payload.InterleavedH265.withDonl;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the de-packetization buffer of RFC 7798 section 6 behind [H265Format#deinterleaver(DepacketizerConfig)]:
/// access units whose NAL units are interleaved come out whole and in decoding order, within the buffer bounds the
/// format parameters declare, and losses, late units and garbage are counted rather than thrown.
@DisplayName("H.265 de-interleaving across access units")
class H265DeinterleavingTest {
    /// {@return the deinterleaver of a format}
    private static Deinterleaver deinterleaver(H265Format format) {
        return format.deinterleaver(DepacketizerConfig.none()).orElseThrow();
    }

    /// {@return every frame a deinterleaver returns for the packets and a final flush}
    private static List<EncodedFrame> run(Deinterleaver deinterleaver, List<RtpPacket> packets) {
        var frames = new ArrayList<EncodedFrame>();
        for (var packet : packets) {
            frames.addAll(TestPackets.add(deinterleaver, packet));
        }
        frames.addAll(deinterleaver.flush());
        return frames;
    }

    /// The decoding order of three access units: an IDR picture with its parameter sets (DON 0 to 3) and two
    /// pictures of two slices each (4, 5 and 6, 7); and a transmission order that mixes all three.
    private static final List<Unit> DECODING = List.of(
            new Unit(0, 0, InterleavedH265.VPS), new Unit(0, 1, InterleavedH265.SPS),
            new Unit(0, 2, InterleavedH265.PPS), new Unit(0, 3, idr(true, 1)),
            new Unit(1, 4, trail(true, 2)), new Unit(1, 5, trail(false, 3)),
            new Unit(2, 6, trail(true, 4)), new Unit(2, 7, trail(false, 5)));

    private static final List<Unit> TRANSMISSION = List.of(DECODING.get(5), DECODING.get(0), DECODING.get(6),
            DECODING.get(1), DECODING.get(2), DECODING.get(3), DECODING.get(4), DECODING.get(7));

    @Test
    @DisplayName("needs both sprop-max-don-diff and sprop-depack-buf-nalus above zero")
    void parameters() {
        assertTrue(new H265Format(Codec.h265()).deinterleaver(DepacketizerConfig.none()).isEmpty());
        assertTrue(new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "4")))
                .deinterleaver(DepacketizerConfig.none()).isEmpty());
        assertTrue(new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "4",
                "sprop-depack-buf-nalus", "x"))).deinterleaver(DepacketizerConfig.none()).isEmpty());
        assertTrue(format(4, 2, 0).deinterleaver(DepacketizerConfig.none()).isPresent());
        assertTrue(PayloadFormat.of(Codec.vp8()).deinterleaver(DepacketizerConfig.none()).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"32768", "2147483647", "-1"})
    @DisplayName("treats sprop-max-don-diff or sprop-depack-buf-nalus outside 0..32767 as absent")
    void parameterRanges(String value) {
        assertTrue(new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "1",
                "sprop-depack-buf-nalus", value))).deinterleaver(DepacketizerConfig.none()).isEmpty());
        assertTrue(new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", value,
                "sprop-depack-buf-nalus", "2"))).deinterleaver(DepacketizerConfig.none()).isEmpty());
        assertTrue(format(32767, 32767, 0).deinterleaver(DepacketizerConfig.none()).isPresent());
    }

    @Test
    @DisplayName("bounds the buffer and the access unit when a peer repeats one DON in an unending access unit")
    void repeatedDon() {
        var deinterleaver = deinterleaver(format(1, 32767, 0));
        var nal = new byte[64 * 1024];
        nal[0] = 0x02;
        nal[1] = 0x01;
        var payload = withDonl(nal, 7);
        var frames = new ArrayList<EncodedFrame>();
        var units = (int) ((H265Deinterleaver.MAX_BUFFER_BYTES + H265Deinterleaver.MAX_ACCESS_UNIT_BYTES)
                / nal.length) + 16;
        for (var index = 0; index < units; index++) {
            frames.addAll(TestPackets.add(deinterleaver, TestPackets.packet(98, index == units - 1, index & 0xFFFF, 0,
                    ByteBuffer.wrap(payload))));
            assertTrue(deinterleaver.statistics().bufferedBytes() <= H265Deinterleaver.MAX_BUFFER_BYTES,
                    "packet " + index);
        }
        frames.addAll(deinterleaver.flush());
        assertTrue(frames.isEmpty(), "an access unit past the ceiling is dropped, not built");
        assertEquals(1, deinterleaver.statistics().framesDropped());
        assertTrue(deinterleaver.isEmpty());
    }

    @Test
    @DisplayName("keeps a bounded reception state when fragments without a start arrive at new timestamps")
    void orphanFragments() throws ReflectiveOperationException {
        var deinterleaver = deinterleaver(format(2, 4, 0));
        var field = H265Deinterleaver.class.getDeclaredField("accessUnits");
        field.setAccessible(true);
        var accessUnits = (Map<?, ?>) field.get(deinterleaver);
        var continuation = new byte[]{0x62, 0x01, 19, 0x11, 0x22};
        for (var index = 0; index < 200_000; index++) {
            TestPackets.add(deinterleaver, TestPackets.packet(98, false, index & 0xFFFF, 1_000_000L + index,
                    ByteBuffer.wrap(continuation)));
            assertTrue(accessUnits.size() <= 2 * 4 + 64, "packet " + index);
        }
        var frames = run(deinterleaver, packets(TRANSMISSION, 7));
        assertEquals(3, frames.size());
        assertArrayEquals(annexB(DECODING, 2), frames.getLast().toByteArray());
    }

    @Test
    @DisplayName("rebuilds three interleaved access units in decoding order")
    void threeAccessUnits() {
        assertEquals(5, InterleavedH265.maxDonDiff(TRANSMISSION));
        assertEquals(2, InterleavedH265.depackBufNalus(TRANSMISSION));
        var deinterleaver = deinterleaver(format(5, 2, 0));
        var frames = run(deinterleaver, packets(TRANSMISSION, 100));
        assertEquals(3, frames.size());
        for (var index = 0; index < 3; index++) {
            var frame = frames.get(index);
            assertArrayEquals(annexB(DECODING, index), frame.toByteArray(), "access unit " + index);
            assertEquals(3000L * index, frame.rtpTimestamp());
            assertEquals(index + 1, frame.metadata().frameId().orElseThrow());
            assertEquals(index == 0 ? List.of() : List.of((long) index), frame.metadata().dependencies());
        }
        assertTrue(frames.getFirst().keyFrame());
        var statistics = deinterleaver.statistics();
        assertEquals(0, statistics.framesDropped() + statistics.lateUnits() + statistics.malformedPackets()
                + statistics.donViolations());
        assertEquals(3, statistics.framesOutput());
        assertTrue(deinterleaver.isEmpty());
    }

    @Test
    @DisplayName("passes on an access unit as soon as its marker packet arrived and nothing of it is buffered")
    void marker() {
        var deinterleaver = deinterleaver(format(5, 2, 0));
        var packets = packets(TRANSMISSION, 100);
        var released = new ArrayList<Integer>();
        for (var index = 0; index < packets.size(); index++) {
            for (var frame : TestPackets.add(deinterleaver, packets.get(index))) {
                released.add(index);
            }
        }
        assertEquals(2, released.size(), "the last access unit waits for the flush");
        assertEquals(1, deinterleaver.flush().size());
    }

    @Test
    @DisplayName("holds no more units than sprop-depack-buf-nalus, nor more bytes than sprop-depack-buf-bytes")
    void bounds() {
        var deinterleaver = deinterleaver(format(5, 2, 0));
        for (var packet : packets(TRANSMISSION, 7)) {
            TestPackets.add(deinterleaver, packet);
            assertTrue(deinterleaver.statistics().bufferedUnits() <= 2);
        }
        var bytes = deinterleaver(format(1000, 1000, 8));
        var frames = new ArrayList<EncodedFrame>();
        for (var packet : packets(DECODING, 7)) {
            frames.addAll(TestPackets.add(bytes, packet));
            assertTrue(bytes.statistics().bufferedBytes() <= 8);
        }
        frames.addAll(bytes.flush());
        assertEquals(3, frames.size());
    }

    @ParameterizedTest
    @ValueSource(longs = {0, 65_500, 65_530})
    @DisplayName("rebuilds 40 randomly interleaved access units, decoding order numbers wrapping or not")
    void randomOrders(long firstDon) {
        var random = FuzzInputs.random(firstDon + 7);
        for (var round = 0; round < FuzzInputs.iterations(50); round++) {
            var decoding = stream(40, 1 + random.nextInt(4), firstDon);
            var transmission = InterleavedH265.shuffle(decoding, 1 + random.nextInt(8), random);
            var maxDonDiff = Math.max(1, InterleavedH265.maxDonDiff(transmission));
            var bufNalus = Math.max(1, InterleavedH265.depackBufNalus(transmission));
            var deinterleaver = deinterleaver(format(maxDonDiff, bufNalus, 0));
            var frames = run(deinterleaver, packets(transmission, random.nextInt(65_536)));
            assertEquals(40, frames.size(), "round " + round);
            for (var index = 0; index < 40; index++) {
                assertArrayEquals(annexB(decoding, index), frames.get(index).toByteArray(),
                        "round " + round + ", access unit " + index);
            }
            assertEquals(0, deinterleaver.statistics().lateUnits(), "round " + round);
        }
    }

    @Test
    @DisplayName("drops the access units a lost packet may belong to and skips their frame ids")
    void loss() {
        var decoding = stream(12, 2, 0);
        var deinterleaver = deinterleaver(format(1, 1, 0));
        var packets = packets(decoding, 0);
        var frames = new ArrayList<EncodedFrame>();
        for (var index = 0; index < packets.size(); index++) {
            if (index == 6) {
                deinterleaver.skip();
            } else {
                frames.addAll(TestPackets.add(deinterleaver, packets.get(index)));
            }
        }
        frames.addAll(deinterleaver.flush());
        var ids = frames.stream().map(frame -> frame.metadata().frameId().orElseThrow()).toList();
        assertTrue(ids.contains(1L));
        assertTrue(!ids.contains(2L), "the access unit of the lost packet");
        assertTrue(deinterleaver.statistics().framesDropped() >= 1);
        assertEquals(12, deinterleaver.statistics().framesDropped() + deinterleaver.statistics().framesOutput());
        for (var frame : frames) {
            var id = frame.metadata().frameId().orElseThrow();
            assertArrayEquals(annexB(decoding, (int) id - 1), frame.toByteArray());
        }
    }

    @Test
    @DisplayName("counts a unit that arrives after a later one was passed on, and a malformed DON gap, without throwing")
    void lateAndViolations() {
        var deinterleaver = deinterleaver(format(1, 1, 0));
        var frames = new ArrayList<EncodedFrame>();
        frames.addAll(TestPackets.add(deinterleaver, TestPackets.packet(98, true, 1, 0,
                ByteBuffer.wrap(withDonl(InterleavedH265.VPS, 10)))));
        frames.addAll(TestPackets.add(deinterleaver, TestPackets.packet(98, true, 2, 3000,
                ByteBuffer.wrap(withDonl(trail(true, 1), 12)))));
        frames.addAll(TestPackets.add(deinterleaver, TestPackets.packet(98, true, 3, 6000,
                ByteBuffer.wrap(withDonl(trail(true, 2), 13)))));
        frames.addAll(TestPackets.add(deinterleaver, TestPackets.packet(98, true, 4, 9000,
                ByteBuffer.wrap(withDonl(trail(true, 3), 11)))));
        frames.addAll(TestPackets.add(deinterleaver, TestPackets.packet(98, true, 5, 12_000,
                ByteBuffer.wrap(withDonl(trail(true, 4), 30_000)))));
        frames.addAll(deinterleaver.flush());
        var statistics = deinterleaver.statistics();
        assertEquals(1, statistics.lateUnits());
        assertTrue(statistics.donViolations() >= 1);
        assertEquals(4, frames.size(), "only the access unit of the late unit is missing");
    }

    @Test
    @DisplayName("survives garbage, truncated fragments and fragments without a start, and counts foreign packets as malformed")
    void garbage() {
        var random = FuzzInputs.random(3);
        var deinterleaver = deinterleaver(format(4, 3, 64));
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            var length = random.nextInt(12);
            var payload = new byte[length];
            random.nextBytes(payload);
            if (length >= 2 && random.nextBoolean()) {
                payload[0] &= 0x7F;
            }
            if (random.nextInt(10) == 0) {
                deinterleaver.skip();
            } else {
                TestPackets.add(deinterleaver, TestPackets.packet(98, random.nextBoolean(), round & 0xFFFF,
                        random.nextInt(4) * 3000L, ByteBuffer.wrap(payload)));
            }
            assertTrue(deinterleaver.statistics().bufferedUnits() <= 4);
        }
        deinterleaver.flush();
        var malformed = deinterleaver.statistics().malformedPackets();
        var vp8 = TestPackets.parse(PayloadFormat.of(Codec.vp8()).depacketizer(),
                TestPackets.packet(96, true, 0, 0, ByteBuffer.wrap(new byte[]{0x10, 0x00})));
        assertTrue(deinterleaver.add(vp8).isEmpty());
        var plain = TestPackets.parse(new H265Format(Codec.h265()).depacketizer(),
                TestPackets.packet(98, true, 1, 0, ByteBuffer.wrap(new byte[]{0x02, 0x01, 0x55})));
        assertTrue(deinterleaver.add(plain).isEmpty());
        assertEquals(malformed + 2, deinterleaver.statistics().malformedPackets(),
                "a packet of another format and one without decoding order numbers are malformed");
    }

    @Test
    @DisplayName("reassembles a fragmented NAL unit carrying its DON in the first fragment")
    void fragments() {
        var deinterleaver = deinterleaver(format(2, 2, 0));
        var slice = idr(true, 9);
        var start = new byte[]{0x62, 0x01, (byte) (0x80 | 19), 0, 3, slice[2], slice[3]};
        var end = new byte[]{0x62, 0x01, (byte) (0x40 | 19), slice[4]};
        var packets = List.of(
                TestPackets.packet(98, false, 1, 0, ByteBuffer.wrap(withDonl(InterleavedH265.VPS, 0))),
                TestPackets.packet(98, false, 2, 0, ByteBuffer.wrap(withDonl(InterleavedH265.SPS, 1))),
                TestPackets.packet(98, false, 3, 0, ByteBuffer.wrap(withDonl(InterleavedH265.PPS, 2))),
                TestPackets.packet(98, false, 4, 0, ByteBuffer.wrap(start)),
                TestPackets.packet(98, true, 5, 0, ByteBuffer.wrap(end)));
        var frames = run(deinterleaver, packets);
        assertEquals(1, frames.size());
        assertArrayEquals(annexB(List.of(new Unit(0, 0, InterleavedH265.VPS), new Unit(0, 1, InterleavedH265.SPS),
                new Unit(0, 2, InterleavedH265.PPS), new Unit(0, 3, slice)), 0), frames.getFirst().toByteArray());
        assertTrue(frames.getFirst().keyFrame());
    }

    @Test
    @DisplayName("starts over after a reset, skipping a frame id so only a key frame follows")
    void reset() {
        var deinterleaver = deinterleaver(format(5, 2, 0));
        var first = run(deinterleaver, packets(TRANSMISSION, 1));
        deinterleaver.reset();
        var second = run(deinterleaver, packets(TRANSMISSION, 50));
        assertEquals(3, first.size());
        assertEquals(3, second.size());
        assertEquals(5, second.getFirst().metadata().frameId().orElseThrow());
        assertTrue(second.getFirst().keyFrame());
    }
}
