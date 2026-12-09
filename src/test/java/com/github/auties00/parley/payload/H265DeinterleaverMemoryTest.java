package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.EncodedFrame;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.lang.management.ManagementFactory;
import java.lang.ref.Reference;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the heap a deinterleaver holds when a peer splits an access unit into the smallest pieces RFC 7798 lets it
/// send: aggregation packets of 2-byte NAL units and fragmentation units of one byte. Each unit or fragment must cost
/// the bound what it costs the heap, so the retained heap stays near the documented bound however small the pieces.
@DisplayName("H.265 de-interleaving memory bound")
class H265DeinterleaverMemoryTest {
    /// The NAL unit header of a TRAIL_R slice, the whole of each aggregated unit.
    private static final short TRAIL_R = (short) (1 << 9 | 1);

    /// {@return the heap in use after a full collection}
    private static long usedHeap() throws InterruptedException {
        var memory = ManagementFactory.getMemoryMXBean();
        for (var round = 0; round < 3; round++) {
            System.gc();
            Thread.sleep(50);
        }
        return memory.getHeapMemoryUsage().getUsed();
    }

    /// {@return a 1200-byte aggregation packet of 2-byte TRAIL_R units numbered on from `don`, and the next DON}
    private static int aggregation(ByteBuffer payload, int don) {
        payload.clear();
        payload.putShort((short) (48 << 9 | 1));
        payload.putShort((short) don).putShort((short) 2).putShort(TRAIL_R);
        don++;
        while (payload.remaining() >= 5) {
            payload.put((byte) 0).putShort((short) 2).putShort(TRAIL_R);
            don++;
        }
        payload.flip();
        return don & 0xFFFF;
    }

    @Test

    @Tag("heap")
    @DisplayName("retains well under 64 MiB for 20,000 aggregation packets of 2-byte units in one unending access unit")
    void smallUnitsHeap() throws Exception {
        var deinterleaver = InterleavedH265.format(1, 1, 0).deinterleaver(DepacketizerConfig.none()).orElseThrow();
        var before = usedHeap();
        var payload = ByteBuffer.allocate(1188);
        var don = 0;
        // 1,400 packets of 237 units sit just under the access unit bound, the most it ever holds
        int[] checkpoints = {1_400, 5_000, 20_000};
        var sent = 0;
        for (var checkpoint : checkpoints) {
            for (; sent < checkpoint; sent++) {
                don = aggregation(payload, don);
                var frames = TestPackets.add(deinterleaver, TestPackets.packet(98, false, sent & 0xFFFF, 1000,
                        payload.duplicate()));
                assertTrue(frames.isEmpty());
            }
            var retained = usedHeap() - before;
            // the probe of the finding measured 387 MiB here at 20,000 packets
            assertTrue(retained < 64L << 20, "retained " + (retained >> 20) + " MiB after " + sent + " packets");
        }
        Reference.reachabilityFence(deinterleaver);
        assertTrue(deinterleaver.flush().isEmpty(), "an access unit past the bound is dropped, not built");
        assertEquals(1, deinterleaver.statistics().framesDropped());
    }

    @Test

    @Tag("heap")
    @DisplayName("retains a few MiB, not tens, for a million fragmentation units of one byte")
    void oneByteFragmentsHeap() throws Exception {
        var deinterleaver = InterleavedH265.format(2, 2, 0).deinterleaver(DepacketizerConfig.none()).orElseThrow();
        var before = usedHeap();
        TestPackets.add(deinterleaver, TestPackets.packet(98, false, 0, 0,
                ByteBuffer.wrap(new byte[]{0x62, 0x01, (byte) (0x80 | 1), 0, 0, 0x01})));
        var middle = new byte[]{0x62, 0x01, 1, 0x55};
        for (var index = 1; index <= 1_000_000; index++) {
            TestPackets.add(deinterleaver, TestPackets.packet(98, false, index & 0xFFFF, 0, ByteBuffer.wrap(middle)));
        }
        var retained = usedHeap() - before;
        Reference.reachabilityFence(deinterleaver);
        // a buffer and an array per chunk held about 80 MiB here
        assertTrue(retained < 8L << 20, "retained " + (retained >> 20) + " MiB");
    }

    @Test
    @DisplayName("reassembles NAL units of random lengths split into fragments of random sizes")
    void fragmentFuzz() {
        Random random = FuzzInputs.random(0x4652_4147L);
        for (var round = 0; round < FuzzInputs.iterations(200); round++) {
            var deinterleaver = InterleavedH265.format(2, 2, 0).deinterleaver(DepacketizerConfig.none())
                    .orElseThrow();
            var nal = new byte[2 + 2 + random.nextInt(random.nextBoolean() ? 64 : 40_000)];
            random.nextBytes(nal);
            nal[0] = 0x26;
            nal[1] = 0x01;
            var packets = new ArrayList<ByteBuffer>();
            var offset = 2;
            var maxChunk = 1 + random.nextInt(random.nextBoolean() ? 4 : 3000);
            while (offset < nal.length) {
                // A fragmentation unit may not both start and end a NAL unit, so the first leaves a byte over
                var room = offset == 2 ? nal.length - offset - 1 : nal.length - offset;
                var length = Math.min(room, 1 + random.nextInt(maxChunk));
                var out = new ByteArrayOutputStream();
                var start = offset == 2;
                var end = offset + length == nal.length;
                out.write(0x62);
                out.write(0x01);
                out.write((start ? 0x80 : 0) | (end ? 0x40 : 0) | 19);
                if (start) {
                    out.write(0);
                    out.write(0);
                }
                out.write(nal, offset, length);
                packets.add(ByteBuffer.wrap(out.toByteArray()));
                offset += length;
            }
            var frames = new ArrayList<EncodedFrame>();
            for (var index = 0; index < packets.size(); index++) {
                frames.addAll(TestPackets.add(deinterleaver, TestPackets.packet(98, index == packets.size() - 1,
                        index, 0, packets.get(index))));
            }
            frames.addAll(deinterleaver.flush());
            assertEquals(1, frames.size(), "round " + round);
            var expected = new byte[nal.length + 4];
            expected[3] = 1;
            System.arraycopy(nal, 0, expected, 4, nal.length);
            assertArrayEquals(expected, frames.getFirst().toByteArray(), "round " + round);
        }
    }

    @Test
    @DisplayName("charges each unit of an access unit its overhead, so 2-byte units trip the bound well before 16M units")
    void unitOverheadTripsBound() {
        var deinterleaver = InterleavedH265.format(1, 1, 0).deinterleaver(DepacketizerConfig.none()).orElseThrow();
        var payload = ByteBuffer.allocate(1188);
        var don = 0;
        var perPacket = 237;
        var packets = (int) (H265Deinterleaver.MAX_ACCESS_UNIT_BYTES / ((2 + H265Deinterleaver.UNIT_OVERHEAD)
                * (long) perPacket)) + 2;
        for (var index = 0; index < packets; index++) {
            don = aggregation(payload, don);
            TestPackets.add(deinterleaver, TestPackets.packet(98, index == packets - 1, index & 0xFFFF, 1000,
                    payload.duplicate()));
        }
        List<EncodedFrame> rest = deinterleaver.flush();
        assertTrue(rest.isEmpty());
        assertEquals(1, deinterleaver.statistics().framesDropped(), "the access unit past the bound is dropped");
        assertEquals(0, deinterleaver.statistics().framesOutput());
    }
}
