package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the work per packet of the de-packetization buffer when the peer declares the largest buffer RFC 7798
/// allows: a packet, a loss and a finished access unit must not cost a visit of every tracked access unit. The
/// bounds are wall-clock, set about ten times above what a slow CI runner needs and well below the quadratic cost a
/// scan of the tracked access units on every packet would take (seconds per thousand packets).
@DisplayName("H.265 de-interleaving cost per packet")
class H265DeinterleaverCostTest {
    /// The largest `sprop-depack-buf-nalus` and `sprop-max-don-diff`.
    private static final int MAX = 32767;

    /// The packets sent once the buffer is full.
    private static final int MEASURED = 20_000;

    /// {@return a single NAL unit packet with a DONL: a TRAIL_R slice of one byte at its own timestamp}
    private static RtpPacket packet(int sequence, int don, long timestamp, boolean marker) {
        var nal = new byte[]{0x02, 0x01, 0x55};
        return TestPackets.packet(98, marker, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL,
                ByteBuffer.wrap(InterleavedH265.withDonl(nal, don & 0xFFFF)));
    }

    /// {@return the milliseconds `work` took}
    private static long millis(Runnable work) {
        var start = System.nanoTime();
        work.run();
        return (System.nanoTime() - start) / 1_000_000;
    }

    @Test
    @DisplayName("passes a unit on in bounded time with the largest buffer full of one-unit access units")
    void fullBuffer() {
        var deinterleaver = InterleavedH265.format(MAX, MAX, 0).deinterleaver(DepacketizerConfig.none())
                .orElseThrow();
        for (var index = 0; index < MAX; index++) {
            TestPackets.add(deinterleaver, packet(index, index, 3000L * index, false));
        }
        var elapsed = millis(() -> {
            for (var index = MAX; index < MAX + MEASURED; index++) {
                TestPackets.add(deinterleaver, packet(index, index, 3000L * index, false));
            }
        });
        assertTrue(elapsed < 4_000, "20,000 packets took " + elapsed + " ms");
    }

    @Test
    @DisplayName("records a loss in bounded time with the largest buffer full of one-unit access units")
    void lossWithFullBuffer() {
        var deinterleaver = InterleavedH265.format(MAX, MAX, 0).deinterleaver(DepacketizerConfig.none())
                .orElseThrow();
        for (var index = 0; index < MAX; index++) {
            TestPackets.add(deinterleaver, packet(index, index, 3000L * index, false));
        }
        var garbage = TestPackets.packet(98, false, 0, 0, ByteBuffer.wrap(new byte[]{0x7E, 0x01}));
        var elapsed = millis(() -> {
            for (var index = 0; index < MEASURED; index++) {
                if ((index & 1) == 0) {
                    deinterleaver.skip();
                } else {
                    TestPackets.add(deinterleaver, garbage);
                }
            }
        });
        assertTrue(elapsed < 4_000, "20,000 losses took " + elapsed + " ms");
    }

    @Test
    @DisplayName("keeps the average cost per packet bounded for random decoding orders, timestamps and buffer sizes")
    void fuzz() {
        Random random = FuzzInputs.random(0x4832_3635L);
        for (var round = 0; round < FuzzInputs.iterations(4); round++) {
            // Half the rounds take the largest buffers, where a scan per packet would cost most
            var bufferUnits = random.nextBoolean() ? MAX - random.nextInt(1024) : 1 + random.nextInt(MAX);
            var maxDonDiff = 1 + random.nextInt(MAX);
            var deinterleaver = InterleavedH265.format(maxDonDiff, bufferUnits, 0)
                    .deinterleaver(DepacketizerConfig.none()).orElseThrow();
            var packets = 2 * MAX;
            var don = random.nextInt(65_536);
            var timestamp = random.nextLong(0x1_0000_0000L);
            var elapsed = 0L;
            for (var index = 0; index < packets; index++) {
                switch (random.nextInt(20)) {
                    case 0 -> don += random.nextInt(64) - 32;
                    case 1 -> timestamp -= random.nextInt(9000);
                    case 2 -> {
                        var start = System.nanoTime();
                        deinterleaver.skip();
                        elapsed += System.nanoTime() - start;
                        continue;
                    }
                    default -> {
                    }
                }
                if (random.nextInt(4) != 0) {
                    timestamp += 3000;
                }
                var next = packet(index, don++, timestamp, random.nextInt(3) == 0);
                var start = System.nanoTime();
                TestPackets.add(deinterleaver, next);
                elapsed += System.nanoTime() - start;
            }
            deinterleaver.flush();
            var micros = elapsed / 1000.0 / packets;
            assertTrue(micros < 50, "bufferUnits " + bufferUnits + " cost " + micros + " us per packet");
            assertTrue(deinterleaver.statistics().bufferedUnits() <= bufferUnits);
        }
    }
}
