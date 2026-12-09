package com.github.auties00.parley.payload;

import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.lang.ref.Reference;
import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that a video assembler holding packets that aggregate many tiny units stays within its byte bound
/// ([VideoAssemblerConfig#BYTES_PER_PACKET] per packet, counted on the packet's bytes only): the parsed header of an
/// AV1 or H.264 aggregation packet must keep nothing per unit, or a packet of 2-byte elements or 3-byte units retains
/// about four times its own size. 2,000 such 1,200-byte packets of one unending frame are inserted.
@DisplayName("heap held for packets of many tiny aggregated units")
class AggregatedUnitsHeapBoundTest {
    /// The bytes the default configuration lets an assembler hold: `maxPackets` packets of `BYTES_PER_PACKET`.
    private static final long BUDGET = 2048L * VideoAssemblerConfig.BYTES_PER_PACKET;

    /// {@return the heap in use after a full collection}
    private static long usedHeap() throws InterruptedException {
        var memory = ManagementFactory.getMemoryMXBean();
        for (var round = 0; round < 3; round++) {
            System.gc();
            Thread.sleep(50);
        }
        return memory.getHeapMemoryUsage().getUsed();
    }

    /// {@return the heap an assembler retains after 2,000 packets of one frame that never ends}
    private static long retained(Codec codec, byte[] payload) throws InterruptedException {
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(codec), VideoAssemblerConfig.defaults(),
                FeedbackSink.NONE);
        try {
            var before = usedHeap();
            for (var sequence = 0; sequence < 2000; sequence++) {
                assembler.insert(TestPackets.packet(96, false, sequence, 1000, ByteBuffer.wrap(payload)),
                        System.nanoTime());
            }
            var retained = usedHeap() - before;
            Reference.reachabilityFence(assembler);
            return retained;
        } finally {
            assembler.close();
        }
    }

    @Test

    @Tag("heap")
    @DisplayName("AV1 packets of 599 one-byte OBU elements stay within the documented byte bound")
    void av1() throws Exception {
        // W=0: every element has a one-byte length; each element is the header of an OBU_METADATA
        var payload = new byte[1 + 599 * 2];
        for (var index = 0; index < 599; index++) {
            payload[1 + 2 * index] = 1;
            payload[2 + 2 * index] = 5 << 3;
        }
        var retained = retained(Codec.av1(), payload);
        assertTrue(retained < BUDGET, "retained " + (retained >> 10) + " KiB, budget " + (BUDGET >> 10) + " KiB");
    }

    @Test

    @Tag("heap")
    @DisplayName("H.264 STAP-A packets of 399 one-byte NAL units stay within the documented byte bound")
    void h264() throws Exception {
        var payload = new byte[1 + 399 * 3];
        payload[0] = 24;
        for (var index = 0; index < 399; index++) {
            payload[2 + 3 * index] = 1;
            payload[3 + 3 * index] = 1;
        }
        var retained = retained(Codec.h264(), payload);
        assertTrue(retained < BUDGET, "retained " + (retained >> 10) + " KiB, budget " + (BUDGET >> 10) + " KiB");
    }
}
