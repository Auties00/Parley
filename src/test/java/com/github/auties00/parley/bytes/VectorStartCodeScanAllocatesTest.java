package com.github.auties00.parley.bytes;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// A warmed-up [ByteKernels#indexOfStartCode(ByteBuffer, int, int)] allocates nothing on a buffer without an accessible
/// array (read-only or direct), even once the call site has seen every kind of buffer the packet paths scan, as it
/// does in a process that packetizes from read-only frame views and scans other buffers too.
@DisplayName("Vectorized start-code scan allocation")
@Timeout(120)
class VectorStartCodeScanAllocatesTest {
    private static long sink;

    private static long allocated() {
        return ((com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean()).getCurrentThreadAllocatedBytes();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"direct", "read-only"})
    @DisplayName("a warmed-up scan of a buffer without an accessible array allocates nothing")
    void allocatesNothing(String kind) {
        var kernels = ByteKernels.get();
        assumeTrue(kernels.isVectorized(), "the vectorized kernels are not in use");
        var bytes = new byte[1500];
        for (var i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) (i % 7 + 2);
        }
        bytes[1400] = 0;
        bytes[1401] = 0;
        bytes[1402] = 1;
        var direct = ByteBuffer.allocateDirect(bytes.length).put(bytes).flip();
        var readOnly = ByteBuffer.wrap(bytes).asReadOnlyBuffer();
        var heap = ByteBuffer.wrap(bytes);
        // every kind of buffer the packet paths scan, so the call site sees them all, as in a running process
        for (var i = 0; i < 300_000; i++) {
            sink += kernels.indexOfStartCode(heap, 3, bytes.length);
            sink += kernels.indexOfStartCode(direct, 3, bytes.length);
            sink += kernels.indexOfStartCode(readOnly, 3, bytes.length);
        }
        var buffer = kind.equals("direct") ? direct : readOnly;
        var calls = 200_000;
        var before = allocated();
        for (var i = 0; i < calls; i++) {
            sink += kernels.indexOfStartCode(buffer, 3, bytes.length);
        }
        var perCall = (allocated() - before) / (double) calls;
        assertTrue(perCall < 1, "a warmed-up " + kind + " scan allocates " + perCall + " bytes per call");
    }
}
