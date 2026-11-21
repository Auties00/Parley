package com.github.auties00.parley.bytes;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks every kernel implementation this JVM can run (the scalar one always, the vectorized one when the
/// `jdk.incubator.vector` module is resolved) against a byte-at-a-time reference, over arrays, heap, read-only and
/// direct buffers and memory segments, every length around the vector widths, and unaligned offsets.
@DisplayName("ByteKernels")
class ByteKernelsTest {
    /// {@return the implementations to check}
    static List<ByteKernels> kernels() {
        var result = new ArrayList<ByteKernels>();
        result.add(ByteKernels.scalar());
        if (KernelSelection.readVectorModule()) {
            var vector = VectorByteKernels.create();
            if (vector != null) {
                result.add(vector);
            }
        }
        return result;
    }

    /// {@return `bytes` in a heap, a read-only heap or a direct buffer positioned at `position`, with the bytes from
    /// there on}
    private static ByteBuffer buffer(byte[] bytes, int kind, int position) {
        var buffer = switch (kind) {
            case 0 -> ByteBuffer.wrap(bytes.clone());
            case 1 -> ByteBuffer.wrap(bytes.clone()).asReadOnlyBuffer();
            default -> ByteBuffer.allocateDirect(bytes.length).put(bytes).clear();
        };
        return buffer.position(position);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("kernels")
    @DisplayName("XORs arrays like the byte-at-a-time loop")
    void xor(ByteKernels kernels) {
        var random = FuzzInputs.random(1);
        for (var round = 0; round < FuzzInputs.iterations(400); round++) {
            // Every length to 200, then random ones, each at random offsets so the lanes start unaligned
            var length = round <= 200 ? round : random.nextInt(1024);
            var targetOffset = random.nextInt(64);
            var sourceOffset = random.nextInt(64);
            var source = new byte[sourceOffset + length + random.nextInt(8)];
            random.nextBytes(source);
            var target = new byte[targetOffset + length + random.nextInt(8)];
            random.nextBytes(target);
            var expected = target.clone();
            for (var i = 0; i < length; i++) {
                expected[targetOffset + i] ^= source[sourceOffset + i];
            }
            var actual = target.clone();
            kernels.xor(actual, targetOffset, source, sourceOffset, length);
            assertArrayEquals(expected, actual, "length " + length + " at " + targetOffset + " from " + sourceOffset);
        }
    }

    /// {@return the index of the first start code by the definition}
    private static int reference(byte[] bytes, int from, int to) {
        for (var i = from; i + 2 < to; i++) {
            if (bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1) {
                return i;
            }
        }
        return -1;
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("kernels")
    @DisplayName("finds the first start code like the definition, in streams dense with zeros and ones")
    void startCodes(ByteKernels kernels) {
        var random = FuzzInputs.random(2);
        for (var round = 0; round < FuzzInputs.iterations(3000); round++) {
            var bytes = new byte[random.nextInt(300)];
            for (var i = 0; i < bytes.length; i++) {
                // Mostly 0, 1 and 2, so partial and complete start codes land at every lane position
                bytes[i] = (byte) (random.nextInt(8) < 6 ? random.nextInt(3) : random.nextInt(256));
            }
            var from = bytes.length == 0 ? 0 : random.nextInt(Math.min(bytes.length, 5) + 1);
            var to = Math.max(from, bytes.length - random.nextInt(Math.min(bytes.length, 5) + 1));
            var expected = reference(bytes, from, to);
            for (var kind = 0; kind < 3; kind++) {
                var buffer = buffer(bytes, kind, Math.min(from, 1));
                assertEquals(expected, kernels.indexOfStartCode(buffer, from, to),
                        "round " + round + ", kind " + kind);
                assertEquals(Math.min(from, 1), buffer.position(), "the position does not move");
                var base = buffer.position();
                assertEquals(expected < 0 ? -1 : expected - base,
                        kernels.indexOfStartCode(MemorySegment.ofBuffer(buffer), from - base, to - base),
                        "segment, round " + round + ", kind " + kind);
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("kernels")
    @DisplayName("finds a start code past every vector boundary in a long run without one")
    void sparseStartCode(ByteKernels kernels) {
        for (var at = 0; at < 300; at++) {
            var bytes = new byte[320];
            java.util.Arrays.fill(bytes, (byte) 7);
            bytes[at] = 0;
            bytes[at + 1] = 0;
            bytes[at + 2] = 1;
            assertEquals(at, kernels.indexOfStartCode(ByteBuffer.wrap(bytes), 0, bytes.length));
            assertEquals(at, kernels.indexOfStartCode(buffer(bytes, 2, 0), 0, bytes.length));
            assertEquals(at, kernels.indexOfStartCode(buffer(bytes, 1, 0), 0, bytes.length));
            assertEquals(-1, kernels.indexOfStartCode(buffer(bytes, 2, 0), 0, at + 2));
            assertEquals(-1, kernels.indexOfStartCode(ByteBuffer.wrap(bytes), 0, at + 2));
        }
    }

    @Test
    @DisplayName("chooses the scalar kernels without the Vector API module or when the property disables it")
    void selection() {
        var chosen = ByteKernels.get();
        assertNotNull(chosen);
        var vectorPresent = ModuleLayer.boot().findModule("jdk.incubator.vector").isPresent();
        if (!vectorPresent || "false".equalsIgnoreCase(System.getProperty(ByteKernels.VECTOR_PROPERTY))) {
            assertSame(ByteKernels.scalar(), chosen);
        } else if (KernelSelection.readVectorModule() && VectorByteKernels.create() != null) {
            // The module does not require jdk.incubator.vector: the selection must read it at run time, or the
            // vectorized kernels fail to link and the scalar ones run silently
            assertTrue(chosen.isVectorized(), "the vectorized kernels are chosen when they can run");
        }
    }
}
