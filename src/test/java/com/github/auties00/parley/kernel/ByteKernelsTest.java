package com.github.auties00.parley.kernel;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.ReadOnlyBufferException;
import java.util.SplittableRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The public byte kernels give the results of a plain loop for every kind of buffer, and check their ranges before
/// writing anything.
@DisplayName("public byte kernels")
class ByteKernelsTest {
    private static byte[] random(int length, long seed) {
        var bytes = new byte[length];
        // seed: the bytes only need to differ between the buffers, and fixed ones keep a failure reproducible
        new SplittableRandom(seed).nextBytes(bytes);
        return bytes;
    }

    private static byte[] expectedXor(byte[] target, int targetOffset, byte[] source, int sourceOffset, int length) {
        var out = target.clone();
        for (var i = 0; i < length; i++) {
            out[targetOffset + i] ^= source[sourceOffset + i];
        }
        return out;
    }

    @Test
    @DisplayName("XORs arrays, heap, read-only and direct buffers as a plain loop does")
    void xor() {
        for (var length : new int[]{0, 1, 7, 31, 64, 257, 1500}) {
            var target = random(length + 9, length);
            var source = random(length + 5, length + 1);
            var expected = expectedXor(target, 3, source, 2, length);

            var array = target.clone();
            ByteKernels.xor(array, 3, source, 2, length);
            assertArrayEquals(expected, array, "arrays, " + length);

            array = target.clone();
            ByteKernels.xor(array, 3, ByteBuffer.wrap(source), 2, length);
            assertArrayEquals(expected, array, "heap source, " + length);

            array = target.clone();
            ByteKernels.xor(array, 3, ByteBuffer.wrap(source).asReadOnlyBuffer(), 2, length);
            assertArrayEquals(expected, array, "read-only source, " + length);

            var direct = ByteBuffer.allocateDirect(source.length).put(source).flip();
            var targetBuffer = ByteBuffer.allocateDirect(target.length).put(target).flip();
            ByteKernels.xor(targetBuffer, 3, direct, 2, length);
            var written = new byte[target.length];
            targetBuffer.get(0, written);
            assertArrayEquals(expected, written, "direct buffers, " + length);
            assertEquals(0, targetBuffer.position());
        }
    }

    @Test
    @DisplayName("names the kernels the process chose")
    void vectorized() {
        assertEquals(com.github.auties00.parley.bytes.Kernels.get().isVectorized(), ByteKernels.isVectorized());
    }

    @Test
    @DisplayName("checks every range before writing a byte")
    void ranges() {
        var target = new byte[8];
        assertThrows(IndexOutOfBoundsException.class, () -> ByteKernels.xor(target, 4, new byte[8], 0, 5));
        assertThrows(IndexOutOfBoundsException.class, () -> ByteKernels.xor(target, 0, new byte[8], 4, 5));
        assertThrows(IndexOutOfBoundsException.class, () -> ByteKernels.xor(target, 0, new byte[8], 0, -1));
        assertThrows(IndexOutOfBoundsException.class,
                () -> ByteKernels.xor(target, 0, ByteBuffer.allocate(8).limit(4), 0, 5));
        assertArrayEquals(new byte[8], target);
        assertThrows(ReadOnlyBufferException.class, () -> ByteKernels.xor(ByteBuffer.allocate(8).asReadOnlyBuffer(),
                0, ByteBuffer.allocate(8), 0, 1));
        assertThrows(IndexOutOfBoundsException.class, () -> ByteKernels.findStartCode(ByteBuffer.allocate(8), 4, 9));
        assertThrows(IndexOutOfBoundsException.class, () -> ByteKernels.findStartCode(ByteBuffer.allocate(8), 5, 4));
        assertThrows(IndexOutOfBoundsException.class,
                () -> ByteKernels.findStartCode(MemorySegment.ofArray(new byte[8]), 0, 9));
    }

    @Test
    @DisplayName("finds the first start code in arrays, read-only and direct buffers and segments")
    void findStartCode() {
        var bytes = random(600, 9);
        for (var i = 0; i < bytes.length; i++) {
            if (bytes[i] == 0 || bytes[i] == 1) {
                bytes[i] = 2;
            }
        }
        assertEquals(-1, ByteKernels.findStartCode(ByteBuffer.wrap(bytes), 0, bytes.length));
        bytes[500] = 0;
        bytes[501] = 0;
        bytes[502] = 1;
        bytes[100] = 0;
        bytes[101] = 0;
        bytes[102] = 1;
        assertEquals(100, ByteKernels.findStartCode(ByteBuffer.wrap(bytes), 0, bytes.length));
        assertEquals(500, ByteKernels.findStartCode(ByteBuffer.wrap(bytes).asReadOnlyBuffer(), 101, bytes.length));
        assertEquals(-1, ByteKernels.findStartCode(ByteBuffer.wrap(bytes), 101, 502), "ends past `to`");
        var direct = ByteBuffer.allocateDirect(bytes.length).put(bytes).flip();
        assertEquals(500, ByteKernels.findStartCode(direct, 200, bytes.length));
        assertEquals(100L, ByteKernels.findStartCode(MemorySegment.ofArray(bytes), 0, bytes.length));
    }
}
