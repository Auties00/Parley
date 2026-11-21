package com.github.auties00.parley.bytes;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;

/// The scalar byte kernels, which every JVM runs.
///
/// The loops are plain indexed loops over arrays, which C2's superword pass already turns into vector instructions
/// where the hardware has them, except the start code search, whose skip-ahead it cannot vectorize.
final class ScalarByteKernels implements ByteKernels {
    /// The only instance.
    static final ScalarByteKernels INSTANCE = new ScalarByteKernels();

    private ScalarByteKernels() {
    }

    @Override
    public void xor(byte[] target, int targetOffset, byte[] source, int sourceOffset, int length) {
        for (var i = 0; i < length; i++) {
            target[targetOffset + i] ^= source[sourceOffset + i];
        }
    }

    @Override
    public int indexOfStartCode(ByteBuffer buffer, int from, int to) {
        if (buffer.hasArray()) {
            var offset = buffer.arrayOffset();
            var index = indexOfStartCode(buffer.array(), offset + from, offset + to);
            return index < 0 ? -1 : index - offset;
        }
        for (var i = from; i + 2 < to; i++) {
            // The third byte of a start code is 1, so a larger byte rules out the three positions ending at it
            if ((buffer.get(i + 2) & 0xFF) > 1) {
                i += 2;
                continue;
            }
            if (buffer.get(i) == 0 && buffer.get(i + 1) == 0 && buffer.get(i + 2) == 1) {
                return i;
            }
        }
        return -1;
    }

    @Override
    public long indexOfStartCode(MemorySegment segment, long from, long to) {
        for (var i = from; i + 2 < to; i++) {
            if ((segment.get(ValueLayout.JAVA_BYTE, i + 2) & 0xFF) > 1) {
                i += 2;
                continue;
            }
            if (segment.get(ValueLayout.JAVA_BYTE, i) == 0 && segment.get(ValueLayout.JAVA_BYTE, i + 1) == 0
                    && segment.get(ValueLayout.JAVA_BYTE, i + 2) == 1) {
                return i;
            }
        }
        return -1;
    }

    /// {@return the first start code in `bytes[from, to)`, or `-1`}
    ///
    /// @param bytes the bytes
    /// @param from  the first index
    /// @param to    the index the search ends before
    static int indexOfStartCode(byte[] bytes, int from, int to) {
        for (var i = from; i + 2 < to; i++) {
            if ((bytes[i + 2] & 0xFF) > 1) {
                i += 2;
                continue;
            }
            if (bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1) {
                return i;
            }
        }
        return -1;
    }

    @Override
    public boolean isVectorized() {
        return false;
    }

    @Override
    public String toString() {
        return "ScalarByteKernels";
    }
}
