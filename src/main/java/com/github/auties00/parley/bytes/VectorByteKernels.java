package com.github.auties00.parley.bytes;

import jdk.incubator.vector.ByteVector;
import jdk.incubator.vector.VectorOperators;
import jdk.incubator.vector.VectorSpecies;

import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/// The byte kernels on the incubating Vector API, in the preferred species of the platform.
///
/// Only [KernelSelection] creates them, after checking that the `jdk.incubator.vector` module is present, so this
/// class is never linked without it. Each kernel processes whole vectors and finishes the tail with the scalar code.
final class VectorByteKernels implements ByteKernels {
    /// The preferred species: 256 bits on AVX2, 512 on AVX-512, 128 on NEON.
    private static final VectorSpecies<Byte> SPECIES = ByteVector.SPECIES_PREFERRED;

    /// The species length in bytes.
    private static final int LANES = SPECIES.length();

    private VectorByteKernels() {
    }

    /// {@return the vectorized kernels, or `null` when the preferred species is 64 bits or narrower, where they
    /// would not beat the scalar ones}
    static ByteKernels create() {
        return SPECIES.vectorBitSize() > 64 ? new VectorByteKernels() : null;
    }

    @Override
    public void xor(byte[] target, int targetOffset, byte[] source, int sourceOffset, int length) {
        var i = 0;
        for (var bound = SPECIES.loopBound(length); i < bound; i += LANES) {
            ByteVector.fromArray(SPECIES, target, targetOffset + i)
                    .lanewise(VectorOperators.XOR, ByteVector.fromArray(SPECIES, source, sourceOffset + i))
                    .intoArray(target, targetOffset + i);
        }
        for (; i < length; i++) {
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
        // A memory segment over the buffer is not scalar-replaced once the call site has seen several kinds of
        // buffer, so the buffer is read a word at a time through its absolute getters instead
        var i = from;
        for (var bound = to - Long.BYTES; i <= bound; i += Long.BYTES) {
            if (hasByteBelowTwo(buffer.getLong(i))) {
                // A start code beginning in this word may end two bytes after it
                var index = ScalarByteKernels.INSTANCE.indexOfStartCode(buffer, i, Math.min(i + Long.BYTES + 2, to));
                if (index >= 0) {
                    return index;
                }
            }
        }
        return ScalarByteKernels.INSTANCE.indexOfStartCode(buffer, i, to);
    }

    /// {@return whether a byte of `word` is `0` or `1`, the only bytes a start code holds}
    ///
    /// A word without such a byte holds no byte of a start code, so no start code begins in it or in the two bytes
    /// before it. The test is exact for the word as a whole whatever the byte order, though not per byte.
    private static boolean hasByteBelowTwo(long word) {
        return ((word - 0x0202020202020202L) & ~word & 0x8080808080808080L) != 0;
    }

    @Override
    public long indexOfStartCode(MemorySegment segment, long from, long to) {
        var i = from;
        // Three loads at i, i + 1 and i + 2 read up to i + LANES + 1, which must stay below `to`
        for (var bound = to - 2 - LANES; i <= bound; i += LANES) {
            var third = ByteVector.fromMemorySegment(SPECIES, segment, i + 2, ByteOrder.nativeOrder())
                    .compare(VectorOperators.EQ, (byte) 1);
            if (!third.anyTrue()) {
                continue;
            }
            var match = third
                    .and(ByteVector.fromMemorySegment(SPECIES, segment, i, ByteOrder.nativeOrder())
                            .compare(VectorOperators.EQ, (byte) 0))
                    .and(ByteVector.fromMemorySegment(SPECIES, segment, i + 1, ByteOrder.nativeOrder())
                            .compare(VectorOperators.EQ, (byte) 0));
            if (match.anyTrue()) {
                return i + match.firstTrue();
            }
        }
        return ScalarByteKernels.INSTANCE.indexOfStartCode(segment, i, to);
    }

    /// {@return the first start code in `bytes[from, to)`, or `-1`}
    private static int indexOfStartCode(byte[] bytes, int from, int to) {
        var i = from;
        for (var bound = to - 2 - LANES; i <= bound; i += LANES) {
            var third = ByteVector.fromArray(SPECIES, bytes, i + 2).compare(VectorOperators.EQ, (byte) 1);
            if (!third.anyTrue()) {
                continue;
            }
            var match = third
                    .and(ByteVector.fromArray(SPECIES, bytes, i).compare(VectorOperators.EQ, (byte) 0))
                    .and(ByteVector.fromArray(SPECIES, bytes, i + 1).compare(VectorOperators.EQ, (byte) 0));
            if (match.anyTrue()) {
                return i + match.firstTrue();
            }
        }
        return ScalarByteKernels.indexOfStartCode(bytes, i, to);
    }

    @Override
    public boolean isVectorized() {
        return true;
    }

    @Override
    public String toString() {
        return "VectorByteKernels[" + SPECIES.vectorBitSize() + " bits]";
    }
}
