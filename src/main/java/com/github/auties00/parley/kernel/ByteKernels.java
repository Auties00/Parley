package com.github.auties00.parley.kernel;

import com.github.auties00.parley.bytes.Kernels;

import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.ReadOnlyBufferException;
import java.util.Objects;

/// The byte kernels of Parley's packet paths: the XOR of forward error correction parity and the search for the
/// three-byte start code `00 00 01` of H.264 and H.265.
///
/// The kernels are chosen once per process, as the package documentation describes: vectorized when the
/// `jdk.incubator.vector` module is resolved and wide vectors are available, scalar otherwise, with identical
/// results. Heap buffers and arrays take the vectorized loops; a direct or read-only buffer is read through its
/// absolute getters, a byte or a word at a time.
///
/// # Threading
///
/// The kernels are stateless and may be called from any thread; two calls that write the same bytes at once race as
/// any two writes do.
///
/// @apiNote Experimental in 0.x.
public final class ByteKernels {
    /// The kernels of the process.
    private static final Kernels KERNELS = Kernels.get();

    private ByteKernels() {
        throw new AssertionError("ByteKernels cannot be instantiated");
    }

    /// XORs `length` bytes of `source` from `sourceOffset` into `target` from `targetOffset`.
    ///
    /// @param target       the bytes XORed into
    /// @param targetOffset the first byte of `target`
    /// @param source       the bytes XORed in; may be `target`, in which case overlapping ranges give unspecified
    ///                     results
    /// @param sourceOffset the first byte of `source`
    /// @param length       the number of bytes
    /// @throws IndexOutOfBoundsException if a range is outside its array or `length` is negative; nothing is written
    public static void xor(byte[] target, int targetOffset, byte[] source, int sourceOffset, int length) {
        Objects.checkFromIndexSize(targetOffset, length, target.length);
        Objects.checkFromIndexSize(sourceOffset, length, source.length);
        KERNELS.xor(target, targetOffset, source, sourceOffset, length);
    }

    /// XORs `length` bytes of `source` from its absolute index `sourceIndex` into `target` from `targetOffset`; the
    /// buffer's position and limit do not change.
    ///
    /// @param target       the bytes XORed into
    /// @param targetOffset the first byte of `target`
    /// @param source       the bytes XORed in: a heap buffer takes the vectorized loop
    /// @param sourceIndex  the absolute index of the first byte of `source`
    /// @param length       the number of bytes
    /// @throws IndexOutOfBoundsException if a range is outside its array or its buffer's limit, or `length` is
    ///                                   negative; nothing is written
    public static void xor(byte[] target, int targetOffset, ByteBuffer source, int sourceIndex, int length) {
        Objects.checkFromIndexSize(targetOffset, length, target.length);
        Objects.checkFromIndexSize(sourceIndex, length, source.limit());
        if (source.hasArray()) {
            KERNELS.xor(target, targetOffset, source.array(), source.arrayOffset() + sourceIndex, length);
            return;
        }
        for (var i = 0; i < length; i++) {
            target[targetOffset + i] ^= source.get(sourceIndex + i);
        }
    }

    /// XORs `length` bytes of `source` from its absolute index `sourceIndex` into `target` from its absolute index
    /// `targetIndex`; neither buffer's position or limit changes.
    ///
    /// @param target      the bytes XORed into, writable: a heap buffer takes the vectorized loop when `source` is
    ///                    one too
    /// @param targetIndex the absolute index of the first byte of `target`
    /// @param source      the bytes XORed in
    /// @param sourceIndex the absolute index of the first byte of `source`
    /// @param length      the number of bytes
    /// @throws IndexOutOfBoundsException if a range is outside its buffer's limit or `length` is negative; nothing
    ///                                   is written
    /// @throws ReadOnlyBufferException   if `target` is read-only; nothing is written
    public static void xor(ByteBuffer target, int targetIndex, ByteBuffer source, int sourceIndex, int length) {
        if (target.isReadOnly()) {
            throw new ReadOnlyBufferException();
        }
        Objects.checkFromIndexSize(targetIndex, length, target.limit());
        Objects.checkFromIndexSize(sourceIndex, length, source.limit());
        if (target.hasArray()) {
            xor(target.array(), target.arrayOffset() + targetIndex, source, sourceIndex, length);
            return;
        }
        for (var i = 0; i < length; i++) {
            target.put(targetIndex + i, (byte) (target.get(targetIndex + i) ^ source.get(sourceIndex + i)));
        }
    }

    /// {@return the absolute index of the first start code `00 00 01` whose three bytes lie at or after `from` and
    /// before `to`, or `-1` when there is none}
    ///
    /// The buffer's position and limit do not change, and nothing is allocated.
    ///
    /// @param buffer the bytes, heap, direct or read-only
    /// @param from   the absolute index the search starts at
    /// @param to     the absolute index the search ends before, at most the buffer's limit
    /// @throws IndexOutOfBoundsException if `from` is negative, above `to`, or `to` is past the buffer's limit
    public static int findStartCode(ByteBuffer buffer, int from, int to) {
        Objects.checkFromToIndex(from, to, buffer.limit());
        return KERNELS.indexOfStartCode(buffer, from, to);
    }

    /// {@return the offset of the first start code `00 00 01` whose three bytes lie at or after `from` and before
    /// `to`, or `-1` when there is none}
    ///
    /// @param segment the bytes, heap or native, read-only or not
    /// @param from    the offset the search starts at
    /// @param to      the offset the search ends before, at most the segment's size
    /// @throws IndexOutOfBoundsException if `from` is negative, above `to`, or `to` is past the segment's size
    public static long findStartCode(MemorySegment segment, long from, long to) {
        Objects.checkFromToIndex(from, to, segment.byteSize());
        return KERNELS.indexOfStartCode(segment, from, to);
    }

    /// {@return whether the kernels of this process are the vectorized ones}
    public static boolean isVectorized() {
        return KERNELS.isVectorized();
    }
}
