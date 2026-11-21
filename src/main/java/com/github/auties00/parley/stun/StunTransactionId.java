package com.github.auties00.parley.stun;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;

/// The 96-bit transaction id of a STUN message, as two big-endian halves.
///
/// Ids of requests a client sends come from [#random()], a cryptographically random source, so an off-path attacker
/// cannot forge a matching response.
///
/// @param high the first 64 bits, big-endian
/// @param low  the last 32 bits, big-endian
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
public record StunTransactionId(long high, int low) {
    /// The length of an id in bytes.
    public static final int LENGTH = 12;

    /// The number of generators ids are drawn from, a power of two: twice the processors, so threads drawing at once
    /// rarely wait for one another.
    private static final int GENERATORS = Integer.highestOneBit(Math.max(1, Runtime.getRuntime().availableProcessors()) * 4 - 1);

    /// The generators, each an independently seeded DRBG with a lock of its own, so the ids of every agent, mux and
    /// TURN allocation of the process are not drawn under one lock. The platform default generator is not used: on
    /// Linux it is `NativePRNG`, whose instances share one global lock.
    private static final SecureRandom[] RANDOMS = generators();

    /// {@return a new id drawn from a cryptographically strong generator}
    ///
    /// Safe for concurrent use, and scales with the threads drawing ids: each draws from one of several generators
    /// chosen by its thread id.
    public static StunTransactionId random() {
        var bytes = new byte[LENGTH];
        RANDOMS[(int) Thread.currentThread().threadId() & (GENERATORS - 1)].nextBytes(bytes);
        return of(bytes);
    }

    /// {@return the generators of [#RANDOMS]}
    private static SecureRandom[] generators() {
        var result = new SecureRandom[GENERATORS];
        for (var index = 0; index < GENERATORS; index++) {
            try {
                result[index] = SecureRandom.getInstance("DRBG");
            } catch (NoSuchAlgorithmException exception) {
                result[index] = new SecureRandom();
            }
        }
        return result;
    }

    /// {@return the id stored at `offset` in `buffer`, which is not moved}
    ///
    /// The 12 bytes are read in network byte order whatever the buffer's order.
    ///
    /// @param buffer the buffer
    /// @param offset the absolute offset of the first of the 12 bytes
    /// @throws IndexOutOfBoundsException if the 12 bytes do not fit in the buffer's limit
    public static StunTransactionId read(ByteBuffer buffer, int offset) {
        var high = buffer.getLong(offset);
        var low = buffer.getInt(offset + 8);
        return buffer.order() == ByteOrder.BIG_ENDIAN
                ? new StunTransactionId(high, low)
                : new StunTransactionId(Long.reverseBytes(high), Integer.reverseBytes(low));
    }

    /// {@return the id held by a 12-byte array}
    ///
    /// @param bytes the id, big-endian
    /// @throws IllegalArgumentException if `bytes` is not 12 bytes long
    public static StunTransactionId of(byte[] bytes) {
        if (bytes.length != LENGTH) {
            throw new IllegalArgumentException("a transaction id has 12 bytes, not " + bytes.length);
        }
        var buffer = ByteBuffer.wrap(bytes);
        return new StunTransactionId(buffer.getLong(), buffer.getInt());
    }

    /// Writes the 12 bytes of the id at the buffer's position, which advances past them, in network byte order
    /// whatever the buffer's order.
    ///
    /// @param buffer the destination
    /// @throws java.nio.BufferOverflowException if fewer than 12 bytes remain
    public void write(ByteBuffer buffer) {
        if (buffer.order() == ByteOrder.BIG_ENDIAN) {
            buffer.putLong(high).putInt(low);
        } else {
            buffer.putLong(Long.reverseBytes(high)).putInt(Integer.reverseBytes(low));
        }
    }

    /// {@return a new 12-byte array holding the id, big-endian}
    public byte[] toByteArray() {
        return ByteBuffer.allocate(LENGTH).putLong(high).putInt(low).array();
    }

    /// {@return the id as 24 hexadecimal digits}
    @Override
    public String toString() {
        return HexFormat.of().formatHex(toByteArray());
    }
}
