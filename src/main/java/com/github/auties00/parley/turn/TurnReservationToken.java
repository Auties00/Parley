package com.github.auties00.parley.turn;

import java.nio.ByteBuffer;
import java.util.Objects;

/// The `RESERVATION-TOKEN` of a relayed port a TURN server reserved for a later allocation: eight opaque bytes, held
/// as one big-endian `long`.
///
/// An allocation that asked [TurnAllocationOptions#withReserveNextPort(boolean)] to reserve the next port reports it in
/// [TurnAllocation#reservationToken()], and [TurnAllocationOptions#withReservationToken(TurnReservationToken)] hands
/// it to the Allocate request that claims that port.
///
/// @param value the eight bytes of the token, the first one the most significant
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html#section-14.9 RFC 8656 section 14.9: RESERVATION-TOKEN
public record TurnReservationToken(long value) {
    /// The length of a token on the wire, in bytes.
    public static final int LENGTH = Long.BYTES;

    /// {@return the token of eight bytes, as a `RESERVATION-TOKEN` carries them}
    ///
    /// @param bytes the token's bytes
    /// @throws IllegalArgumentException if `bytes` is not eight bytes long
    public static TurnReservationToken of(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes cannot be null");
        if (bytes.length != LENGTH) {
            throw new IllegalArgumentException("a reservation token is eight bytes: " + bytes.length);
        }
        return new TurnReservationToken(ByteBuffer.wrap(bytes).getLong());
    }

    /// {@return a new array holding the eight bytes of the token, as a `RESERVATION-TOKEN` carries them}
    public byte[] toByteArray() {
        return ByteBuffer.allocate(LENGTH).putLong(value).array();
    }

    @Override
    public String toString() {
        return "TurnReservationToken[%016x]".formatted(value);
    }
}
