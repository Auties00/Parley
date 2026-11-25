package com.github.auties00.parley.jitter;

/// Extends a wrapping counter (a 32-bit timestamp, a 16-bit sequence number, a 15-bit picture id, an 8-bit
/// `TL0PICIDX`) to a monotonic `long`, taking each new value as the nearest one to the newest seen.
final class Unwrapper {
    /// The modulus of the counter.
    private final long modulus;

    /// The newest unwrapped value, or `-1` before the first.
    private long newest = -1;

    /// Creates an unwrapper for a counter of `bits` bits.
    Unwrapper(int bits) {
        this.modulus = 1L << bits;
    }

    /// {@return the unwrapped value of a counter value; the first unwraps to itself plus one modulus, so values
    /// slightly before it stay non-negative}
    long unwrap(long value) {
        var result = peek(value);
        if (result > newest) {
            newest = result;
        }
        return result;
    }

    /// Takes a counter value as the newest one, unwrapped to the least value above `floor` it can stand for, so the
    /// values after it continue above every value unwrapped before: for a counter that restarted lower.
    ///
    /// @param value the counter value
    /// @param floor the value its unwrapped value must exceed, non-negative
    void jumpPast(long value, long floor) {
        newest = floor + 1 + Math.floorMod(value - (floor + 1), modulus);
    }

    /// {@return the value [#unwrap(long)] would return for a counter value, without taking it as seen}
    long peek(long value) {
        if (newest < 0) {
            return modulus + Math.floorMod(value, modulus);
        }
        var delta = Math.floorMod(value - newest, modulus);
        if (delta > modulus / 2) {
            delta -= modulus;
        }
        return newest + delta;
    }
}
