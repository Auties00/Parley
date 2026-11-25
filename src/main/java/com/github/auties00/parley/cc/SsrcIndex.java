package com.github.auties00.parley.cc;

/// A fixed-capacity map from SSRCs to small non-negative indexes, by linear probing on primitive keys, so the lookup
/// a packet makes boxes nothing and a removal leaves no tombstone. Not thread-safe.
final class SsrcIndex {
    /// The SSRC of each slot, valid where [#values] is not `0`.
    private final long[] keys;
    /// The index of the SSRC in the same slot of [#keys], plus one; `0` for an empty slot.
    private final int[] values;
    /// The shift that takes the top bits of a mixed SSRC as its home slot.
    private final int shift;

    /// Creates an empty index.
    ///
    /// @param capacity the most SSRCs it holds, a power of two; the table has twice as many slots, so probing stays
    ///                 short
    SsrcIndex(int capacity) {
        if (capacity <= 0 || Integer.bitCount(capacity) != 1) {
            throw new IllegalArgumentException("capacity must be a power of two: " + capacity);
        }
        var slots = capacity * 2;
        this.keys = new long[slots];
        this.values = new int[slots];
        this.shift = 64 - Integer.numberOfTrailingZeros(slots);
    }

    /// {@return the first slot an SSRC probes}
    private int home(long ssrc) {
        return (int) ((ssrc * 0x9E37_79B9_7F4A_7C15L) >>> shift);
    }

    /// {@return the index of an SSRC, or `-1` when it has none}
    int get(long ssrc) {
        var mask = keys.length - 1;
        var slot = home(ssrc);
        int value;
        while ((value = values[slot]) != 0) {
            if (keys[slot] == ssrc) {
                return value - 1;
            }
            slot = (slot + 1) & mask;
        }
        return -1;
    }

    /// Adds an SSRC the index does not hold; the caller keeps the number of SSRCs within the capacity.
    ///
    /// @param ssrc  the SSRC
    /// @param index its index, non-negative
    void put(long ssrc, int index) {
        var mask = keys.length - 1;
        var slot = home(ssrc);
        while (values[slot] != 0) {
            slot = (slot + 1) & mask;
        }
        keys[slot] = ssrc;
        values[slot] = index + 1;
    }

    /// Removes an SSRC, if the index holds it, shifting back the entries probed past it so no lookup stops early.
    void remove(long ssrc) {
        var mask = keys.length - 1;
        var slot = home(ssrc);
        while (keys[slot] != ssrc || values[slot] == 0) {
            if (values[slot] == 0) {
                return;
            }
            slot = (slot + 1) & mask;
        }
        var hole = slot;
        var next = (hole + 1) & mask;
        while (values[next] != 0) {
            // The entry at next moves into the hole unless its home lies in the cyclic range (hole, next], where a
            // lookup reaches it without passing the hole
            if (((next - home(keys[next])) & mask) >= ((next - hole) & mask)) {
                keys[hole] = keys[next];
                values[hole] = values[next];
                hole = next;
            }
            next = (next + 1) & mask;
        }
        values[hole] = 0;
    }
}
