package com.github.auties00.parley.transport;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.util.Arrays;
import java.util.function.LongConsumer;

/// A growing set of SSRCs whose lookups take no lock and allocate nothing, for the per-packet checks of the
/// [SrtpKeying.Symmetric] guard.
///
/// An open-addressing table of `long`s with linear probing, `-1` marking a free slot. Additions are rare (once per
/// new SSRC) and made by one thread at a time under the owner's lock; lookups run on any thread without it. A slot is
/// written with release semantics after the table holding it was published, and a grown table is published whole
/// through a volatile field, so a lookup either finds an SSRC added before it began or misses one added meanwhile,
/// never reads a torn value; an owner that must not miss one checks again under its lock.
final class SsrcSet {
    /// The access to the slots of a table with release and acquire semantics.
    private static final VarHandle SLOTS = MethodHandles.arrayElementVarHandle(long[].class);

    /// The value of a free slot, which no SSRC takes.
    private static final long FREE = -1;

    /// The slots, a power of two of them, at most half full; replaced whole when it grows.
    private volatile long[] table = newTable(16);

    /// The SSRCs held; written under the owner's lock.
    private int size;

    /// {@return whether the set holds `ssrc`}; takes no lock
    ///
    /// @param ssrc an SSRC, from `0` to `2^32 - 1`
    boolean contains(long ssrc) {
        var slots = table;
        var mask = slots.length - 1;
        for (var index = mix(ssrc) & mask; ; index = (index + 1) & mask) {
            var value = (long) SLOTS.getAcquire(slots, index);
            if (value == ssrc) {
                return true;
            }
            if (value == FREE) {
                return false;
            }
        }
    }

    /// Adds `ssrc`; the caller holds the owner's lock.
    ///
    /// @param ssrc an SSRC, from `0` to `2^32 - 1`
    /// @return whether the set did not hold it before
    boolean add(long ssrc) {
        if (contains(ssrc)) {
            return false;
        }
        var slots = table;
        if ((size + 1) * 2 > slots.length) {
            var grown = newTable(slots.length * 2);
            for (var value : slots) {
                if (value != FREE) {
                    insert(grown, value);
                }
            }
            insert(grown, ssrc);
            table = grown;
        } else {
            insert(slots, ssrc);
        }
        size++;
        return true;
    }

    /// {@return the SSRCs held}
    int size() {
        return size;
    }

    /// Calls `action` with every SSRC held, in no particular order; the caller holds the owner's lock or owns the set
    /// alone.
    ///
    /// @param action the action
    void forEach(LongConsumer action) {
        for (var value : table) {
            if (value != FREE) {
                action.accept(value);
            }
        }
    }

    /// Writes `ssrc` into the first free slot of its probe sequence in `slots`, with release semantics.
    private static void insert(long[] slots, long ssrc) {
        var mask = slots.length - 1;
        var index = mix(ssrc) & mask;
        while ((long) SLOTS.getAcquire(slots, index) != FREE) {
            index = (index + 1) & mask;
        }
        SLOTS.setRelease(slots, index, ssrc);
    }

    /// {@return a table of `capacity` free slots}
    private static long[] newTable(int capacity) {
        var slots = new long[capacity];
        Arrays.fill(slots, FREE);
        return slots;
    }

    /// {@return the slot index bits of `ssrc`: a multiplicative hash, so SSRCs that differ only in their high bits
    /// still spread}
    private static int mix(long ssrc) {
        var hash = ssrc * 0x9E3779B97F4A7C15L;
        return (int) (hash ^ (hash >>> 32));
    }
}
