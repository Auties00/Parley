package com.github.auties00.parley.rtp.session;

import java.util.Arrays;
import java.util.function.Predicate;

/// A map from SSRCs (unsigned 32-bit values) to values, by linear probing on primitive keys, so the lookup each packet
/// costs boxes nothing, that remembers the order its entries were inserted in, or last used in when created in access
/// order, so the eldest can be evicted in constant amortized time.
///
/// The order is a queue of `(key, stamp)` pairs; an entry's current stamp is kept beside it, so a pair whose entry was
/// removed or used again since is stale and skipped. The queue is compacted when it fills. Not thread-safe.
///
/// @param <V> the value type
final class SsrcMap<V> {
    /// The key of an empty slot; no SSRC is negative.
    private static final long EMPTY = -1;

    private final boolean accessOrder;
    private long[] keys;
    private Object[] values;
    private long[] stamps;
    private int size;
    private long clock;
    private long[] orderKeys = new long[16];
    private long[] orderStamps = new long[16];
    private int orderHead;
    private int orderCount;

    /// Receives the entries of a map.
    ///
    /// @param <V> the value type
    @FunctionalInterface
    interface Visitor<V> {
        /// Receives one entry.
        void visit(long key, V value);
    }

    /// Creates an empty map.
    ///
    /// @param accessOrder whether [#get(long)] and replacing a value make an entry the newest, as in a least recently
    ///                    used cache, rather than only inserting it
    SsrcMap(boolean accessOrder) {
        this.accessOrder = accessOrder;
        this.keys = new long[16];
        this.values = new Object[16];
        this.stamps = new long[16];
        Arrays.fill(keys, EMPTY);
    }

    /// {@return the value of a key, or `null`; in access order the entry becomes the newest}
    @SuppressWarnings("unchecked")
    V get(long key) {
        var slot = find(key);
        if (slot < 0) {
            return null;
        }
        if (accessOrder) {
            touch(slot);
        }
        return (V) values[slot];
    }

    /// {@return the value of a key, or `null`, leaving the order as it is}
    @SuppressWarnings("unchecked")
    V peek(long key) {
        var slot = find(key);
        return slot < 0 ? null : (V) values[slot];
    }

    /// Maps a key to a value; a new key becomes the newest, and so does a replaced one in access order.
    ///
    /// @return the previous value, or `null`
    @SuppressWarnings("unchecked")
    V put(long key, V value) {
        var slot = find(key);
        if (slot >= 0) {
            var previous = (V) values[slot];
            values[slot] = value;
            if (accessOrder) {
                touch(slot);
            }
            return previous;
        }
        if ((size + 1) * 2 > keys.length) {
            resize(keys.length * 2);
        }
        slot = home(key, keys.length);
        while (keys[slot] != EMPTY) {
            slot = (slot + 1) & (keys.length - 1);
        }
        keys[slot] = key;
        values[slot] = value;
        stamps[slot] = ++clock;
        size++;
        enqueue(key, stamps[slot]);
        return null;
    }

    /// Removes a key.
    ///
    /// @return the value it had, or `null`
    @SuppressWarnings("unchecked")
    V remove(long key) {
        var slot = find(key);
        if (slot < 0) {
            return null;
        }
        var previous = (V) values[slot];
        delete(slot);
        return previous;
    }

    /// Removes the eldest entry: the first inserted, or least recently used in access order.
    ///
    /// @return its key, or `-1` when the map is empty
    long removeEldest() {
        while (orderCount > 0) {
            var key = orderKeys[orderHead];
            var stamp = orderStamps[orderHead];
            orderHead = (orderHead + 1) & (orderKeys.length - 1);
            orderCount--;
            var slot = find(key);
            if (slot >= 0 && stamps[slot] == stamp) {
                delete(slot);
                return key;
            }
        }
        return EMPTY;
    }

    /// Removes every entry whose value matches.
    void removeIf(Predicate<? super V> filter) {
        var doomed = new long[Math.min(size, 16)];
        var count = 0;
        for (var slot = 0; slot < keys.length; slot++) {
            @SuppressWarnings("unchecked")
            var value = (V) values[slot];
            if (keys[slot] != EMPTY && filter.test(value)) {
                if (count == doomed.length) {
                    doomed = Arrays.copyOf(doomed, count * 2);
                }
                doomed[count++] = keys[slot];
            }
        }
        for (var i = 0; i < count; i++) {
            remove(doomed[i]);
        }
    }

    /// Visits every entry, eldest first.
    @SuppressWarnings("unchecked")
    void forEachInOrder(Visitor<? super V> visitor) {
        for (var i = 0; i < orderCount; i++) {
            var at = (orderHead + i) & (orderKeys.length - 1);
            var slot = find(orderKeys[at]);
            if (slot >= 0 && stamps[slot] == orderStamps[at]) {
                visitor.visit(keys[slot], (V) values[slot]);
            }
        }
    }

    /// {@return the entries}
    int size() {
        return size;
    }

    private void touch(int slot) {
        var tail = (orderHead + orderCount - 1) & (orderKeys.length - 1);
        if (orderCount > 0 && orderKeys[tail] == keys[slot] && orderStamps[tail] == stamps[slot]) {
            return;
        }
        stamps[slot] = ++clock;
        enqueue(keys[slot], stamps[slot]);
    }

    private void enqueue(long key, long stamp) {
        if (orderCount == orderKeys.length) {
            compact();
        }
        var tail = (orderHead + orderCount) & (orderKeys.length - 1);
        orderKeys[tail] = key;
        orderStamps[tail] = stamp;
        orderCount++;
    }

    /// Drops the stale pairs of the order queue, in place, and doubles it when the live ones fill more than half.
    ///
    /// Compacting in place keeps the steady state free of garbage: with several SSRCs interleaving, as audio and
    /// video share a BUNDLE transport, every lookup enqueues a pair and the queue fills every few packets.
    private void compact() {
        var mask = orderKeys.length - 1;
        var kept = 0;
        for (var i = 0; i < orderCount; i++) {
            var at = (orderHead + i) & mask;
            var slot = find(orderKeys[at]);
            if (slot >= 0 && stamps[slot] == orderStamps[at]) {
                // The write position trails the read position, so no unread pair is overwritten
                var to = (orderHead + kept) & mask;
                orderKeys[to] = orderKeys[at];
                orderStamps[to] = orderStamps[at];
                kept++;
            }
        }
        orderCount = kept;
        if (kept * 2 > orderKeys.length) {
            var capacity = orderKeys.length * 2;
            var grownKeys = new long[capacity];
            var grownStamps = new long[capacity];
            for (var i = 0; i < kept; i++) {
                var at = (orderHead + i) & mask;
                grownKeys[i] = orderKeys[at];
                grownStamps[i] = orderStamps[at];
            }
            orderKeys = grownKeys;
            orderStamps = grownStamps;
            orderHead = 0;
        }
    }

    private int find(long key) {
        var mask = keys.length - 1;
        for (var slot = home(key, keys.length); ; slot = (slot + 1) & mask) {
            var candidate = keys[slot];
            if (candidate == key) {
                return slot;
            }
            if (candidate == EMPTY) {
                return -1;
            }
        }
    }

    /// Empties a slot, moving later entries of its probe run back so no lookup stops early.
    private void delete(int slot) {
        var mask = keys.length - 1;
        var hole = slot;
        for (var next = (hole + 1) & mask; keys[next] != EMPTY; next = (next + 1) & mask) {
            var home = home(keys[next], keys.length);
            // The entry at `next` may fill the hole when its home is not cyclically within (hole, next]
            if (((next - home) & mask) >= ((next - hole) & mask)) {
                keys[hole] = keys[next];
                values[hole] = values[next];
                stamps[hole] = stamps[next];
                hole = next;
            }
        }
        keys[hole] = EMPTY;
        values[hole] = null;
        size--;
    }

    private void resize(int capacity) {
        var oldKeys = keys;
        var oldValues = values;
        var oldStamps = stamps;
        keys = new long[capacity];
        values = new Object[capacity];
        stamps = new long[capacity];
        Arrays.fill(keys, EMPTY);
        for (var i = 0; i < oldKeys.length; i++) {
            if (oldKeys[i] != EMPTY) {
                var slot = home(oldKeys[i], capacity);
                while (keys[slot] != EMPTY) {
                    slot = (slot + 1) & (capacity - 1);
                }
                keys[slot] = oldKeys[i];
                values[slot] = oldValues[i];
                stamps[slot] = oldStamps[i];
            }
        }
    }

    private static int home(long key, int capacity) {
        return (int) ((key * 0x9E3779B97F4A7C15L) >>> 40) & (capacity - 1);
    }
}
