package com.github.auties00.parley.jitter;

import java.util.Arrays;

/// The packets a jitter buffer holds, by unwrapped sequence number: a ring indexed by `sequence & mask` that grows
/// to cover the span between the lowest and the highest number held, so storing and finding the packet of every
/// arrival costs no boxed key and no tree node.
///
/// The ring has the smallest power-of-two capacity, at least [#INITIAL_CAPACITY], that covered the span held since it
/// was last cleared; the owner bounds the span ([#span()]), which bounds the ring, and [#clear()] gives the ring back
/// its initial capacity, so clearing costs no more than the slots of a small ring. The window also sums a weight of
/// the values it holds, the bytes they keep, so its owner can bound those too ([#weight()]). Not thread-safe.
///
/// @param <V> the value type
final class SequenceWindow<V> {
    /// The key of an empty slot; unwrapped sequence numbers are not negative.
    private static final long EMPTY = -1;
    /// The capacity of a new or cleared ring.
    static final int INITIAL_CAPACITY = 64;

    private long[] keys = emptyKeys(INITIAL_CAPACITY);
    private Object[] values = new Object[INITIAL_CAPACITY];
    /// The weight of a value.
    private final java.util.function.ToIntFunction<? super V> weigher;
    /// The summed weight of the values held.
    private long weight;
    private int size;

    /// Creates an empty window whose values weigh nothing.
    SequenceWindow() {
        this(value -> 0);
    }

    /// Creates an empty window.
    ///
    /// @param weigher the weight of a value, at least zero, the same every time a value is weighed
    SequenceWindow(java.util.function.ToIntFunction<? super V> weigher) {
        this.weigher = weigher;
    }
    /// The lowest key held, when [#size] is positive.
    private long lowest;
    /// The highest key held, when [#size] is positive.
    private long highest;

    /// {@return the value of a key, or `null`}
    @SuppressWarnings("unchecked")
    V get(long key) {
        var slot = (int) (key & (keys.length - 1));
        return keys[slot] == key ? (V) values[slot] : null;
    }

    /// {@return whether a key is held}
    boolean containsKey(long key) {
        return keys[(int) (key & (keys.length - 1))] == key;
    }

    /// Holds a value under a key, replacing the value it had.
    void put(long key, V value) {
        if (size == 0) {
            lowest = key;
            highest = key;
        } else {
            var low = Math.min(lowest, key);
            var high = Math.max(highest, key);
            if (high - low >= keys.length) {
                grow(high - low + 1);
            }
            lowest = low;
            highest = high;
        }
        var slot = (int) (key & (keys.length - 1));
        if (keys[slot] != key) {
            keys[slot] = key;
            size++;
        } else {
            weight -= weigh(values[slot]);
        }
        values[slot] = value;
        weight += weigher.applyAsInt(value);
    }

    /// {@return the weight of a value the ring holds}
    @SuppressWarnings("unchecked")
    private int weigh(Object value) {
        return weigher.applyAsInt((V) value);
    }

    /// Removes a key.
    ///
    /// @return the value it had, or `null`
    @SuppressWarnings("unchecked")
    V remove(long key) {
        var slot = (int) (key & (keys.length - 1));
        if (keys[slot] != key) {
            return null;
        }
        var value = (V) values[slot];
        keys[slot] = EMPTY;
        values[slot] = null;
        size--;
        weight -= weigher.applyAsInt(value);
        if (size > 0) {
            while (key == lowest && !containsKey(lowest)) {
                key = ++lowest;
            }
            while (!containsKey(highest)) {
                highest--;
            }
        }
        return value;
    }

    /// {@return the lowest key held}
    ///
    /// @throws java.util.NoSuchElementException if nothing is held
    long firstKey() {
        if (size == 0) {
            throw new java.util.NoSuchElementException();
        }
        return lowest;
    }

    /// Removes the lowest key.
    void removeFirst() {
        if (size > 0) {
            remove(lowest);
        }
    }

    /// Removes every key below `floor`.
    void removeBelow(long floor) {
        while (size > 0 && lowest < floor) {
            remove(lowest);
        }
    }

    /// {@return the keys held}
    int size() {
        return size;
    }

    /// {@return whether nothing is held}
    boolean isEmpty() {
        return size == 0;
    }

    /// {@return the summed weight of the values held}
    long weight() {
        return weight;
    }

    /// {@return the distance from the lowest key held to the highest, `0` when at most one is held}
    long span() {
        return size == 0 ? 0 : highest - lowest;
    }

    /// {@return the slots of the ring, for tests}
    int capacity() {
        return keys.length;
    }

    /// Removes every key, giving a grown ring back its initial capacity.
    void clear() {
        if (keys.length > INITIAL_CAPACITY) {
            keys = emptyKeys(INITIAL_CAPACITY);
            values = new Object[INITIAL_CAPACITY];
        } else if (size > 0) {
            Arrays.fill(keys, EMPTY);
            Arrays.fill(values, null);
        }
        size = 0;
        weight = 0;
    }

    private void grow(long span) {
        var capacity = keys.length;
        while (capacity < span) {
            capacity *= 2;
        }
        var grownKeys = emptyKeys(capacity);
        var grownValues = new Object[capacity];
        for (var slot = 0; slot < keys.length; slot++) {
            if (keys[slot] != EMPTY) {
                var target = (int) (keys[slot] & (capacity - 1));
                grownKeys[target] = keys[slot];
                grownValues[target] = values[slot];
            }
        }
        keys = grownKeys;
        values = grownValues;
    }

    private static long[] emptyKeys(int capacity) {
        var keys = new long[capacity];
        Arrays.fill(keys, EMPTY);
        return keys;
    }
}
