package com.github.auties00.parley.collect;

import java.util.Arrays;
import java.util.NoSuchElementException;
import java.util.Objects;

/// A map from `long` keys to values, kept sorted by key in two parallel arrays, so a lookup is a binary search and an
/// entry costs no boxed key and no node: the packets a playout buffer holds by timestamp, which arrive mostly in
/// increasing order and leave from the oldest.
///
/// The entries sit in a run of the arrays that moves toward their end: adding a new largest key and removing the
/// smallest move nothing, an entry added before others shifts the larger ones, and the run is moved back to the start,
/// or the arrays doubled, only when it reaches their end. Entries are reached by position from the smallest key:
/// [#ceiling(long)] finds one, [#keyAt(int)] and [#valueAt(int)] read it. Not thread-safe.
///
/// @param <V> the type of the values
public final class SortedLongMap<V> {
    /// The keys, sorted, in `start..end`.
    private long[] keys;
    /// The value of each key of [#keys].
    private Object[] values;
    /// The index of the smallest key.
    private int start;
    /// The index after the largest key.
    private int end;

    /// Creates an empty map.
    ///
    /// @param initialCapacity the entries held before the arrays first grow, positive
    /// @throws IllegalArgumentException if `initialCapacity` is not positive
    public SortedLongMap(int initialCapacity) {
        if (initialCapacity <= 0) {
            throw new IllegalArgumentException("initialCapacity must be positive: " + initialCapacity);
        }
        this.keys = new long[initialCapacity];
        this.values = new Object[initialCapacity];
    }

    /// {@return the number of entries}
    public int size() {
        return end - start;
    }

    /// {@return whether the map holds no entry}
    public boolean isEmpty() {
        return end == start;
    }

    /// {@return whether the map holds `key`}
    ///
    /// @param key the key
    public boolean containsKey(long key) {
        return search(key) >= 0;
    }

    /// {@return the value of `key`, or `null` when the map does not hold it}
    ///
    /// @param key the key
    public V get(long key) {
        var index = search(key);
        return index >= 0 ? value(index) : null;
    }

    /// Adds an entry, or replaces the value of a key the map holds.
    ///
    /// @param key   the key
    /// @param value the value
    public void put(long key, V value) {
        Objects.requireNonNull(value, "value cannot be null");
        var index = search(key);
        if (index >= 0) {
            values[index] = value;
            return;
        }
        var at = -index - 1;
        if (end == keys.length) {
            var offset = makeRoom();
            at -= offset;
        }
        if (at < end) {
            System.arraycopy(keys, at, keys, at + 1, end - at);
            System.arraycopy(values, at, values, at + 1, end - at);
        }
        keys[at] = key;
        values[at] = value;
        end++;
    }

    /// Removes the entry of `key`.
    ///
    /// @param key the key
    /// @return the value it held, or `null` when the map does not hold `key`
    public V remove(long key) {
        var index = search(key);
        if (index < 0) {
            return null;
        }
        var value = value(index);
        if (index == start) {
            values[start++] = null;
        } else {
            System.arraycopy(keys, index + 1, keys, index, end - index - 1);
            System.arraycopy(values, index + 1, values, index, end - index - 1);
            values[--end] = null;
        }
        if (start == end) {
            start = 0;
            end = 0;
        }
        return value;
    }

    /// Removes the entry of the smallest key.
    ///
    /// @return the value it held
    /// @throws NoSuchElementException if the map is empty
    public V removeFirst() {
        if (isEmpty()) {
            throw new NoSuchElementException("the map is empty");
        }
        return remove(keys[start]);
    }

    /// {@return the position from the smallest key of the entry with the least key at or above `key`, or `-1` when
    /// every key is below it}
    ///
    /// @param key the key
    public int ceiling(long key) {
        var index = search(key);
        var at = index >= 0 ? index : -index - 1;
        return at < end ? at - start : -1;
    }

    /// {@return the key at a position from the smallest key}
    ///
    /// @param position the position, `0..size() - 1`
    /// @throws IndexOutOfBoundsException if `position` is out of range
    public long keyAt(int position) {
        return keys[checkedIndex(position)];
    }

    /// {@return the value at a position from the smallest key}
    ///
    /// @param position the position, `0..size() - 1`
    /// @throws IndexOutOfBoundsException if `position` is out of range
    public V valueAt(int position) {
        return value(checkedIndex(position));
    }

    /// Removes every entry, keeping the capacity.
    public void clear() {
        Arrays.fill(values, start, end, null);
        start = 0;
        end = 0;
    }

    /// {@return the array index of a position, checked}
    private int checkedIndex(int position) {
        if (position < 0 || position >= end - start) {
            throw new IndexOutOfBoundsException("position " + position + " of " + (end - start));
        }
        return start + position;
    }

    /// {@return the array index of `key`, or `-(insertion index) - 1` when the map does not hold it}
    private int search(long key) {
        // Most lookups name the newest or the oldest key, which skip the search
        if (end > start) {
            var last = keys[end - 1];
            if (key > last) {
                return -end - 1;
            }
            if (key == last) {
                return end - 1;
            }
            if (keys[start] == key) {
                return start;
            }
        }
        return Arrays.binarySearch(keys, start, end, key);
    }

    /// Makes room for one more entry at the end of the arrays: moves the run to their start when it does not begin
    /// there, else doubles them.
    ///
    /// @return how far the run moved toward the start
    private int makeRoom() {
        var offset = start;
        if (offset > 0) {
            System.arraycopy(keys, start, keys, 0, end - start);
            System.arraycopy(values, start, values, 0, end - start);
            Arrays.fill(values, Math.max(end - start, start), end, null);
        } else {
            keys = Arrays.copyOf(keys, keys.length * 2);
            values = Arrays.copyOf(values, values.length * 2);
        }
        end -= offset;
        start = 0;
        return offset;
    }

    @SuppressWarnings("unchecked")
    private V value(int index) {
        return (V) values[index];
    }
}
