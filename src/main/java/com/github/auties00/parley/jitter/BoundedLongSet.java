package com.github.auties00.parley.jitter;

import java.util.Arrays;

/// A set of `long` values that keeps at most a fixed number of the largest ones, without boxing: the frame ends,
/// lost sequence numbers and released frame ids an assembler remembers, which arrive mostly in increasing order.
///
/// The values are kept sorted in a run of an array twice the capacity long, so appending a new largest value and
/// dropping the smallest move nothing until the run reaches the end of the array, which then compacts it once.
/// Not thread-safe.
final class BoundedLongSet {
    /// The most values kept.
    private final int capacity;
    /// The sorted values, in `start..end`.
    private final long[] values;
    /// The index of the smallest value.
    private int start;
    /// The index after the largest value.
    private int end;

    /// Creates an empty set.
    ///
    /// @param capacity the most values kept, positive; adding past it drops the smallest
    BoundedLongSet(int capacity) {
        this.capacity = capacity;
        this.values = new long[capacity * 2];
    }

    /// {@return the number of values}
    int size() {
        return end - start;
    }

    /// {@return whether the set holds `value`}
    boolean contains(long value) {
        return Arrays.binarySearch(values, start, end, value) >= 0;
    }

    /// Adds a value, dropping the smallest when the set would pass its capacity.
    void add(long value) {
        int at;
        if (end == start || value > values[end - 1]) {
            at = end;
        } else {
            var found = Arrays.binarySearch(values, start, end, value);
            if (found >= 0) {
                return;
            }
            at = -found - 1;
        }
        if (end == values.length) {
            var size = end - start;
            System.arraycopy(values, start, values, 0, size);
            at -= start;
            start = 0;
            end = size;
        }
        System.arraycopy(values, at, values, at + 1, end - at);
        values[at] = value;
        end++;
        if (end - start > capacity) {
            start++;
        }
    }

    /// Removes a value, if present.
    void remove(long value) {
        var found = Arrays.binarySearch(values, start, end, value);
        if (found < 0) {
            return;
        }
        System.arraycopy(values, found + 1, values, found, end - found - 1);
        end--;
    }

    /// Removes every value.
    void clear() {
        start = 0;
        end = 0;
    }
}
