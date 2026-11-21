package com.github.auties00.parley.collect;

import java.util.NoSuchElementException;

/// A first-in, first-out queue of `long` values in a ring that doubles when it fills, so adding and removing a value
/// allocates nothing once the ring holds the queue's working size: the windows of frame sizes, frame times and frame
/// gaps the media paths keep per frame, which a deque of boxed values would allocate for on every frame. Not
/// thread-safe.
public final class LongRing {
    /// The values, the oldest at [#head]; the length is a power of two.
    private long[] values;
    /// The index of the oldest value.
    private int head;
    /// The number of values.
    private int size;

    /// Creates an empty ring.
    ///
    /// @param initialCapacity the values held before the ring first grows, positive; rounded up to a power of two
    /// @throws IllegalArgumentException if `initialCapacity` is not positive or above `2^30`
    public LongRing(int initialCapacity) {
        if (initialCapacity <= 0 || initialCapacity > 1 << 30) {
            throw new IllegalArgumentException("initialCapacity must be in 1..2^30: " + initialCapacity);
        }
        var capacity = 1;
        while (capacity < initialCapacity) {
            capacity <<= 1;
        }
        this.values = new long[capacity];
    }

    /// {@return the number of values}
    public int size() {
        return size;
    }

    /// {@return whether the ring holds no value}
    public boolean isEmpty() {
        return size == 0;
    }

    /// Appends a value after the newest one, growing the ring when it is full.
    ///
    /// @param value the value
    public void addLast(long value) {
        if (size == values.length) {
            grow();
        }
        values[(head + size) & (values.length - 1)] = value;
        size++;
    }

    /// {@return the oldest value}
    ///
    /// @throws NoSuchElementException if the ring is empty
    public long peekFirst() {
        if (size == 0) {
            throw new NoSuchElementException("the ring is empty");
        }
        return values[head];
    }

    /// Removes the oldest value.
    ///
    /// @return the value removed
    /// @throws NoSuchElementException if the ring is empty
    public long pollFirst() {
        var value = peekFirst();
        head = (head + 1) & (values.length - 1);
        size--;
        return value;
    }

    /// {@return the value `index` places after the oldest one}
    ///
    /// @param index the position from the oldest value, `0..size() - 1`
    /// @throws IndexOutOfBoundsException if `index` is out of range
    public long get(int index) {
        if (index < 0 || index >= size) {
            throw new IndexOutOfBoundsException("index " + index + " of " + size);
        }
        return values[(head + index) & (values.length - 1)];
    }

    /// Removes every value, keeping the ring's capacity.
    public void clear() {
        head = 0;
        size = 0;
    }

    /// Replaces the values with those of another ring, oldest first.
    ///
    /// @param other the ring to copy
    public void copyFrom(LongRing other) {
        clear();
        for (var index = 0; index < other.size; index++) {
            addLast(other.get(index));
        }
    }

    /// Doubles the ring, moving the values to its start in order.
    private void grow() {
        if (values.length == 1 << 30) {
            throw new IllegalStateException("the ring cannot grow past 2^30 values");
        }
        var grown = new long[values.length << 1];
        for (var index = 0; index < size; index++) {
            grown[index] = values[(head + index) & (values.length - 1)];
        }
        values = grown;
        head = 0;
    }
}
