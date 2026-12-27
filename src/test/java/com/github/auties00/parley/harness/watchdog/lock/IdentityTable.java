package com.github.auties00.parley.harness.watchdog.lock;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.lang.ref.WeakReference;
import java.util.function.Function;

/// A map from objects, by identity, to values, holding its keys weakly, whose lookups allocate nothing and take no
/// lock.
///
/// The lock-order tracker looks a lock up on every nested acquisition, on the thread that acquires it, so a lookup
/// must not allocate (the allocation tests of the suite measure the bytes their thread allocates) and must not
/// serialize the threads of a test on one lock. Writes take this table's monitor. Open addressing with linear
/// probing; entries whose key was collected stay in place until the next resize drops them.
final class IdentityTable<V> {
    private static final VarHandle SLOTS = MethodHandles.arrayElementVarHandle(Entry[].class);

    private static final class Entry<V> extends WeakReference<Object> {
        final int hash;
        final V value;

        Entry(Object key, int hash, V value) {
            super(key);
            this.hash = hash;
            this.value = value;
        }
    }

    private volatile Entry<V>[] slots = newSlots(1024);
    private int used;

    /// {@return the value of `key`, or `null`}
    V get(Object key) {
        var hash = System.identityHashCode(key);
        var table = slots;
        var mask = table.length - 1;
        for (var index = mix(hash) & mask; ; index = (index + 1) & mask) {
            @SuppressWarnings("unchecked")
            var entry = (Entry<V>) SLOTS.getAcquire(table, index);
            if (entry == null) {
                return null;
            }
            if (entry.hash == hash && entry.get() == key) {
                return entry.value;
            }
        }
    }

    /// {@return the value of `key`, computing and storing it first if there is none}
    V computeIfAbsent(Object key, Function<Object, V> factory) {
        var value = get(key);
        if (value != null) {
            return value;
        }
        synchronized (this) {
            value = get(key);
            if (value != null) {
                return value;
            }
            value = factory.apply(key);
            if ((used + 1) * 2 > slots.length) {
                resize();
            }
            insert(slots, new Entry<>(key, System.identityHashCode(key), value));
            used++;
            return value;
        }
    }

    /// {@return the number of entries whose key is still alive}
    synchronized int size() {
        var count = 0;
        for (var entry : slots) {
            if (entry != null && entry.get() != null) {
                count++;
            }
        }
        return count;
    }

    private void resize() {
        var live = size();
        var capacity = 1024;
        while (capacity < (live + 1) * 4) {
            capacity <<= 1;
        }
        var table = IdentityTable.<V>newSlots(capacity);
        for (var entry : slots) {
            if (entry != null && entry.get() != null) {
                insert(table, entry);
            }
        }
        used = live;
        slots = table;
    }

    private static <V> void insert(Entry<V>[] table, Entry<V> entry) {
        var mask = table.length - 1;
        var index = mix(entry.hash) & mask;
        while (SLOTS.getAcquire(table, index) != null) {
            index = (index + 1) & mask;
        }
        SLOTS.setRelease(table, index, entry);
    }

    private static int mix(int hash) {
        return hash ^ (hash >>> 16);
    }

    @SuppressWarnings("unchecked")
    private static <V> Entry<V>[] newSlots(int capacity) {
        return (Entry<V>[]) new Entry<?>[capacity];
    }
}
