package com.github.auties00.parley.collect;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.NoSuchElementException;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [LongRing] and [SortedLongMap] against the boxed JDK collections they replace on the media paths, and that
/// neither allocates once it holds its working size.
@DisplayName("primitive collections")
class PrimitiveCollectionsTest {
    @Test
    @DisplayName("a long ring behaves as a deque of boxed values, across growth and wrap-around")
    void ringMatchesDeque() {
        var random = FuzzInputs.random(0x5EED);
        var ring = new LongRing(3);
        var reference = new ArrayDeque<Long>();
        for (var step = 0; step < FuzzInputs.iterations(200_000); step++) {
            switch (random.nextInt(reference.size() > 200 ? 2 : 4)) {
                case 0 -> {
                    if (!reference.isEmpty()) {
                        assertEquals(reference.pollFirst(), ring.pollFirst());
                    }
                }
                case 1 -> {
                    if (random.nextInt(50) == 0) {
                        ring.clear();
                        reference.clear();
                    }
                }
                default -> {
                    var value = random.nextLong();
                    ring.addLast(value);
                    reference.addLast(value);
                }
            }
            assertEquals(reference.size(), ring.size());
            if (!reference.isEmpty()) {
                assertEquals(reference.peekFirst(), ring.peekFirst());
                assertEquals(reference.peekLast(), ring.get(ring.size() - 1));
            }
        }
        var copy = new LongRing(1);
        copy.copyFrom(ring);
        assertEquals(new ArrayList<>(reference), values(copy));
        assertThrows(NoSuchElementException.class, () -> new LongRing(4).pollFirst());
        assertThrows(IndexOutOfBoundsException.class, () -> new LongRing(4).get(0));
        assertThrows(IllegalArgumentException.class, () -> new LongRing(0));
    }

    @Test
    @DisplayName("a sorted long map behaves as a tree map, for keys mostly increasing with reordering and removals")
    void mapMatchesTreeMap() {
        var random = FuzzInputs.random(0x7AEE);
        var map = new SortedLongMap<String>(2);
        var reference = new TreeMap<Long, String>();
        var next = 1_000_000L;
        for (var step = 0; step < FuzzInputs.iterations(100_000); step++) {
            switch (random.nextInt(reference.size() > 300 ? 3 : 10)) {
                case 0, 1, 2 -> {
                    if (!reference.isEmpty()) {
                        assertEquals(reference.pollFirstEntry().getValue(), map.removeFirst());
                    }
                }
                case 3 -> {
                    var key = next - random.nextInt(50);
                    assertEquals(reference.remove(key), map.remove(key));
                }
                case 4 -> {
                    if (random.nextInt(100) == 0) {
                        map.clear();
                        reference.clear();
                    }
                }
                default -> {
                    var key = random.nextInt(5) == 0 ? next - random.nextInt(40) : (next += random.nextInt(1, 4));
                    var value = Long.toString(key) + step;
                    map.put(key, value);
                    reference.put(key, value);
                }
            }
            assertEquals(reference.size(), map.size());
            var probe = next - random.nextInt(60);
            assertEquals(reference.get(probe), map.get(probe));
            assertEquals(reference.containsKey(probe), map.containsKey(probe));
            var ceiling = reference.ceilingKey(probe);
            var position = map.ceiling(probe);
            if (ceiling == null) {
                assertEquals(-1, position);
            } else {
                assertEquals(ceiling, map.keyAt(position));
                assertEquals(reference.get(ceiling), map.valueAt(position));
            }
            if (!reference.isEmpty()) {
                assertEquals(reference.firstKey(), map.keyAt(0));
                assertEquals(reference.lastKey(), map.keyAt(map.size() - 1));
            }
        }
        assertNull(new SortedLongMap<String>(1).get(5));
        assertThrows(NoSuchElementException.class, () -> new SortedLongMap<String>(1).removeFirst());
        assertThrows(IndexOutOfBoundsException.class, () -> new SortedLongMap<String>(1).keyAt(0));
    }

    @Test
    @DisplayName("allocates nothing per value once a ring or a map holds its working size")
    void noAllocation() {
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var ring = new LongRing(32);
        var map = new SortedLongMap<String>(64);
        var value = "slot";
        for (var i = 0; i < 1_000; i++) {
            ring.addLast(System.nanoTime());
            if (ring.size() > 30) {
                ring.pollFirst();
            }
            map.put(1_000_000_000L + i * 960L, value);
            if (map.size() > 50) {
                map.removeFirst();
            }
        }
        var before = threads.getCurrentThreadAllocatedBytes();
        for (var i = 1_000; i < 101_000; i++) {
            ring.addLast(System.nanoTime());
            if (ring.size() > 30) {
                ring.pollFirst();
            }
            map.put(1_000_000_000L + i * 960L, value);
            if (map.size() > 50) {
                map.removeFirst();
            }
        }
        var allocated = threads.getCurrentThreadAllocatedBytes() - before;
        // A deque of Long and a TreeMap allocated about 72 bytes a step
        assertTrue(allocated < 10_000, allocated + " bytes over 100,000 steps");
    }

    private static ArrayList<Long> values(LongRing ring) {
        var out = new ArrayList<Long>();
        for (var index = 0; index < ring.size(); index++) {
            out.add(ring.get(index));
        }
        return out;
    }
}
