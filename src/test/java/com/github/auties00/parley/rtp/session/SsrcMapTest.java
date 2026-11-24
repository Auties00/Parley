package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the primitive SSRC map against a `LinkedHashMap` of the same order, through random puts, gets, removals,
/// evictions of the eldest and filtered removals over a key space small enough to collide often.
@DisplayName("SSRC map")
class SsrcMapTest {
    @ParameterizedTest(name = "access order: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("behaves as a LinkedHashMap of the same order")
    void matchesLinkedHashMap(boolean accessOrder) {
        var random = FuzzInputs.random(accessOrder ? 7 : 3);
        var map = new SsrcMap<Integer>(accessOrder);
        var reference = new LinkedHashMap<Long, Integer>(16, 0.75f, accessOrder);
        for (var round = 0; round < FuzzInputs.iterations(200_000); round++) {
            var key = random.nextInt(4) == 0 ? random.nextLong(1L << 32) : random.nextInt(300) * 0x00A0_0001L;
            switch (random.nextInt(7)) {
                case 0, 1 -> assertEquals(reference.put(key, round), map.put(key, round));
                case 2 -> assertEquals(reference.get(key), map.get(key));
                case 3 -> assertEquals(reference.remove(key), map.remove(key));
                case 4 -> {
                    var eldest = reference.isEmpty() ? -1L : reference.keySet().iterator().next();
                    reference.remove(eldest);
                    assertEquals(eldest, map.removeEldest());
                }
                case 5 -> assertEquals(reference.containsKey(key), map.peek(key) != null);
                default -> {
                    if (random.nextInt(500) == 0) {
                        var bound = round;
                        reference.values().removeIf(value -> value < bound - 1000);
                        map.removeIf(value -> value < bound - 1000);
                    }
                }
            }
            if (round % 1000 == 0) {
                assertEquals(entries(reference), entries(map));
            }
        }
        assertEquals(reference.size(), map.size());
        assertEquals(entries(reference), entries(map));
    }

    @ParameterizedTest(name = "{0} SSRCs")
    @ValueSource(ints = {2, 4, 16})
    @DisplayName("allocates nothing looking up interleaved SSRCs in access order, as audio and video in one BUNDLE do")
    void interleavedLookupsAllocateNothing(int ssrcs) {
        var map = new SsrcMap<Integer>(true);
        for (var i = 0; i < ssrcs; i++) {
            map.put(0x1000L + i, i);
        }
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var sum = 0L;
        // Warm up so the lookups are compiled and the order queue has reached its steady size
        for (var i = 0; i < 200_000; i++) {
            sum += map.get(0x1000L + i % ssrcs);
        }
        var before = threads.getCurrentThreadAllocatedBytes();
        for (var i = 0; i < 1_000_000; i++) {
            sum += map.get(0x1000L + i % ssrcs);
        }
        var allocated = threads.getCurrentThreadAllocatedBytes() - before;
        assertTrue(sum > 0);
        // A compaction that allocated fresh queue arrays cost about 20 bytes per lookup, 20 MB over the loop
        assertTrue(allocated < 64 * 1024, "1,000,000 lookups allocated " + allocated + " bytes");
        assertEquals(ssrcs, map.size());
    }

    private static List<String> entries(Map<Long, Integer> map) {
        var out = new ArrayList<String>();
        map.forEach((key, value) -> out.add(key + "=" + value));
        return out;
    }

    private static List<String> entries(SsrcMap<Integer> map) {
        var out = new ArrayList<String>();
        map.forEachInOrder((key, value) -> out.add(key + "=" + value));
        return out;
    }
}
