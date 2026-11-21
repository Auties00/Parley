package com.github.auties00.parley.stun;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.CyclicBarrier;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// The random transaction ids drawn from many threads at once, platform and virtual: every id is distinct.
@DisplayName("StunTransactionId.random")
class StunTransactionIdTest {
    @Test
    @DisplayName("toByteArray() is the inverse of of(byte[]) and returns a fresh array")
    void byteArrayRoundTrip() {
        var bytes = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        var id = StunTransactionId.of(bytes);
        assertArrayEquals(bytes, id.toByteArray());
        id.toByteArray()[0] = 99;
        assertEquals(id, StunTransactionId.of(id.toByteArray()));
        assertEquals("0102030405060708090a0b0c", id.toString());
    }

    @Test
    @DisplayName("draws distinct ids from many threads at once")
    void distinctAcrossThreads() throws Exception {
        var threads = 16;
        var perThread = 20_000;
        var barrier = new CyclicBarrier(threads);
        var drawn = new ArrayList<List<StunTransactionId>>();
        var workers = new ArrayList<Thread>();
        for (var thread = 0; thread < threads; thread++) {
            var ids = new ArrayList<StunTransactionId>(perThread);
            drawn.add(ids);
            var builder = thread % 2 == 0 ? Thread.ofPlatform() : Thread.ofVirtual();
            workers.add(builder.start(() -> {
                try {
                    barrier.await();
                } catch (Exception exception) {
                    throw new IllegalStateException(exception);
                }
                for (var index = 0; index < perThread; index++) {
                    ids.add(StunTransactionId.random());
                }
            }));
        }
        for (var worker : workers) {
            worker.join();
        }
        var distinct = new HashSet<StunTransactionId>();
        drawn.forEach(distinct::addAll);
        assertEquals(threads * perThread, distinct.size());
    }
}
