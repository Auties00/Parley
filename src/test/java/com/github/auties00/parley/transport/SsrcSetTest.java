package com.github.auties00.parley.transport;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [SsrcSet], the lock-free-read set of the symmetric key guard, and [SymmetricKeyGuard] on top of it.
@DisplayName("SsrcSet")
class SsrcSetTest {
    @Test
    @DisplayName("holds what was added across growth, the extreme SSRCs included")
    void growth() {
        var set = new SsrcSet();
        var expected = new HashSet<Long>();
        // seed: a fixed set of SSRCs, so a failure reproduces the same table layout
        var random = new Random(7);
        set.add(0);
        set.add(0xFFFFFFFFL);
        expected.add(0L);
        expected.add(0xFFFFFFFFL);
        for (var index = 0; index < 5_000; index++) {
            var ssrc = random.nextLong(1L << 32);
            assertEquals(expected.add(ssrc), set.add(ssrc));
        }
        assertEquals(expected.size(), set.size());
        for (var ssrc : expected) {
            assertTrue(set.contains(ssrc));
        }
        for (var index = 0; index < 5_000; index++) {
            var ssrc = random.nextLong(1L << 32);
            assertEquals(expected.contains(ssrc), set.contains(ssrc));
        }
    }

    @Test
    @DisplayName("never loses an SSRC to a reader racing the growth of the table")
    void concurrentReaders() throws Exception {
        var set = new SsrcSet();
        var lock = new Object();
        var stop = new AtomicBoolean();
        var failed = new AtomicBoolean();
        var started = new CountDownLatch(1);
        synchronized (lock) {
            set.add(42);
        }
        var reader = Thread.ofPlatform().start(() -> {
            started.countDown();
            while (!stop.get()) {
                if (!set.contains(42)) {
                    failed.set(true);
                }
            }
        });
        started.await();
        for (var ssrc = 1000L; ssrc < 200_000L; ssrc++) {
            synchronized (lock) {
                set.add(ssrc);
            }
        }
        stop.set(true);
        reader.join();
        assertFalse(failed.get());
    }

    @Test
    @DisplayName("admits a new SSRC on one side only when a local send and a received packet race on it")
    void guardRace() throws Exception {
        for (var round = 0; round < 2_000; round++) {
            var guard = new SymmetricKeyGuard(new long[0], true, true, 1024);
            var ssrc = 0x10000L + round;
            var start = new CountDownLatch(1);
            var local = new boolean[1];
            var remote = new SymmetricKeyGuard.Admission[1];
            var sender = Thread.ofPlatform().start(() -> {
                await(start);
                local[0] = guard.admitLocal(ssrc);
            });
            var receiver = Thread.ofPlatform().start(() -> {
                await(start);
                remote[0] = guard.admitRemote(ssrc);
            });
            start.countDown();
            sender.join();
            receiver.join();
            assertTrue(local[0] ^ remote[0] == SymmetricKeyGuard.Admission.ADMITTED,
                    "round " + round + ": local " + local[0] + ", remote " + remote[0]);
        }
    }

    @Test
    @DisplayName("stops admitting remote SSRCs at its bound")
    void bound() {
        var guard = new SymmetricKeyGuard(new long[]{9}, true, false, 2);
        assertEquals(SymmetricKeyGuard.Admission.ADMITTED, guard.admitRemote(1));
        assertEquals(SymmetricKeyGuard.Admission.ADMITTED, guard.admitRemote(2));
        assertEquals(SymmetricKeyGuard.Admission.FULL, guard.admitRemote(3));
        assertEquals(SymmetricKeyGuard.Admission.ADMITTED, guard.admitRemote(1));
        // an exempt SSRC needs no room
        assertEquals(SymmetricKeyGuard.Admission.ADMITTED, guard.admitRemote(9));
        assertTrue(guard.admitLocal(4));
        assertTrue(guard.isReflected(4, false));
        assertFalse(guard.isReflected(4, true));
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }
}
