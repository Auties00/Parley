package com.github.auties00.parley.stun;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.ref.WeakReference;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the keyed HMAC state a [StunKey] keeps: it is the key's own, so any number of keys sign at full speed with
/// no shared table, nothing outside the key retains it, a forgotten key stays usable, and concurrent users of one key
/// compute correct values.
@DisplayName("StunKey HMAC state")
class StunKeyStateTest {
    @Test
    @DisplayName("forgets its state under both algorithms and still signs and verifies afterwards")
    void forget() throws Exception {
        var key = StunKey.shortTerm(UUID.randomUUID().toString());
        var message = StunMessage.request(StunMethod.BINDING, List.of());
        StunMessage.decode(message.encode(key, StunIntegrity.HMAC_SHA1, true));
        StunMessage.decode(message.encode(key, StunIntegrity.HMAC_SHA256, true));
        assertTrue(key.holdsMacState());
        key.forget();
        assertFalse(key.holdsMacState(), "the forgotten key still holds its state");
        var signed = StunMessage.decode(message.encode(key, StunIntegrity.HMAC_SHA1, true));
        assertTrue(signed.verifyIntegrity(key));
    }

    @Test
    @DisplayName("keeps its state per key: many keys in turn each reuse their own, with nothing left behind them")
    void manyKeys() throws Exception {
        var message = StunMessage.request(StunMethod.BINDING, List.of());
        var keys = new ArrayList<StunKey>();
        for (var index = 0; index < 200; index++) {
            keys.add(StunKey.shortTerm(UUID.randomUUID().toString()));
        }
        for (var round = 0; round < 3; round++) {
            for (var key : keys) {
                var signed = StunMessage.decode(message.encode(key, StunIntegrity.HMAC_SHA1, true));
                assertTrue(signed.verifyIntegrity(key));
                assertTrue(key.holdsMacState(), "a key lost its state to another key");
            }
        }
        // a key signed with is not retained by anything but its owner
        var reference = new WeakReference<>(keys.removeLast());
        for (var attempt = 0; attempt < 50 && reference.get() != null; attempt++) {
            System.gc();
            Thread.sleep(10);
        }
        assertNull(reference.get(), "a key is reachable after its owner dropped it");
    }

    @Test
    @DisplayName("computes the same HMAC from many threads sharing one key as from one")
    void concurrentUse() throws Exception {
        var key = StunKey.shortTerm(UUID.randomUUID().toString());
        var messages = new ArrayList<StunMessage>();
        var expected = new ArrayList<ByteBuffer>();
        for (var index = 0; index < 64; index++) {
            var message = StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.Username("u" + index)));
            messages.add(message);
            expected.add(message.encode(key, StunIntegrity.HMAC_SHA256, true));
        }
        var threads = 8;
        var barrier = new CyclicBarrier(threads);
        var failures = new ArrayList<Throwable>();
        var workers = new ArrayList<Thread>();
        for (var thread = 0; thread < threads; thread++) {
            workers.add(Thread.ofPlatform().start(() -> {
                try {
                    barrier.await();
                    for (var round = 0; round < 2_000; round++) {
                        var index = round % messages.size();
                        assertEquals(expected.get(index), messages.get(index).encode(key, StunIntegrity.HMAC_SHA256, true));
                        assertTrue(StunMessage.decode(expected.get(index).duplicate()).verifyIntegrity(key));
                    }
                } catch (Throwable throwable) {
                    synchronized (failures) {
                        failures.add(throwable);
                    }
                }
            }));
        }
        for (var worker : workers) {
            worker.join();
        }
        assertEquals(List.of(), failures);
    }
}
