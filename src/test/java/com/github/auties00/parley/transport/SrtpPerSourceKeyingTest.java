package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.github.auties00.parley.transport.SrtpKeyedTest.key;
import static com.github.auties00.parley.transport.SrtpTransportTest.bytes;
import static com.github.auties00.parley.transport.SrtpTransportTest.pli;
import static com.github.auties00.parley.transport.SrtpTransportTest.rtp;
import static com.github.auties00.parley.transport.SrtpTransportTest.senderReport;
import static com.github.auties00.parley.transport.SrtpTransportTest.withTailroom;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [SrtpKeying.PerSource]: a receiver that keys each remote sender through an [SrtpKeyResolver], with three
/// senders of their own keys, the resolver's rules and its hostile answers, a rekey that moves every keyed source, the
/// bound on the sources it keys, and a split beside a symmetric RTCP part. Every wire is synchronous, so each check
/// sees exactly the datagrams the test delivered.
@DisplayName("SrtpTransport keyed per source")
class SrtpPerSourceKeyingTest {
    private static final long A = 0xA0A0A0A0L;
    private static final long B = 0xB0B0B0B0L;
    private static final long C = 0xC0C0C0C0L;
    private static final long RECEIVER_SSRC = 0x12345678L;

    /// A receiver keyed per source over its own wire, collecting what it delivers.
    private static final class Receiver implements AutoCloseable {
        final SyncWire wire = new SyncWire();
        final SrtpTransport transport;
        final List<byte[]> rtp = new CopyOnWriteArrayList<>();
        final List<byte[]> rtcp = new CopyOnWriteArrayList<>();

        Receiver(SrtpKeying keying, int maxInboundSources) {
            transport = SrtpTransport.keyed(wire, keying, SrtpOptions.DEFAULT, maxInboundSources);
            transport.setRtpReceiver((packet, _) -> rtp.add(bytes(packet)));
            transport.setRtcpReceiver((packet, _) -> rtcp.add(bytes(packet)));
        }

        Receiver(SrtpKeying keying) {
            this(keying, SrtpTransport.MAX_INBOUND_SOURCES);
        }

        long failures() {
            return transport.statistics().authenticationFailures();
        }

        @Override
        public void close() {
            transport.close();
        }
    }

    /// A sender whose datagrams reach `receiver`.
    private static SrtpTransport sender(Receiver receiver, SrtpKeying keying) {
        var wire = new SyncWire();
        wire.peer = receiver.wire;
        return SrtpTransport.keyed(wire, keying, SrtpOptions.DEFAULT);
    }

    /// A resolver over `keys` that counts its consultations per SSRC.
    private record CountingResolver(Map<Long, SrtpMasterKey> keys, Map<Long, AtomicInteger> consulted)
            implements SrtpKeyResolver {
        CountingResolver(Map<Long, SrtpMasterKey> keys) {
            this(new ConcurrentHashMap<>(keys), new ConcurrentHashMap<>());
        }

        @Override
        public SrtpMasterKey keyFor(long ssrc) {
            consulted.computeIfAbsent(ssrc, _ -> new AtomicInteger()).incrementAndGet();
            return keys.get(ssrc);
        }

        int consultations(long ssrc) {
            var count = consulted.get(ssrc);
            return count == null ? 0 : count.get();
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM",
            "AES_256_CM_HMAC_SHA1_32"})
    @DisplayName("keys three senders apart, consulting the resolver once per sender for RTP and RTCP together")
    void threeSenders(SrtpCryptoSuite suite) throws IOException {
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var keyB = key(suite, 2);
        var keyC = key(suite, 3);
        var resolver = new CountingResolver(Map.of(A, keyA, B, keyB, C, keyC));
        try (var receiver = new Receiver(SrtpKeying.perSource(local, resolver))) {
            var wires = Map.of(A, new SyncWire(), B, new SyncWire(), C, new SyncWire());
            wires.values().forEach(wire -> wire.peer = receiver.wire);
            var senders = Map.of(A, SrtpTransport.keyed(wires.get(A), SrtpKeying.directional(keyA, local),
                            SrtpOptions.DEFAULT),
                    B, SrtpTransport.keyed(wires.get(B), SrtpKeying.directional(keyB, local), SrtpOptions.DEFAULT),
                    C, SrtpTransport.keyed(wires.get(C), SrtpKeying.directional(keyC, local), SrtpOptions.DEFAULT));
            for (var sequence = 0; sequence < 10; sequence++) {
                for (var ssrc : List.of(A, B, C)) {
                    senders.get(ssrc).sendRtp(withTailroom(rtp(ssrc, sequence, 40), 64));
                }
            }
            for (var ssrc : List.of(A, B, C)) {
                senders.get(ssrc).sendRtcp(withTailroom(senderReport(ssrc), 64));
            }
            assertEquals(30, receiver.rtp.size());
            assertEquals(3, receiver.rtcp.size());
            assertEquals(0, receiver.failures());
            var index = 0;
            for (var sequence = 0; sequence < 10; sequence++) {
                for (var ssrc : List.of(A, B, C)) {
                    assertArrayEquals(rtp(ssrc, sequence, 40), receiver.rtp.get(index++));
                }
            }
            for (var ssrc : List.of(A, B, C)) {
                assertEquals(1, resolver.consultations(ssrc), "consultations of " + ssrc);
            }
            assertEquals(3, receiver.transport.keyedSourceCount());

            // the receiver's own packets reach every sender under its single local key
            receiver.transport.sendRtp(withTailroom(rtp(RECEIVER_SSRC, 1, 20), 64));
            var protectedPacket = receiver.wire.last();
            for (var ssrc : List.of(A, B, C)) {
                var delivered = new CopyOnWriteArrayList<byte[]>();
                senders.get(ssrc).setRtpReceiver((packet, _) -> delivered.add(bytes(packet)));
                wires.get(ssrc).deliver(protectedPacket);
                assertEquals(1, delivered.size());
                assertArrayEquals(rtp(RECEIVER_SSRC, 1, 20), delivered.getFirst());
            }
            senders.values().forEach(SrtpTransport::close);
        }
    }

    @Test
    @DisplayName("refuses a sender that protects another sender's SSRC with its own key")
    void spoofedSource() throws IOException {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var keyB = key(suite, 2);
        var resolver = new CountingResolver(Map.of(A, keyA, B, keyB));
        try (var receiver = new Receiver(SrtpKeying.perSource(local, resolver))) {
            var senderA = sender(receiver, SrtpKeying.directional(keyA, local));
            senderA.sendRtp(withTailroom(rtp(A, 1, 20), 64));
            senderA.sendRtp(withTailroom(rtp(B, 1, 20), 64));
            senderA.sendRtcp(withTailroom(senderReport(B), 64));
            assertEquals(1, receiver.rtp.size());
            assertEquals(0, receiver.rtcp.size());
            assertEquals(2, receiver.failures());
            senderA.close();
        }
    }

    @Test
    @DisplayName("refuses an unkeyed source until refreshSource lets the resolver key it")
    void unkeyedThenRefreshed() throws IOException {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var resolver = new CountingResolver(Map.of());
        try (var receiver = new Receiver(SrtpKeying.perSource(local, resolver))) {
            var senderA = sender(receiver, SrtpKeying.directional(keyA, local));
            senderA.sendRtp(withTailroom(rtp(A, 1, 20), 64));
            assertEquals(1, receiver.failures());
            assertEquals(0, receiver.transport.keyedSourceCount());
            resolver.keys().put(A, keyA);
            assertTrue(receiver.transport.refreshSource(A));
            senderA.sendRtp(withTailroom(rtp(A, 2, 20), 64));
            assertEquals(1, receiver.rtp.size());
            assertEquals(2, resolver.consultations(A));
            // a refresh after the source was keyed leaves its key in place
            receiver.transport.refreshSource(A);
            senderA.sendRtp(withTailroom(rtp(A, 3, 20), 64));
            senderA.sendRtcp(withTailroom(senderReport(A), 64));
            assertEquals(2, receiver.rtp.size());
            assertEquals(1, receiver.rtcp.size());
            assertEquals(1, receiver.failures());
            senderA.close();
        }
    }

    @Test
    @DisplayName("leaves a source unkeyed when the resolver returns the local key, another suite, another rate, or throws")
    void hostileResolver() throws IOException {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var otherSuite = key(SrtpCryptoSuite.AES_256_CM_HMAC_SHA1_80, 5);
        var otherRate = new SrtpMasterKey(suite, key(suite, 6).key(), key(suite, 6).salt(), 1 << 10);
        SrtpKeyResolver resolver = ssrc -> {
            if (ssrc == A) {
                return SrtpMasterKey.of(suite, local.key(), local.salt());
            }
            if (ssrc == B) {
                return otherSuite;
            }
            if (ssrc == C) {
                return otherRate;
            }
            throw new IllegalStateException("resolver failure");
        };
        try (var receiver = new Receiver(SrtpKeying.perSource(local, resolver))) {
            // the receiver's own packets reflected back with a source the resolver keys with the receiver's own key
            var reflector = sender(receiver, SrtpKeying.directional(local, key(suite, 7)));
            reflector.sendRtp(withTailroom(rtp(A, 1, 20), 64));
            reflector.sendRtp(withTailroom(rtp(B, 1, 20), 64));
            reflector.sendRtp(withTailroom(rtp(C, 1, 20), 64));
            reflector.sendRtp(withTailroom(rtp(0xD, 1, 20), 64));
            assertEquals(0, receiver.rtp.size());
            assertEquals(4, receiver.failures());
            assertEquals(0, receiver.transport.keyedSourceCount());
            reflector.close();
        }
    }

    @Test
    @DisplayName("is checked: a null local key or resolver is refused")
    void checked() {
        var local = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 100);
        assertThrows(NullPointerException.class, () -> SrtpKeying.perSource(null, _ -> null));
        assertThrows(NullPointerException.class, () -> SrtpKeying.perSource(local, null));
        var other = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
        try (var receiver = new Receiver(SrtpKeying.directional(local, other))) {
            assertThrows(IllegalStateException.class, () -> receiver.transport.refreshSource(A));
        }
    }

    @Test
    @DisplayName("moves every keyed source to the new resolver's key on rekey, and refuses one it leaves unkeyed")
    void rekeyMovesSources() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var keyB = key(suite, 2);
        var keyC = key(suite, 3);
        var keyA2 = key(suite, 11);
        var keyB2 = key(suite, 12);
        try (var receiver = new Receiver(SrtpKeying.perSource(local,
                new CountingResolver(Map.of(A, keyA, B, keyB, C, keyC))))) {
            var oldA = sender(receiver, SrtpKeying.directional(keyA, local));
            var oldB = sender(receiver, SrtpKeying.directional(keyB, local));
            var oldC = sender(receiver, SrtpKeying.directional(keyC, local));
            for (var sequence = 0; sequence < 3; sequence++) {
                oldA.sendRtp(withTailroom(rtp(A, sequence, 20), 64));
                oldB.sendRtp(withTailroom(rtp(B, sequence, 20), 64));
                oldC.sendRtp(withTailroom(rtp(C, sequence, 20), 64));
            }
            assertEquals(9, receiver.rtp.size());
            var local2 = key(suite, 200);
            var next = new CountingResolver(Map.of(A, keyA2, B, keyB2));
            receiver.transport.rekey(SrtpKeying.perSource(local2, next), Duration.ofSeconds(30));
            assertEquals(2, receiver.transport.keyedSourceCount());
            assertEquals(1, next.consultations(A));
            assertEquals(1, next.consultations(B));
            assertEquals(1, next.consultations(C));

            var newA = sender(receiver, SrtpKeying.directional(keyA2, local2));
            newA.sendRtp(withTailroom(rtp(A, 3, 20), 64));
            // B still protects under its replaced key, inside the grace
            oldB.sendRtp(withTailroom(rtp(B, 3, 20), 64));
            assertEquals(11, receiver.rtp.size());
            assertEquals(0, receiver.failures());
            // C was left unkeyed by the new resolver: refused under its old key, grace or not
            oldC.sendRtp(withTailroom(rtp(C, 3, 20), 64));
            assertEquals(11, receiver.rtp.size());
            assertEquals(1, receiver.failures());
            for (var sender : List.of(oldA, oldB, oldC, newA)) {
                sender.close();
            }
        }
    }

    @Test
    @DisplayName("keeps the replay window of a source across a rekey")
    void rekeyKeepsReplayWindow() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var receiverWire = new SyncWire();
        var receiver = SrtpTransport.keyed(receiverWire,
                SrtpKeying.perSource(local, new CountingResolver(Map.of(A, keyA))), SrtpOptions.DEFAULT);
        var captured = new SyncWire();
        captured.hold = true;
        var senderA = SrtpTransport.keyed(captured, SrtpKeying.directional(keyA, local), SrtpOptions.DEFAULT);
        senderA.sendRtp(withTailroom(rtp(A, 1, 20), 64));
        receiverWire.deliver(captured.last());
        assertEquals(0, receiver.statistics().replayedPackets());
        // the resolver of the rekey answers with the same key: a recorded packet must still be a replay
        receiver.rekey(SrtpKeying.perSource(key(suite, 101), new CountingResolver(Map.of(A, keyA))), Duration.ZERO);
        receiverWire.deliver(captured.last());
        assertEquals(1, receiver.statistics().replayedPackets());
        assertEquals(1, receiver.statistics().rtpPacketsReceived());
        senderA.close();
        receiver.close();
    }

    /// Captures the RTP packets `from` to `to` (exclusive) a sender of `keying` protects for source [#A], none of them
    /// delivered.
    private static List<byte[]> captureA(SrtpKeying keying, int from, int to) throws IOException {
        var captured = new SyncWire();
        captured.hold = true;
        try (var sender = SrtpTransport.keyed(captured, keying, SrtpOptions.DEFAULT)) {
            for (var sequence = from; sequence < to; sequence++) {
                sender.sendRtp(withTailroom(rtp(A, sequence & 0xFFFF, 20), 64));
            }
        }
        return List.copyOf(captured.sent);
    }

    @Test
    @DisplayName("keeps the replay window of a source a rekey leaves unkeyed, so a packet captured before it is still a "
            + "replay once the resolver keys the source again")
    void unkeyedByRekeyKeepsReplayWindow() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var packets = captureA(SrtpKeying.directional(keyA, local), 0, 6);
        var resolver = new CountingResolver(Map.of(A, keyA));
        try (var receiver = new Receiver(SrtpKeying.perSource(local, resolver))) {
            for (var index = 0; index < 3; index++) {
                receiver.wire.deliver(packets.get(index));
            }
            assertEquals(3, receiver.rtp.size());
            // the key management has no key for A at the moment of the rekey, or its resolver fails then
            resolver.keys().remove(A);
            receiver.transport.rekey(SrtpKeying.perSource(local, resolver), Duration.ofSeconds(30));
            receiver.wire.deliver(packets.get(3));
            assertEquals(3, receiver.rtp.size(), "a source the new resolver left unkeyed is refused");
            assertEquals(1, receiver.failures());
            assertEquals(2, receiver.transport.rtpIndex(A, false), "the stream keeps its index while refused");
            // and the same key again for A, a moment later
            resolver.keys().put(A, keyA);
            assertTrue(receiver.transport.refreshSource(A));
            receiver.wire.deliver(packets.get(1));
            assertEquals(3, receiver.rtp.size(), "a packet delivered before the rekey was delivered again");
            assertEquals(1, receiver.transport.statistics().replayedPackets());
            receiver.wire.deliver(packets.get(4));
            receiver.wire.deliver(packets.get(5));
            assertEquals(5, receiver.rtp.size());
            assertEquals(1, receiver.failures());
        }
    }

    @Test
    @DisplayName("keeps the rollover counter of a source a rekey leaves unkeyed, so it authenticates once keyed again")
    void unkeyedByRekeyKeepsRollover() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        // across the first wrap of the sequence number: the stream's rollover counter is 1 from 65536 on
        var packets = captureA(SrtpKeying.directional(keyA, local), 65530, 65545);
        var resolver = new CountingResolver(Map.of(A, keyA));
        try (var receiver = new Receiver(SrtpKeying.perSource(local, resolver))) {
            for (var index = 0; index < 10; index++) {
                receiver.wire.deliver(packets.get(index));
            }
            assertEquals(65539, receiver.transport.rtpIndex(A, false));
            resolver.keys().remove(A);
            receiver.transport.rekey(SrtpKeying.perSource(local, resolver), Duration.ZERO);
            resolver.keys().put(A, keyA);
            receiver.transport.refreshSource(A);
            for (var index = 10; index < 15; index++) {
                receiver.wire.deliver(packets.get(index));
            }
            assertEquals(15, receiver.rtp.size(), "the stream restarted from rollover counter 0");
            assertEquals(0, receiver.failures());
            assertEquals(65544, receiver.transport.rtpIndex(A, false));
        }
    }

    @Test
    @DisplayName("asks the resolver again for a source a rekey left unkeyed at its packets, a quarter of a second apart")
    void unkeyedByRekeyRetried() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var packets = captureA(SrtpKeying.directional(keyA, local), 0, 6);
        var resolver = new CountingResolver(Map.of(A, keyA));
        try (var receiver = new Receiver(SrtpKeying.perSource(local, resolver))) {
            receiver.wire.deliver(packets.get(0));
            resolver.keys().remove(A);
            receiver.transport.rekey(SrtpKeying.perSource(local, resolver), Duration.ZERO);
            var consulted = resolver.consultations(A);
            receiver.wire.deliver(packets.get(1));
            receiver.wire.deliver(packets.get(2));
            assertEquals(consulted, resolver.consultations(A), "asked again before the retry interval");
            assertEquals(1, receiver.rtp.size());
            resolver.keys().put(A, keyA);
            Thread.sleep(com.github.auties00.srtp.SrtpTransformer.UNKEYED_RETRY_MILLIS + 50);
            receiver.wire.deliver(packets.get(3));
            assertEquals(consulted + 1, resolver.consultations(A));
            assertEquals(2, receiver.rtp.size(), "the packet that led to the new answer authenticates under it");
            // a packet refused while the source was unkeyed never entered its replay window
            receiver.wire.deliver(packets.get(2));
            receiver.wire.deliver(packets.get(4));
            assertEquals(4, receiver.rtp.size());
            receiver.wire.deliver(packets.get(4));
            assertEquals(4, receiver.rtp.size());
            assertEquals(1, receiver.transport.statistics().replayedPackets());
        }
    }

    @Test
    @DisplayName("refuses a refreshSource call made from inside the key resolver instead of risking a lock-order deadlock")
    void refreshFromResolver() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var packets = captureA(SrtpKeying.directional(keyA, local), 0, 1);
        var transport = new AtomicReference<SrtpTransport>();
        var refused = new AtomicReference<Throwable>();
        SrtpKeyResolver reentrant = ssrc -> {
            try {
                transport.get().refreshSource(ssrc);
            } catch (IllegalStateException exception) {
                refused.set(exception);
            }
            return ssrc == A ? keyA : null;
        };
        try (var receiver = new Receiver(SrtpKeying.perSource(local, reentrant))) {
            transport.set(receiver.transport);
            receiver.wire.deliver(packets.get(0));
            assertEquals(1, receiver.rtp.size(), "the resolver's key still keyed the source");
            assertInstanceOf(IllegalStateException.class, refused.get(), "the reentrant refresh was refused");
            assertDoesNotThrow(() -> receiver.transport.refreshSource(A), "a refresh outside the resolver still works");
        }
    }

    @Test
    @DisplayName("applies a refreshSource call made while a rekey asks the resolver, so the source's next packet asks "
            + "again at once")
    void refreshDuringRekey() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var packets = captureA(SrtpKeying.directional(keyA, local), 0, 3);
        var asked = new CountDownLatch(1);
        var proceed = new CountDownLatch(1);
        var known = new AtomicBoolean();
        // the key management learns A's key just after the rekey asked for it and got no answer
        SrtpKeyResolver gated = ssrc -> {
            if (ssrc != A) {
                return null;
            }
            if (known.get()) {
                return keyA;
            }
            asked.countDown();
            try {
                proceed.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
            return null;
        };
        try (var receiver = new Receiver(SrtpKeying.perSource(local, new CountingResolver(Map.of(A, keyA))))) {
            receiver.wire.deliver(packets.get(0));
            assertEquals(1, receiver.rtp.size());
            var failure = new AtomicReference<Throwable>();
            var rekey = Thread.ofPlatform().start(() -> {
                try {
                    receiver.transport.rekey(SrtpKeying.perSource(local, gated), Duration.ZERO);
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            assertTrue(asked.await(10, TimeUnit.SECONDS));
            known.set(true);
            var refreshed = new AtomicBoolean();
            var refresh = Thread.ofPlatform().start(() -> {
                try {
                    refreshed.set(receiver.transport.refreshSource(A));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            // the refresh either returned or waits for the rekey before the rekey is let go
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (refresh.getState() != Thread.State.BLOCKED && refresh.getState() != Thread.State.TERMINATED) {
                assertTrue(System.nanoTime() < deadline, "the refresh neither returned nor waited");
                Thread.onSpinWait();
            }
            proceed.countDown();
            rekey.join();
            refresh.join();
            assertEquals(null, failure.get());
            assertTrue(refreshed.get(), "the refresh applied to the source the rekey left unkeyed");
            receiver.wire.deliver(packets.get(1));
            assertEquals(2, receiver.rtp.size(), "the source's next packet asked the resolver again");
            assertEquals(0, receiver.failures());
        }
    }

    @Test
    @DisplayName("keys at most a bounded number of sources a resolver keys everything for, and a rekey forgets the unused")
    void boundedKeyedSources() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var wildcard = key(suite, 1);
        // one inbound source: the bound is 1 * (64 + 1) + 32 sources
        try (var receiver = new Receiver(SrtpKeying.perSource(local, _ -> wildcard), 1)) {
            var bound = 1 + com.github.auties00.srtp.SrtpTransformer.RETIRED_PER_SOURCE
                    + com.github.auties00.srtp.SrtpTransformer.PENDING_SOURCES;
            var forger = new byte[60];
            for (var ssrc = 1; ssrc <= bound * 3; ssrc++) {
                var packet = ByteBuffer.wrap(forger.clone());
                packet.put(0, (byte) 0x80).put(1, (byte) 111).putInt(8, ssrc);
                receiver.wire.deliver(packet.array());
            }
            assertEquals(bound, receiver.transport.keyedSourceCount());
            assertEquals(0, receiver.rtp.size());
            receiver.transport.rekey(SrtpKeying.perSource(key(suite, 101), _ -> wildcard), Duration.ZERO);
            assertEquals(0, receiver.transport.keyedSourceCount(), "no forged source left state to move");
            var sender = sender(receiver, SrtpKeying.directional(wildcard, key(suite, 101)));
            sender.sendRtp(withTailroom(rtp(0x7777, 1, 20), 64));
            assertEquals(1, receiver.rtp.size());
            sender.close();
        }
    }

    @Test
    @DisplayName("keys RTP per source beside RTCP under a symmetric key with a shared feedback SSRC")
    void splitWithSymmetricRtcp() throws IOException {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var local = key(suite, 100);
        var keyA = key(suite, 1);
        var keyB = key(suite, 2);
        var hopByHop = key(suite, 50);
        var feedback = Set.of(1L);
        var resolver = new CountingResolver(Map.of(A, keyA, B, keyB));
        try (var receiver = new Receiver(SrtpKeying.split(SrtpKeying.perSource(local, resolver),
                SrtpKeying.symmetric(hopByHop, feedback)))) {
            var senderA = sender(receiver, SrtpKeying.split(SrtpKeying.directional(keyA, local),
                    SrtpKeying.symmetric(hopByHop, feedback)));
            var senderB = sender(receiver, SrtpKeying.split(SrtpKeying.directional(keyB, local),
                    SrtpKeying.symmetric(hopByHop, feedback)));
            senderA.sendRtp(withTailroom(rtp(A, 1, 20), 64));
            senderB.sendRtp(withTailroom(rtp(B, 1, 20), 64));
            // one sender of the shared feedback SSRC: two would share its SRTCP index space and replay each other
            senderA.sendRtcp(withTailroom(pli(1, RECEIVER_SSRC), 64));
            senderB.sendRtcp(withTailroom(senderReport(B), 64));
            senderA.sendRtcp(withTailroom(senderReport(A), 64));
            assertEquals(2, receiver.rtp.size());
            assertEquals(3, receiver.rtcp.size());
            assertEquals(0, receiver.failures());
            // RTCP is keyed by the symmetric part: its source is never resolved
            assertEquals(1, resolver.consultations(A));
            assertEquals(0, resolver.consultations(1));
            // the guard of the symmetric part still refuses to send RTCP from an SSRC it received RTP from
            receiver.transport.sendRtp(withTailroom(rtp(RECEIVER_SSRC, 1, 20), 64));
            assertThrows(IOException.class, () -> receiver.transport.sendRtcp(withTailroom(senderReport(A), 64)));
            senderA.close();
            senderB.close();
        }
    }
}
