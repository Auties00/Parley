package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;

import static com.github.auties00.parley.transport.SrtpKeyedTest.key;
import static com.github.auties00.parley.transport.SrtpTransportTest.bytes;
import static com.github.auties00.parley.transport.SrtpTransportTest.rtp;
import static com.github.auties00.parley.transport.SrtpTransportTest.senderReport;
import static com.github.auties00.parley.transport.SrtpTransportTest.withTailroom;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [SrtpTransport#rekey(SrtpKeying, Duration)]: traffic that keeps flowing on several threads while both sides
/// rekey, packets under the old and the new keys during the grace and the old ones refused after it, a flood of forged
/// packets during the grace that never locks out the new key, and the keyings a rekey refuses. The captured-packet
/// tests run over synchronous wires, so each delivery is checked on its own.
@DisplayName("SrtpTransport rekey")
class SrtpRekeyTest {
    private static final long SSRC = 0x0BADCAFEL;

    /// Protects `count` RTP packets of [#SSRC] from `first` under `keying` on a wire that only records, and returns
    /// them.
    private static List<byte[]> capture(SrtpKeying keying, int first, int count) throws Exception {
        var wire = new SyncWire();
        wire.hold = true;
        try (var sender = SrtpTransport.keyed(wire, keying, SrtpOptions.DEFAULT)) {
            for (var sequence = first; sequence < first + count; sequence++) {
                sender.sendRtp(withTailroom(rtp(SSRC, sequence, 60), 64));
            }
        }
        return new ArrayList<>(wire.sent);
    }

    /// A receiving transport over its own wire, collecting what it delivers.
    private record Receiver(SrtpTransport transport, SyncWire wire, List<byte[]> rtp) implements AutoCloseable {
        static Receiver of(SrtpKeying keying) {
            var wire = new SyncWire();
            var transport = SrtpTransport.keyed(wire, keying, SrtpOptions.DEFAULT);
            var rtp = new CopyOnWriteArrayList<byte[]>();
            transport.setRtpReceiver((packet, _) -> rtp.add(bytes(packet)));
            return new Receiver(transport, wire, rtp);
        }

        void deliver(List<byte[]> packets, int from, int to) {
            for (var index = from; index < to; index++) {
                wire.deliver(packets.get(index));
            }
        }

        long failures() {
            return transport.statistics().authenticationFailures();
        }

        @Override
        public void close() {
            transport.close();
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("loses no packet of a direction whose receiver rekeys first, under traffic on several threads")
    void underConcurrentTraffic(SrtpCryptoSuite suite) throws Exception {
        var a1 = key(suite, 1);
        var b1 = key(suite, 2);
        var a2 = key(suite, 3);
        var b2 = key(suite, 4);
        var wireA = new SyncWire();
        var wireB = new SyncWire();
        SyncWire.connect(wireA, wireB);
        try (var left = SrtpTransport.keyed(wireA, SrtpKeying.directional(a1, b1), SrtpOptions.DEFAULT);
             var right = SrtpTransport.keyed(wireB, SrtpKeying.directional(b1, a1), SrtpOptions.DEFAULT)) {
            var receivedAtRight = new AtomicLong();
            var receivedAtLeft = new AtomicLong();
            right.setRtcpReceiver((_, _) -> receivedAtRight.incrementAndGet());
            left.setRtcpReceiver((_, _) -> receivedAtLeft.incrementAndGet());
            var stop = new AtomicBoolean();
            var failure = new AtomicReference<Throwable>();
            var sentRight = new AtomicLong();
            var sentLeft = new AtomicLong();
            var threads = new ArrayList<Thread>();
            var streamsSeen = new ConcurrentHashMap<Long, Boolean>();
            right.setRtpReceiver((packet, _) -> {
                streamsSeen.put(Integer.toUnsignedLong(packet.getInt(packet.position() + 8)), true);
                receivedAtRight.incrementAndGet();
            });
            left.setRtpReceiver((packet, _) -> {
                streamsSeen.put(Integer.toUnsignedLong(packet.getInt(packet.position() + 8)), true);
                receivedAtLeft.incrementAndGet();
            });
            for (var stream = 0; stream < 3; stream++) {
                var ssrc = 0x1000L + stream;
                threads.add(Thread.ofPlatform().start(() -> {
                    try {
                        for (var sequence = 0; !stop.get(); sequence++) {
                            left.sendRtp(withTailroom(rtp(ssrc, sequence, 80), 64));
                            sentRight.incrementAndGet();
                            if (sequence % 16 == 0) {
                                left.sendRtcp(withTailroom(senderReport(ssrc), 64));
                                sentRight.incrementAndGet();
                            }
                        }
                    } catch (Throwable throwable) {
                        failure.compareAndSet(null, throwable);
                    }
                }));
            }
            threads.add(Thread.ofPlatform().start(() -> {
                try {
                    for (var sequence = 0; !stop.get(); sequence++) {
                        right.sendRtp(withTailroom(rtp(0x2000, sequence, 80), 64));
                        sentLeft.incrementAndGet();
                        // at most a few thousand packets a second, so the ones refused between the two rekeys stay
                        // far below the 2^15 in a row after which a receiver loses the stream's index
                        LockSupport.parkNanos(100_000);
                    }
                } catch (Throwable throwable) {
                    failure.compareAndSet(null, throwable);
                }
            }));
            // the grace covers the streams received before the rekey, so every stream must have arrived by then
            var started = System.nanoTime();
            while (streamsSeen.size() < 4 && System.nanoTime() - started < Duration.ofSeconds(10).toNanos()) {
                Thread.sleep(5);
            }
            assertEquals(4, streamsSeen.size());
            Thread.sleep(50);
            // right switches first: what left sends meanwhile falls in right's grace, while what right sends under
            // its new key cannot authenticate at left until left switches too
            right.rekey(SrtpKeying.directional(b2, a2), Duration.ofSeconds(30));
            Thread.sleep(50);
            left.rekey(SrtpKeying.directional(a2, b2), Duration.ofSeconds(30));
            var sentLeftAtSwitch = sentLeft.get();
            var receivedAtLeftAtSwitch = receivedAtLeft.get();
            Thread.sleep(100);
            stop.set(true);
            for (var thread : threads) {
                thread.join();
            }
            assertNull(failure.get());
            var atRight = right.statistics();
            var atLeft = left.statistics();
            assertEquals(sentRight.get(), receivedAtRight.get(), () -> "at right: " + atRight);
            assertEquals(0, atRight.authenticationFailures(), () -> "at right: " + atRight);
            assertEquals(0, atRight.replayedPackets(), () -> "at right: " + atRight);
            // at most the one packet the sending thread had protected when the switch returned was refused after it
            var sentAfter = sentLeft.get() - sentLeftAtSwitch;
            var receivedAfter = receivedAtLeft.get() - receivedAtLeftAtSwitch;
            assertTrue(sentAfter > 0 && receivedAfter >= sentAfter - 1,
                    () -> "sent " + sentAfter + ", received " + receivedAfter + " at left: " + atLeft);
            assertEquals(sentLeft.get() - receivedAtLeft.get(), atLeft.authenticationFailures(),
                    () -> "at left: " + atLeft);
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("accepts packets under the old and the new keys during the grace, and refuses the old ones after it")
    void grace(SrtpCryptoSuite suite) throws Exception {
        var a1 = key(suite, 1);
        var b1 = key(suite, 2);
        var a2 = key(suite, 3);
        var b2 = key(suite, 4);
        var old = capture(SrtpKeying.directional(a1, b1), 0, 20);
        var fresh = capture(SrtpKeying.directional(a2, b2), 20, 10);
        try (var receiver = Receiver.of(SrtpKeying.directional(b1, a1))) {
            receiver.deliver(old, 0, 5);
            var grace = Duration.ofSeconds(2);
            receiver.transport.rekey(SrtpKeying.directional(b2, a2), grace);
            var deadline = System.nanoTime() + grace.toNanos();
            // interleaved during the grace: the peer's packets in flight under the old key and its first new ones
            receiver.deliver(old, 5, 8);
            receiver.deliver(fresh, 0, 3);
            receiver.deliver(old, 8, 11);
            receiver.deliver(fresh, 3, 5);
            if (System.nanoTime() - deadline < 0) {
                assertEquals(16, receiver.rtp.size());
                assertEquals(0, receiver.failures());
            }
            Thread.sleep(Math.max(0, (deadline - System.nanoTime()) / 1_000_000) + 100);
            receiver.deliver(old, 11, 16);
            receiver.deliver(fresh, 5, 10);
            assertEquals(5, receiver.failures(), "every old-key packet after the grace");
            var expected = List.of(0, 1, 2, 3, 4, 5, 6, 7, 20, 21, 22, 8, 9, 10, 23, 24, 25, 26, 27, 28, 29);
            assertEquals(expected.size(), receiver.rtp.size());
            for (var index = 0; index < receiver.rtp.size(); index++) {
                assertArrayEquals(rtp(SSRC, expected.get(index), 60), receiver.rtp.get(index));
            }
        }
    }

    @Test
    @DisplayName("keys a stream first received after the rekey with the new keys only")
    void lateStream() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var a1 = key(suite, 1);
        var b1 = key(suite, 2);
        var old = capture(SrtpKeying.directional(a1, b1), 0, 4);
        try (var receiver = Receiver.of(SrtpKeying.directional(b1, a1))) {
            receiver.transport.rekey(SrtpKeying.directional(key(suite, 4), key(suite, 3)), Duration.ofMinutes(1));
            receiver.deliver(old, 0, 4);
            assertEquals(0, receiver.rtp.size());
            assertEquals(4, receiver.failures());
        }
    }

    @Test
    @DisplayName("refuses old-key packets at once with a zero grace")
    void zeroGrace() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var a1 = key(suite, 1);
        var b1 = key(suite, 2);
        var old = capture(SrtpKeying.directional(a1, b1), 0, 10);
        try (var receiver = Receiver.of(SrtpKeying.directional(b1, a1))) {
            receiver.deliver(old, 0, 2);
            receiver.transport.rekey(SrtpKeying.directional(key(suite, 4), key(suite, 3)), Duration.ZERO);
            receiver.deliver(old, 2, 10);
            assertEquals(2, receiver.rtp.size());
            assertEquals(8, receiver.failures());
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("never lets a flood of forged packets during the grace lock out the new key")
    void forgedFloodDuringGrace(SrtpCryptoSuite suite) throws Exception {
        var a1 = key(suite, 1);
        var b1 = key(suite, 2);
        var a2 = key(suite, 3);
        var b2 = key(suite, 4);
        var old = capture(SrtpKeying.directional(a1, b1), 0, 40);
        var fresh = capture(SrtpKeying.directional(a2, b2), 40, 201);
        try (var receiver = Receiver.of(SrtpKeying.directional(b1, a1))) {
            receiver.deliver(old, 0, 5);
            receiver.transport.rekey(SrtpKeying.directional(b2, a2), Duration.ofMinutes(5));
            // an old-key packet first, so the old key is preferred: a forged packet then costs a try under each key
            receiver.deliver(old, 5, 6);
            // seed: the forged bytes only need to be arbitrary, and a fixed seed keeps a failure reproducible
            var random = new Random(9);
            var forgedCount = 0;
            var genuine = 0;
            for (var round = 0; round < 20_000; round++) {
                var forged = new byte[12 + 60 + (suite == SrtpCryptoSuite.AEAD_AES_128_GCM ? 16 : 10)];
                random.nextBytes(forged);
                ByteBuffer.wrap(forged).put(0, (byte) 0x80).put(1, (byte) 111).putInt(8, (int) SSRC);
                receiver.wire.deliver(forged);
                forgedCount++;
                if (round % 100 == 99) {
                    receiver.wire.deliver(fresh.get(genuine++));
                }
            }
            assertEquals(6 + genuine, receiver.rtp.size(), "every genuine new-key packet between the forgeries");
            // a forged index the stream already used, or one far behind it, is refused as a replay before any key
            assertEquals(forgedCount, receiver.failures() + receiver.transport.statistics().replayedPackets());
            // and the new key still works once the flood stops
            receiver.wire.deliver(fresh.get(genuine));
            assertEquals(7 + genuine, receiver.rtp.size());
        }
    }

    @Test
    @DisplayName("moves RTP and RTCP apart under a split, and RTCP under a shared key both ways")
    void splitAndSymmetric() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var wireA = new SyncWire();
        var wireB = new SyncWire();
        SyncWire.connect(wireA, wireB);
        var feedback = Set.of(1L);
        try (var left = SrtpTransport.keyed(wireA, SrtpKeying.split(SrtpKeying.directional(key(suite, 1),
                     key(suite, 2)), SrtpKeying.symmetric(key(suite, 3), feedback)), SrtpOptions.DEFAULT);
             var right = SrtpTransport.keyed(wireB, SrtpKeying.split(SrtpKeying.directional(key(suite, 2),
                     key(suite, 1)), SrtpKeying.symmetric(key(suite, 3), feedback)), SrtpOptions.DEFAULT)) {
            var rtpAtRight = new AtomicLong();
            var rtcpAtRight = new AtomicLong();
            right.setRtpReceiver((_, _) -> rtpAtRight.incrementAndGet());
            right.setRtcpReceiver((_, _) -> rtcpAtRight.incrementAndGet());
            left.sendRtp(withTailroom(rtp(SSRC, 1, 20), 64));
            left.sendRtcp(withTailroom(senderReport(SSRC), 64));
            right.rekey(SrtpKeying.split(SrtpKeying.directional(key(suite, 12), key(suite, 11)),
                    SrtpKeying.symmetric(key(suite, 13), feedback)), Duration.ofSeconds(10));
            left.rekey(SrtpKeying.split(SrtpKeying.directional(key(suite, 11), key(suite, 12)),
                    SrtpKeying.symmetric(key(suite, 13), feedback)), Duration.ofSeconds(10));
            left.sendRtp(withTailroom(rtp(SSRC, 2, 20), 64));
            left.sendRtcp(withTailroom(senderReport(SSRC), 64));
            assertEquals(2, rtpAtRight.get());
            assertEquals(2, rtcpAtRight.get());
            assertEquals(0, right.statistics().authenticationFailures());
        }
    }

    @Test
    @DisplayName("resends a packet first sent under the old keys under the new ones")
    void resendAcrossRekey() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var wireA = new SyncWire();
        var wireB = new SyncWire();
        SyncWire.connect(wireA, wireB);
        try (var left = SrtpTransport.keyed(wireA, SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                SrtpOptions.DEFAULT);
             var right = SrtpTransport.keyed(wireB, SrtpKeying.directional(key(suite, 2), key(suite, 1)),
                     SrtpOptions.DEFAULT)) {
            var received = new AtomicLong();
            right.setRtpReceiver((_, _) -> received.incrementAndGet());
            right.setRtcpReceiver((_, _) -> { });
            var packet = rtp(SSRC, 7, 30);
            wireA.hold = true;
            left.sendRtp(withTailroom(packet, 64));
            wireA.hold = false;
            right.rekey(SrtpKeying.directional(key(suite, 12), key(suite, 11)), Duration.ZERO);
            left.rekey(SrtpKeying.directional(key(suite, 11), key(suite, 12)), Duration.ZERO);
            // the lost packet answered from a NACK under its original index: allowed, and protected under the new key
            left.sendRetainedRtp(withTailroom(packet, 64));
            assertEquals(1, received.get());
        }
    }

    @Nested
    @DisplayName("under a local key the rekey leaves as it was")
    class UnchangedLocalKey {
        /// {@return `packet` with one payload byte flipped: other bytes under the same index}
        private static byte[] altered(byte[] packet) {
            var copy = packet.clone();
            copy[20] ^= 1;
            return copy;
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
        @DisplayName("keeps the send index guard: other bytes under an index sent before the rekey are refused")
        void keepsIndexGuard(SrtpCryptoSuite suite) throws Exception {
            var wire = new SyncWire();
            wire.hold = true;
            try (var transport = SrtpTransport.keyed(wire, SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                    SrtpOptions.DEFAULT)) {
                for (var sequence = 0; sequence < 5; sequence++) {
                    transport.sendRtp(withTailroom(rtp(SSRC, sequence, 40), 64));
                }
                var first = wire.sent.get(2);
                // a re-offer that repeats this side's key and changes only the peer's
                transport.rekey(SrtpKeying.directional(key(suite, 1), key(suite, 3)), Duration.ZERO);
                // the first packet after the rekey: other bytes under an index the old guard recorded
                var failure = assertThrows(IOException.class,
                        () -> transport.sendRtp(withTailroom(altered(rtp(SSRC, 2, 40)), 64)),
                        "other bytes under a used index and an unchanged key reuse the keystream");
                assertTrue(failure.getMessage().contains("REPLAY_FAIL"), failure.getMessage());
                // the same bytes under their index, as a NACK answered without RTX resends them, go out unchanged
                transport.sendRetainedRtp(withTailroom(rtp(SSRC, 2, 40), 64));
                assertArrayEquals(first, wire.last());
                assertEquals(6, wire.sent.size());
            }
        }

        @Test
        @DisplayName("keeps the send index guard of a symmetric key the rekey repeats")
        void keepsIndexGuardOfSymmetricKey() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var wire = new SyncWire();
            wire.hold = true;
            try (var transport = SrtpTransport.keyed(wire, SrtpKeying.symmetric(key(suite, 1)), SrtpOptions.DEFAULT)) {
                transport.sendRtp(withTailroom(rtp(SSRC, 9, 40), 64));
                transport.rekey(SrtpKeying.symmetric(key(suite, 1)), Duration.ZERO);
                assertThrows(IOException.class, () -> transport.sendRtp(withTailroom(altered(rtp(SSRC, 9, 40)), 64)));
            }
        }

        @Test
        @DisplayName("resets the send index guard once the local key changes, since every byte then differs")
        void resetsIndexGuardOnNewKey() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var wire = new SyncWire();
            wire.hold = true;
            try (var transport = SrtpTransport.keyed(wire, SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                    SrtpOptions.DEFAULT)) {
                transport.sendRtp(withTailroom(rtp(SSRC, 9, 40), 64));
                transport.rekey(SrtpKeying.directional(key(suite, 4), key(suite, 3)), Duration.ZERO);
                assertDoesNotThrow(() -> transport.sendRtp(withTailroom(altered(rtp(SSRC, 9, 40)), 64)));
            }
        }

        @Test
        @DisplayName("keeps counting the SDES lifetime of this side's key, which the rekey does not renew")
        void keepsSendLifetime() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var keys = SrtpTransportTest.Keys.of(suite, 31);
            var limited = com.github.auties00.parley.sdp.SdesCrypto.parse(keys.first(suite).value() + "|4");
            var wire = new SyncWire();
            wire.hold = true;
            try (var transport = SrtpTransport.sdes(wire, limited, keys.second(suite))) {
                transport.sendRtp(withTailroom(rtp(SSRC, 0, 20), 64));
                transport.sendRtp(withTailroom(rtp(SSRC, 1, 20), 64));
                transport.rekey(SrtpKeying.directional(SrtpMasterKey.of(suite, keys.key1(), keys.salt1()),
                        key(suite, 5)), Duration.ZERO);
                transport.sendRtp(withTailroom(rtp(SSRC, 2, 20), 64));
                assertThrows(IOException.class, () -> transport.sendRtp(withTailroom(rtp(SSRC, 3, 20), 64)),
                        "a fourth RTP packet under a key of lifetime 4, across a rekey that kept the key");
                // a new key has no lifetime of its own
                transport.rekey(SrtpKeying.directional(key(suite, 6), key(suite, 5)), Duration.ZERO);
                assertDoesNotThrow(() -> transport.sendRtp(withTailroom(rtp(SSRC, 3, 20), 64)));
            }
        }

        @Test
        @DisplayName("keeps counting the SDES lifetime of the peer's key when the rekey repeats it")
        void keepsReceiveLifetime() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var keys = SrtpTransportTest.Keys.of(suite, 32);
            var captured = new SyncWire();
            captured.hold = true;
            try (var sender = SrtpTransport.sdes(captured, keys.second(suite), keys.first(suite))) {
                for (var sequence = 0; sequence < 4; sequence++) {
                    sender.sendRtp(withTailroom(rtp(SSRC, sequence, 20), 64));
                }
            }
            var limited = com.github.auties00.parley.sdp.SdesCrypto.parse(keys.second(suite).value() + "|4");
            var wire = new SyncWire();
            try (var receiver = SrtpTransport.sdes(wire, keys.first(suite), limited)) {
                var delivered = new AtomicLong();
                receiver.setRtpReceiver((_, _) -> delivered.incrementAndGet());
                wire.deliver(captured.sent.get(0));
                wire.deliver(captured.sent.get(1));
                receiver.rekey(SrtpKeying.directional(key(suite, 7), SrtpMasterKey.of(suite, keys.key2(),
                        keys.salt2())), Duration.ZERO);
                wire.deliver(captured.sent.get(2));
                wire.deliver(captured.sent.get(3));
                assertEquals(3, delivered.get(), "a fourth RTP packet under a peer key of lifetime 4");
                assertEquals(1, receiver.statistics().unkeyedPackets());
            }
        }
    }

    @Nested
    @DisplayName("refuses")
    class Refuses {
        private final SrtpCryptoSuite suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

        private SrtpTransport transport(SrtpKeying keying) {
            return SrtpTransport.keyed(new SyncWire(), keying, SrtpOptions.DEFAULT);
        }

        @Test
        @DisplayName("a negative grace, and null arguments")
        void arguments() {
            try (var transport = transport(SrtpKeying.directional(key(suite, 1), key(suite, 2)))) {
                var next = SrtpKeying.directional(key(suite, 3), key(suite, 4));
                assertThrows(IllegalArgumentException.class, () -> transport.rekey(next, Duration.ofMillis(-1)));
                assertThrows(NullPointerException.class, () -> transport.rekey(null, Duration.ZERO));
                assertThrows(NullPointerException.class, () -> transport.rekey(next, null));
            }
        }

        @Test
        @DisplayName("a change of form, suite, key derivation rate, split or shared SSRCs")
        void form() {
            try (var transport = transport(SrtpKeying.directional(key(suite, 1), key(suite, 2)))) {
                assertThrows(IllegalArgumentException.class,
                        () -> transport.rekey(SrtpKeying.symmetric(key(suite, 3)), Duration.ZERO));
                assertThrows(IllegalArgumentException.class, () -> transport.rekey(SrtpKeying.directional(
                        key(SrtpCryptoSuite.AEAD_AES_128_GCM, 3), key(SrtpCryptoSuite.AEAD_AES_128_GCM, 4)),
                        Duration.ZERO));
                var rate = new SrtpMasterKey(suite, key(suite, 3).key(), key(suite, 3).salt(), 1 << 16);
                var rate2 = new SrtpMasterKey(suite, key(suite, 4).key(), key(suite, 4).salt(), 1 << 16);
                assertThrows(IllegalArgumentException.class,
                        () -> transport.rekey(SrtpKeying.directional(rate, rate2), Duration.ZERO));
                assertThrows(IllegalArgumentException.class, () -> transport.rekey(SrtpKeying.split(
                        SrtpKeying.directional(key(suite, 3), key(suite, 4)),
                        SrtpKeying.directional(key(suite, 3), key(suite, 4))), Duration.ZERO));
                assertThrows(IllegalArgumentException.class, () -> transport.rekey(
                        SrtpKeying.perSource(key(suite, 3), _ -> null), Duration.ZERO));
            }
            try (var transport = transport(SrtpKeying.symmetric(key(suite, 1), Set.of(1L)))) {
                assertThrows(IllegalArgumentException.class,
                        () -> transport.rekey(SrtpKeying.symmetric(key(suite, 2), Set.of(2L)), Duration.ZERO));
                transport.rekey(SrtpKeying.symmetric(key(suite, 2), Set.of(1L)), Duration.ZERO);
            }
        }

        @Test
        @DisplayName("a new key that equals the replaced key of the other direction")
        void crossReflection() {
            try (var transport = transport(SrtpKeying.directional(key(suite, 1), key(suite, 2)))) {
                assertThrows(IllegalArgumentException.class,
                        () -> transport.rekey(SrtpKeying.directional(key(suite, 3), key(suite, 1)), Duration.ZERO));
                assertThrows(IllegalArgumentException.class,
                        () -> transport.rekey(SrtpKeying.directional(key(suite, 2), key(suite, 3)), Duration.ZERO));
                // a refused rekey changes nothing: the transport still takes a valid one
                transport.rekey(SrtpKeying.directional(key(suite, 3), key(suite, 4)), Duration.ZERO);
            }
        }

        @Test
        @DisplayName("a closed transport")
        void closed() {
            var transport = transport(SrtpKeying.directional(key(suite, 1), key(suite, 2)));
            transport.close();
            assertThrows(IllegalStateException.class, () -> transport.rekey(
                    SrtpKeying.directional(key(suite, 3), key(suite, 4)), Duration.ZERO));
        }
    }
}
