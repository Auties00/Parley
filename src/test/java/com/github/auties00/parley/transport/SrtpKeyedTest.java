package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.transport.SrtpTransportTest.bytes;
import static com.github.auties00.parley.transport.SrtpTransportTest.pli;
import static com.github.auties00.parley.transport.SrtpTransportTest.rtp;
import static com.github.auties00.parley.transport.SrtpTransportTest.senderReport;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [SrtpTransport#keyed(com.github.auties00.parley.net.DatagramTransport,SrtpKeying,SrtpOptions)] with each
/// [SrtpKeying] form over an in-memory link, the guard of symmetric keys, and [SrtpMasterKey] itself.
@DisplayName("SrtpTransport keyed by the application")
class SrtpKeyedTest {
    /// A fresh random master key of `suite`, from `seed`.
    static SrtpMasterKey key(SrtpCryptoSuite suite, long seed) {
        // seed: the fixture keys of the given seed, so the two sides of a test derive the same ones
        var random = new Random(seed);
        var key = new byte[suite.masterKeyLength()];
        var salt = new byte[suite.masterSaltLength()];
        random.nextBytes(key);
        random.nextBytes(salt);
        return SrtpMasterKey.of(suite, key, salt);
    }

    /// {@return an empty receiver report from `ssrc`, as a session that sends no media reports}
    static byte[] receiverReport(long ssrc) {
        return ByteBuffer.allocate(8).put((byte) 0x80).put((byte) 201).putShort((short) 1).putInt((int) ssrc).array();
    }

    /// Two transports over a link with the queues of what each side receives.
    record Peers(SrtpTransport left, SrtpTransport right, MemoryLink link, LinkedBlockingQueue<byte[]> rtpAtLeft,
                 LinkedBlockingQueue<byte[]> rtcpAtLeft, LinkedBlockingQueue<byte[]> rtpAtRight,
                 LinkedBlockingQueue<byte[]> rtcpAtRight) implements AutoCloseable {
        static Peers of(SrtpKeying leftKeying, SrtpKeying rightKeying, SrtpOptions options) {
            var link = new MemoryLink();
            var left = SrtpTransport.keyed(link.left, leftKeying, options);
            var right = SrtpTransport.keyed(link.right, rightKeying, options);
            var peers = new Peers(left, right, link, new LinkedBlockingQueue<>(), new LinkedBlockingQueue<>(),
                    new LinkedBlockingQueue<>(), new LinkedBlockingQueue<>());
            left.setRtpReceiver((packet, _) -> peers.rtpAtLeft.add(bytes(packet)));
            left.setRtcpReceiver((packet, _) -> peers.rtcpAtLeft.add(bytes(packet)));
            right.setRtpReceiver((packet, _) -> peers.rtpAtRight.add(bytes(packet)));
            right.setRtcpReceiver((packet, _) -> peers.rtcpAtRight.add(bytes(packet)));
            return peers;
        }

        @Override
        public void close() {
            left.close();
            right.close();
            link.close();
        }
    }

    /// Waits until the receiving side counted `expected` replays, failing after five seconds.
    static void awaitReplays(SrtpTransport transport, long expected) throws InterruptedException {
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (transport.statistics().replayedPackets() < expected) {
            if (System.nanoTime() - deadline > 0) {
                throw new AssertionError("replays: " + transport.statistics().replayedPackets());
            }
            Thread.sleep(5);
        }
    }

    @Nested
    @DisplayName("SrtpMasterKey")
    class MasterKey {
        @Test
        @DisplayName("refuses a key or salt of the wrong length for its suite")
        void lengths() {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            assertThrows(IllegalArgumentException.class, () -> SrtpMasterKey.of(suite, new byte[15], new byte[14]));
            assertThrows(IllegalArgumentException.class, () -> SrtpMasterKey.of(suite, new byte[16], new byte[12]));
        }

        @Test
        @DisplayName("accepts 0 or a power of two up to 2^24 as the key derivation rate")
        void keyDerivationRate() {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var key = new byte[16];
            var salt = new byte[14];
            new SrtpMasterKey(suite, key, salt, 0);
            new SrtpMasterKey(suite, key, salt, 2);
            new SrtpMasterKey(suite, key, salt, 1L << 24);
            assertThrows(IllegalArgumentException.class, () -> new SrtpMasterKey(suite, key, salt, 1));
            assertThrows(IllegalArgumentException.class, () -> new SrtpMasterKey(suite, key, salt, 3));
            assertThrows(IllegalArgumentException.class, () -> new SrtpMasterKey(suite, key, salt, 1L << 25));
            assertThrows(IllegalArgumentException.class, () -> new SrtpMasterKey(suite, key, salt, -2));
        }

        @Test
        @DisplayName("copies its material in and out, compares by content and leaves it out of toString")
        void secret() {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var bytes = new byte[16];
            bytes[0] = 7;
            var key = SrtpMasterKey.of(suite, bytes, new byte[14]);
            bytes[0] = 9;
            assertEquals(7, key.key()[0]);
            key.key()[0] = 9;
            assertEquals(7, key.key()[0]);
            var same = SrtpMasterKey.of(suite, key.key(), key.salt());
            assertEquals(key, same);
            assertEquals(key.hashCode(), same.hashCode());
            assertFalse(key.toString().contains("key=["));
            key.wipe();
            assertEquals(0, key.key()[0]);
            assertNotEquals(key, same);
        }
    }

    @Nested
    @DisplayName("directional keys")
    class DirectionalKeys {
        @ParameterizedTest(name = "{0}")
        @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
        @DisplayName("carry RTP and RTCP both ways")
        void roundTrip(SrtpCryptoSuite suite) throws Exception {
            var a = key(suite, 1);
            var b = key(suite, 2);
            try (var peers = Peers.of(SrtpKeying.directional(a, b), SrtpKeying.directional(b, a),
                    SrtpOptions.DEFAULT)) {
                var media = rtp(0x1111, 1, 100);
                peers.left().sendRtp(ByteBuffer.wrap(media));
                assertArrayEquals(media, peers.rtpAtRight().poll(5, TimeUnit.SECONDS));
                var report = senderReport(0x2222);
                peers.right().sendRtcp(ByteBuffer.wrap(report));
                assertArrayEquals(report, peers.rtcpAtLeft().poll(5, TimeUnit.SECONDS));
                assertEquals(suite, peers.left().statistics().suite().orElseThrow());
            }
        }

        @Test
        @DisplayName("protect exactly as SDES lines with the same keys do")
        void sameAsSdes() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var a = key(suite, 1);
            var b = key(suite, 2);
            var sdesLink = new MemoryLink();
            var keyedLink = new MemoryLink();
            try (var sdes = SrtpTransport.sdes(sdesLink.left, line(a), line(b));
                 var keyed = SrtpTransport.keyed(keyedLink.left, SrtpKeying.directional(a, b), SrtpOptions.DEFAULT)) {
                for (var sequence = 1; sequence <= 3; sequence++) {
                    sdes.sendRtp(ByteBuffer.wrap(rtp(0x1111, sequence, 80)));
                    keyed.sendRtp(ByteBuffer.wrap(rtp(0x1111, sequence, 80)));
                }
                sdes.sendRtcp(ByteBuffer.wrap(senderReport(0x1111)));
                keyed.sendRtcp(ByteBuffer.wrap(senderReport(0x1111)));
                assertEquals(4, sdesLink.left.sent.size());
                for (var index = 0; index < 4; index++) {
                    assertArrayEquals(sdesLink.left.sent.get(index), keyedLink.left.sent.get(index));
                }
            } finally {
                sdesLink.close();
                keyedLink.close();
            }
        }

        @Test
        @DisplayName("refuse two keys with the same master key and salt, or of different suites, and accept a shared salt")
        void refused() {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var a = key(suite, 1);
            var b = key(suite, 2);
            assertThrows(IllegalArgumentException.class, () -> SrtpKeying.directional(a, a));
            assertThrows(IllegalArgumentException.class,
                    () -> SrtpKeying.directional(a, SrtpMasterKey.of(suite, a.key(), a.salt())));
            assertThrows(IllegalArgumentException.class,
                    () -> SrtpKeying.directional(a, key(SrtpCryptoSuite.AES_256_CM_HMAC_SHA1_80, 3)));
            // either part alone derives independent session keys
            SrtpKeying.directional(a, SrtpMasterKey.of(suite, b.key(), a.salt()));
            SrtpKeying.directional(a, SrtpMasterKey.of(suite, a.key(), b.salt()));
        }

        @Test
        @DisplayName("refuse cryptex under a suite without encryption")
        void cryptexNeedsEncryption() {
            var suite = SrtpCryptoSuite.NULL_HMAC_SHA1_80;
            var link = new MemoryLink();
            try {
                assertThrows(IllegalArgumentException.class, () -> SrtpTransport.keyed(link.left,
                        SrtpKeying.directional(key(suite, 1), key(suite, 2)), SrtpOptions.DEFAULT.withCryptex(true)));
            } finally {
                link.close();
            }
        }

        static SdesCrypto line(SrtpMasterKey key) {
            return SrtpTransportTest.Keys.crypto(key.suite(), key.key(), key.salt());
        }
    }

    @Nested
    @DisplayName("symmetric keys")
    class SymmetricKeys {
        @Test
        @DisplayName("carry RTP from distinct SSRCs both ways under one key")
        void roundTrip() throws Exception {
            var shared = key(SrtpCryptoSuite.AEAD_AES_128_GCM, 1);
            try (var peers = Peers.of(SrtpKeying.symmetric(shared), SrtpKeying.symmetric(shared),
                    SrtpOptions.DEFAULT)) {
                var fromLeft = rtp(0x1111, 1, 50);
                var fromRight = rtp(0x2222, 1, 50);
                peers.left().sendRtp(ByteBuffer.wrap(fromLeft));
                peers.right().sendRtp(ByteBuffer.wrap(fromRight));
                assertArrayEquals(fromLeft, peers.rtpAtRight().poll(5, TimeUnit.SECONDS));
                assertArrayEquals(fromRight, peers.rtpAtLeft().poll(5, TimeUnit.SECONDS));
            }
        }

        @Test
        @DisplayName("drop this side's own RTP and RTCP reflected back as replays")
        void reflection() throws Exception {
            var shared = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            try (var peers = Peers.of(SrtpKeying.symmetric(shared), SrtpKeying.symmetric(shared),
                    SrtpOptions.DEFAULT)) {
                var sent = peers.link().left.sentDuring(() -> {
                    peers.left().sendRtp(ByteBuffer.wrap(rtp(0x1111, 1, 50)));
                    peers.left().sendRtcp(ByteBuffer.wrap(senderReport(0x1111)));
                });
                assertEquals(2, sent.size());
                // the right side reflects both datagrams back to the left one
                for (var datagram : sent) {
                    peers.link().right.send(ByteBuffer.wrap(datagram));
                }
                awaitReplays(peers.left(), 2);
                assertNull(peers.rtpAtLeft().poll(100, TimeUnit.MILLISECONDS));
                assertNull(peers.rtcpAtLeft().poll(0, TimeUnit.MILLISECONDS));
                assertEquals(0, peers.left().statistics().authenticationFailures());
            }
        }

        @Test
        @DisplayName("refuse to send RTP from an SSRC the peer already sends RTP from, on either side")
        void keystreamReuse() throws Exception {
            var shared = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            try (var peers = Peers.of(SrtpKeying.symmetric(shared), SrtpKeying.symmetric(shared),
                    SrtpOptions.DEFAULT)) {
                var fromRight = rtp(0x3333, 1, 50);
                peers.right().sendRtp(ByteBuffer.wrap(fromRight));
                assertArrayEquals(fromRight, peers.rtpAtLeft().poll(5, TimeUnit.SECONDS));
                assertThrows(IOException.class, () -> peers.left().sendRtp(ByteBuffer.wrap(rtp(0x3333, 7, 50))));
                // the left side sends from 0x4444 first, so the right side's later RTP from it is dropped
                peers.left().sendRtp(ByteBuffer.wrap(rtp(0x4444, 1, 50)));
                assertArrayEquals(rtp(0x4444, 1, 50), peers.rtpAtRight().poll(5, TimeUnit.SECONDS));
                assertThrows(IOException.class, () -> peers.right().sendRtp(ByteBuffer.wrap(rtp(0x4444, 9, 50))));
            }
        }

        @Test
        @DisplayName("refuse RTCP from a sender SSRC the peer already sends RTCP from, unless it is listed as shared")
        void unlistedFeedbackSsrc() throws Exception {
            var shared = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            try (var peers = Peers.of(SrtpKeying.symmetric(shared), SrtpKeying.symmetric(shared),
                    SrtpOptions.DEFAULT)) {
                peers.left().sendRtcp(ByteBuffer.wrap(pli(1, 0x2222)));
                assertArrayEquals(pli(1, 0x2222), peers.rtcpAtRight().poll(5, TimeUnit.SECONDS));
                assertThrows(IOException.class, () -> peers.right().sendRtcp(ByteBuffer.wrap(pli(1, 0x1111))));
                // the right side sends RTCP from 0x7777 first, so the left side's later RTCP from it is refused
                peers.right().sendRtcp(ByteBuffer.wrap(pli(0x7777, 0x1111)));
                assertArrayEquals(pli(0x7777, 0x1111), peers.rtcpAtLeft().poll(5, TimeUnit.SECONDS));
                assertThrows(IOException.class, () -> peers.left().sendRtcp(ByteBuffer.wrap(pli(0x7777, 0x2222))));
            }
        }

        @Test
        @DisplayName("accept RTCP feedback from an SSRC both sides send RTCP from once it is listed as shared")
        void sharedFeedbackSsrc() throws Exception {
            var shared = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            var keying = SrtpKeying.symmetric(shared, Set.of(1L));
            try (var peers = Peers.of(keying, keying, SrtpOptions.DEFAULT)) {
                // each side sends media from its own SSRC and feedback from SSRC 1, under one SRTCP context per
                // direction: the index of what one side sent never makes it refuse the peer's packet as a replay
                peers.left().sendRtp(ByteBuffer.wrap(rtp(0x1111, 1, 50)));
                peers.right().sendRtp(ByteBuffer.wrap(rtp(0x2222, 1, 50)));
                for (var round = 0; round < 3; round++) {
                    var fromLeft = pli(1, 0x2222);
                    var fromRight = pli(1, 0x1111);
                    peers.left().sendRtcp(ByteBuffer.wrap(fromLeft));
                    peers.right().sendRtcp(ByteBuffer.wrap(fromRight));
                    assertArrayEquals(fromLeft, peers.rtcpAtRight().poll(5, TimeUnit.SECONDS));
                    assertArrayEquals(fromRight, peers.rtcpAtLeft().poll(5, TimeUnit.SECONDS));
                }
                assertEquals(0, peers.left().statistics().replayedPackets());
                assertEquals(0, peers.right().statistics().replayedPackets());
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(value = SrtpCryptoSuite.class, names = {"AEAD_AES_128_GCM", "AEAD_AES_256_GCM"})
        @DisplayName("refuse a shared SSRC under an AEAD suite, whose nonce would repeat")
        void sharedUnderAead(SrtpCryptoSuite suite) {
            var shared = key(suite, 1);
            assertThrows(IllegalArgumentException.class, () -> SrtpKeying.symmetric(shared, Set.of(1L)));
            SrtpKeying.symmetric(shared);
        }

        @Test
        @DisplayName("drop this side's own RTCP reflected back from a sender SSRC that sends no RTP")
        void reflectedFeedback() throws Exception {
            var shared = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            try (var peers = Peers.of(SrtpKeying.symmetric(shared), SrtpKeying.symmetric(shared),
                    SrtpOptions.DEFAULT)) {
                var sent = peers.link().left.sentDuring(() -> {
                    peers.left().sendRtcp(ByteBuffer.wrap(receiverReport(0x9999)));
                    peers.left().sendRtcp(ByteBuffer.wrap(pli(1, 0x2222)));
                });
                assertEquals(2, sent.size());
                for (var datagram : sent) {
                    peers.link().right.send(ByteBuffer.wrap(datagram));
                }
                awaitReplays(peers.left(), 2);
                assertNull(peers.rtcpAtLeft().poll(100, TimeUnit.MILLISECONDS));
                assertEquals(0, peers.left().statistics().authenticationFailures());
            }
        }

        @Test
        @DisplayName("let both sides send RTP from an exempt SSRC")
        void exempt() throws Exception {
            var shared = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            var keying = SrtpKeying.symmetric(shared, Set.of(0x5555L));
            try (var peers = Peers.of(keying, keying, SrtpOptions.DEFAULT)) {
                peers.left().sendRtp(ByteBuffer.wrap(rtp(0x5555, 1, 50)));
                assertArrayEquals(rtp(0x5555, 1, 50), peers.rtpAtRight().poll(5, TimeUnit.SECONDS));
                peers.right().sendRtp(ByteBuffer.wrap(rtp(0x5555, 2, 50)));
                assertArrayEquals(rtp(0x5555, 2, 50), peers.rtpAtLeft().poll(5, TimeUnit.SECONDS));
            }
        }

        @Test
        @DisplayName("refuse a value that is not an SSRC as exempt")
        void exemptRange() {
            var shared = key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            assertThrows(IllegalArgumentException.class, () -> SrtpKeying.symmetric(shared, Set.of(-1L)));
            assertThrows(IllegalArgumentException.class, () -> SrtpKeying.symmetric(shared, Set.of(1L << 32)));
        }
    }

    @Nested
    @DisplayName("split keys")
    class SplitKeys {
        @Test
        @DisplayName("protect RTP and RTCP each under the keys of its own part")
        void parts() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_32;
            var a = key(suite, 1);
            var b = key(suite, 2);
            var rtcpKey = key(SrtpCryptoSuite.AEAD_AES_128_GCM, 3);
            var left = SrtpKeying.split(SrtpKeying.directional(a, b), SrtpKeying.symmetric(rtcpKey));
            var right = SrtpKeying.split(SrtpKeying.directional(b, a), SrtpKeying.symmetric(rtcpKey));
            try (var peers = Peers.of(left, right, SrtpOptions.DEFAULT)) {
                peers.left().sendRtp(ByteBuffer.wrap(rtp(0x1111, 1, 50)));
                assertArrayEquals(rtp(0x1111, 1, 50), peers.rtpAtRight().poll(5, TimeUnit.SECONDS));
                peers.right().sendRtcp(ByteBuffer.wrap(pli(1, 0x1111)));
                assertArrayEquals(pli(1, 0x1111), peers.rtcpAtLeft().poll(5, TimeUnit.SECONDS));
                // the overhead covers the larger part: a 16-byte GCM tag and the 4-byte SRTCP index
                assertEquals(20, peers.left().protectionOverhead());
            }
        }

        @Test
        @DisplayName("refuse RTCP protected with another RTCP key while RTP still flows")
        void mismatchedRtcp() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var a = key(suite, 1);
            var b = key(suite, 2);
            var left = SrtpKeying.split(SrtpKeying.directional(a, b), SrtpKeying.symmetric(key(suite, 3)));
            var right = SrtpKeying.split(SrtpKeying.directional(b, a), SrtpKeying.symmetric(key(suite, 4)));
            try (var peers = Peers.of(left, right, SrtpOptions.DEFAULT)) {
                peers.left().sendRtcp(ByteBuffer.wrap(senderReport(0x1111)));
                peers.left().sendRtp(ByteBuffer.wrap(rtp(0x1111, 1, 50)));
                assertArrayEquals(rtp(0x1111, 1, 50), peers.rtpAtRight().poll(5, TimeUnit.SECONDS));
                assertNull(peers.rtcpAtRight().poll(100, TimeUnit.MILLISECONDS));
                assertEquals(1, peers.right().statistics().authenticationFailures());
            }
        }

        @Test
        @DisplayName("drop this side's own RTCP reflected back when only RTCP is shared")
        void reflectedRtcp() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var a = key(suite, 1);
            var b = key(suite, 2);
            var rtcpKey = key(suite, 3);
            var left = SrtpKeying.split(SrtpKeying.directional(a, b), SrtpKeying.symmetric(rtcpKey));
            var right = SrtpKeying.split(SrtpKeying.directional(b, a), SrtpKeying.symmetric(rtcpKey));
            try (var peers = Peers.of(left, right, SrtpOptions.DEFAULT)) {
                var sent = peers.link().left.sentDuring(() -> {
                    peers.left().sendRtp(ByteBuffer.wrap(rtp(0x1111, 1, 50)));
                    peers.left().sendRtcp(ByteBuffer.wrap(senderReport(0x1111)));
                });
                peers.link().right.send(ByteBuffer.wrap(sent.get(1)));
                awaitReplays(peers.left(), 1);
                assertNull(peers.rtcpAtLeft().poll(100, TimeUnit.MILLISECONDS));
            }
        }
    }

    @Nested
    @DisplayName("the bound on received packets")
    class ReceivedLength {
        @Test
        @DisplayName("unprotects a packet past the default bound once the options raise it")
        void raised() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var a = key(suite, 1);
            var b = key(suite, 2);
            var options = SrtpOptions.DEFAULT.withMaxReceivedPacketLength(8192);
            try (var peers = Peers.of(SrtpKeying.directional(a, b), SrtpKeying.directional(b, a), options)) {
                peers.link().left.maxDatagramSize = 65_535;
                var large = rtp(0x1111, 1, 4000);
                peers.left().sendRtp(ByteBuffer.wrap(large));
                assertArrayEquals(large, peers.rtpAtRight().poll(5, TimeUnit.SECONDS));
                peers.left().sendRtp(ByteBuffer.wrap(rtp(0x1111, 2, 9000)));
                var last = rtp(0x1111, 3, 20);
                peers.left().sendRtp(ByteBuffer.wrap(last));
                assertArrayEquals(last, peers.rtpAtRight().poll(5, TimeUnit.SECONDS));
                assertEquals(1, peers.right().statistics().malformedPackets());
            }
        }

        @Test
        @DisplayName("refuses a bound outside 12 to 65535 bytes")
        void range() {
            assertThrows(IllegalArgumentException.class, () -> SrtpOptions.DEFAULT.withMaxReceivedPacketLength(11));
            assertThrows(IllegalArgumentException.class,
                    () -> SrtpOptions.DEFAULT.withMaxReceivedPacketLength(65_536));
            assertTrue(SrtpOptions.DEFAULT.withMaxReceivedPacketLength(65_535).maxReceivedPacketLength() > 0);
            assertEquals(SrtpOptions.DEFAULT_MAX_RECEIVED_PACKET_LENGTH,
                    SrtpOptions.DEFAULT.maxReceivedPacketLength());
        }
    }
}
