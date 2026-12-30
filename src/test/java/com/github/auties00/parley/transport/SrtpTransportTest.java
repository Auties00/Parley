package com.github.auties00.parley.transport;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.diagnostics.JfrCapture;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [SrtpTransport] keyed with SDES and with DTLS-SRTP over an in-memory link: every suite, in-place and
/// copied protection, per-SSRC contexts, replay and tamper rejection, reduced-size RTCP, cryptex and malformed input.
@DisplayName("SrtpTransport")
class SrtpTransportTest {
    /// The SDES keys of both sides of a suite, mirrored.
    record Keys(byte[] key1, byte[] salt1, byte[] key2, byte[] salt2) {
        static Keys of(SrtpCryptoSuite suite, long seed) {
            // seed: the fixture keys of the given seed
            var random = new Random(seed);
            var key1 = new byte[suite.masterKeyLength()];
            var salt1 = new byte[suite.masterSaltLength()];
            var key2 = new byte[suite.masterKeyLength()];
            var salt2 = new byte[suite.masterSaltLength()];
            random.nextBytes(key1);
            random.nextBytes(salt1);
            random.nextBytes(key2);
            random.nextBytes(salt2);
            return new Keys(key1, salt1, key2, salt2);
        }

        /// {@return the `a=crypto` line of the first key and salt}
        SdesCrypto first(SrtpCryptoSuite suite) {
            return crypto(suite, key1, salt1);
        }

        /// {@return the `a=crypto` line of the second key and salt}
        SdesCrypto second(SrtpCryptoSuite suite) {
            return crypto(suite, key2, salt2);
        }

        static SdesCrypto crypto(SrtpCryptoSuite suite, byte[] key, byte[] salt) {
            var material = new byte[key.length + salt.length];
            System.arraycopy(key, 0, material, 0, key.length);
            System.arraycopy(salt, 0, material, key.length, salt.length);
            return new SdesCrypto(1, suite, material);
        }
    }

    /// Two SDES transports over a link, with queues of what each receives.
    record Pair(SrtpTransport left, SrtpTransport right, MemoryLink link, LinkedBlockingQueue<byte[]> rtpAtRight,
                LinkedBlockingQueue<byte[]> rtcpAtRight, LinkedBlockingQueue<byte[]> rtpAtLeft) implements AutoCloseable {
        static Pair sdes(SrtpCryptoSuite suite, SrtpOptions options) {
            var link = new MemoryLink();
            var keys = Keys.of(suite, 42);
            var left = SrtpTransport.sdes(link.left, keys.first(suite), keys.second(suite), options);
            var right = SrtpTransport.sdes(link.right, keys.second(suite), keys.first(suite), options);
            return wire(left, right, link);
        }

        static Pair wire(SrtpTransport left, SrtpTransport right, MemoryLink link) {
            var rtpAtRight = new LinkedBlockingQueue<byte[]>();
            var rtcpAtRight = new LinkedBlockingQueue<byte[]>();
            var rtpAtLeft = new LinkedBlockingQueue<byte[]>();
            right.setRtpReceiver((packet, _) -> rtpAtRight.add(bytes(packet)));
            right.setRtcpReceiver((packet, _) -> rtcpAtRight.add(bytes(packet)));
            left.setRtpReceiver((packet, _) -> rtpAtLeft.add(bytes(packet)));
            return new Pair(left, right, link, rtpAtRight, rtcpAtRight, rtpAtLeft);
        }

        @Override
        public void close() {
            left.close();
            right.close();
            link.close();
        }
    }

    static byte[] rtp(long ssrc, int sequence, int payloadLength) {
        var packet = ByteBuffer.allocate(12 + payloadLength);
        packet.put((byte) 0x80).put((byte) 111).putShort((short) sequence).putInt(sequence * 960).putInt((int) ssrc);
        for (var index = 0; index < payloadLength; index++) {
            packet.put((byte) (index * 7 + sequence));
        }
        return packet.array();
    }

    static byte[] senderReport(long ssrc) {
        return ByteBuffer.allocate(28).put((byte) 0x80).put((byte) 200).putShort((short) 6).putInt((int) ssrc)
                .putLong(0x1122334455667788L).putInt(1234).putInt(5).putInt(500).array();
    }

    static byte[] pli(long sender, long media) {
        return ByteBuffer.allocate(12).put((byte) 0x81).put((byte) 206).putShort((short) 2).putInt((int) sender)
                .putInt((int) media).array();
    }

    static byte[] bytes(ByteBuffer packet) {
        var bytes = new byte[packet.remaining()];
        packet.get(bytes);
        return bytes;
    }

    static ByteBuffer withTailroom(byte[] packet, int tailroom) {
        var buffer = ByteBuffer.allocate(packet.length + tailroom);
        buffer.put(packet).flip();
        return buffer;
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32",
            "AES_256_CM_HMAC_SHA1_80", "AES_256_CM_HMAC_SHA1_32", "AEAD_AES_128_GCM", "AEAD_AES_256_GCM"})
    @DisplayName("round-trips RTP, RTCP and reduced-size RTCP with SDES keys")
    void sdesRoundTrip(SrtpCryptoSuite suite) throws Exception {
        try (var pair = Pair.sdes(suite, SrtpOptions.DEFAULT)) {
            for (var sequence = 0; sequence < 20; sequence++) {
                var packet = rtp(0x1234, 65530 + sequence, 160);
                pair.left().sendRtp(withTailroom(packet, pair.left().protectionOverhead()));
                assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
            var report = senderReport(0x1234);
            pair.left().sendRtcp(withTailroom(report, pair.left().protectionOverhead()));
            assertArrayEquals(report, pair.rtcpAtRight().poll(5, TimeUnit.SECONDS));
            var feedback = pli(0x1234, 0x9999);
            pair.left().sendRtcp(ByteBuffer.wrap(feedback));
            assertArrayEquals(feedback, pair.rtcpAtRight().poll(5, TimeUnit.SECONDS));
            var reply = rtp(0x5678, 1, 20);
            pair.right().sendRtp(ByteBuffer.wrap(reply));
            assertArrayEquals(reply, pair.rtpAtLeft().poll(5, TimeUnit.SECONDS));
            var statistics = pair.right().statistics();
            assertEquals(suite, statistics.suite().orElseThrow());
            assertEquals(20, statistics.rtpPacketsReceived());
            assertEquals(2, statistics.rtcpPacketsReceived());
            assertEquals(0, statistics.authenticationFailures());
        }
    }

    @Nested
    @DisplayName("buffers")
    class Buffers {
        @Test
        @DisplayName("protects in place when the buffer has tailroom, leaving position and limit alone")
        void inPlace() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                var packet = rtp(1, 1, 100);
                var buffer = withTailroom(packet, pair.left().protectionOverhead());
                pair.left().sendRtp(buffer);
                assertEquals(0, buffer.position());
                assertEquals(packet.length, buffer.limit());
                var wire = pair.link().left.sent.getLast();
                assertEquals(packet.length + 10, wire.length);
                assertArrayEquals(wire, Arrays.copyOf(buffer.array(), wire.length));
                assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
        }

        @ParameterizedTest
        @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM",
                "NULL_HMAC_SHA1_80"})
        @DisplayName("protects a retained packet out of place, leaving even a buffer with tailroom untouched")
        void retained(SrtpCryptoSuite suite) throws Exception {
            try (var pair = Pair.sdes(suite, SrtpOptions.DEFAULT)) {
                for (var sequence = 1; sequence <= 3; sequence++) {
                    var packet = rtp(1, sequence, 100);
                    var buffer = withTailroom(packet, pair.left().protectionOverhead());
                    var before = buffer.array().clone();
                    pair.left().sendRetainedRtp(buffer);
                    assertArrayEquals(before, buffer.array(), "the retained packet was modified");
                    assertEquals(0, buffer.position());
                    assertEquals(packet.length, buffer.limit());
                    assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                }
                var direct = ByteBuffer.allocateDirect(200).put(rtp(1, 4, 100)).flip();
                pair.left().sendRetainedRtp(direct);
                assertArrayEquals(rtp(1, 4, 100), pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                var readOnly = ByteBuffer.wrap(rtp(1, 5, 100)).asReadOnlyBuffer();
                pair.left().sendRetainedRtp(readOnly);
                assertArrayEquals(rtp(1, 5, 100), pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
        }

        @Test
        @DisplayName("protects a copy of a read-only or tight buffer and leaves it untouched")
        void copied() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AEAD_AES_128_GCM, SrtpOptions.DEFAULT)) {
                var packet = rtp(1, 1, 100);
                var readOnly = ByteBuffer.wrap(packet.clone()).asReadOnlyBuffer();
                pair.left().sendRtp(readOnly);
                assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                var tight = ByteBuffer.wrap(rtp(1, 2, 100));
                pair.left().sendRtp(tight);
                assertArrayEquals(rtp(1, 2, 100), tight.array());
                assertArrayEquals(rtp(1, 2, 100), pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                var direct = ByteBuffer.allocateDirect(112).put(rtp(1, 3, 100)).flip();
                pair.left().sendRtp(direct);
                assertArrayEquals(rtp(1, 3, 100), pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
        }

        @ParameterizedTest
        @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
        @DisplayName("protects a direct buffer with tailroom in place, leaving position and limit alone")
        void inPlaceDirect(SrtpCryptoSuite suite) throws Exception {
            try (var pair = Pair.sdes(suite, SrtpOptions.DEFAULT)) {
                var packet = rtp(7, 9, 300);
                var buffer = ByteBuffer.allocateDirect(4 + packet.length + pair.left().protectionOverhead());
                buffer.position(4).put(packet).flip().position(4);
                pair.left().sendRtp(buffer);
                assertEquals(4, buffer.position());
                assertEquals(4 + packet.length, buffer.limit());
                var wire = pair.link().left.sent.getLast();
                var inBuffer = new byte[wire.length];
                buffer.duplicate().clear().get(4, inBuffer);
                assertArrayEquals(wire, inBuffer);
                assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
        }

        @ParameterizedTest(name = "{0}, cryptex {1}")
        @org.junit.jupiter.params.provider.CsvSource({"AES_CM_128_HMAC_SHA1_80, false", "AES_CM_128_HMAC_SHA1_32, false",
                "AES_256_CM_HMAC_SHA1_80, false", "AEAD_AES_128_GCM, false", "AEAD_AES_256_GCM, false",
                "NULL_HMAC_SHA1_80, false", "AES_CM_128_HMAC_SHA1_80, true", "AEAD_AES_128_GCM, true"})
        @DisplayName("resends a packet under its original index with every suite, as a NACK answered without RTX does")
        void resendEverySuite(SrtpCryptoSuite suite, boolean cryptex) throws Exception {
            try (var pair = Pair.sdes(suite, SrtpOptions.DEFAULT.withCryptex(cryptex))) {
                var packet = rtp(5, 77, 120);
                if (cryptex) {
                    // a CSRC and a header extension, which cryptex encrypts too
                    packet = ByteBuffer.allocate(12 + 4 + 8 + 120).put((byte) 0x91).put((byte) 96).putShort((short) 77)
                            .putInt(900).putInt(5).putInt(0xCAFEBABE).putShort((short) 0xBEDE).putShort((short) 1)
                            .put((byte) 0x10).put((byte) 0x42).putShort((short) 0).put(new byte[120]).array();
                }
                pair.left().sendRtp(ByteBuffer.wrap(packet.clone()).asReadOnlyBuffer());
                pair.left().sendRtp(ByteBuffer.wrap(packet.clone()).asReadOnlyBuffer());
                pair.left().sendRetainedRtp(withTailroom(packet.clone(), pair.left().protectionOverhead()));
                var sent = pair.link().left.sent;
                assertEquals(3, sent.size());
                assertArrayEquals(sent.get(0), sent.get(1));
                assertArrayEquals(sent.get(0), sent.get(2));
                assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                if (suite.policy().encryption() != com.github.auties00.srtp.SrtpPolicy.Encryption.NULL) {
                    var changed = packet.clone();
                    changed[cryptex ? 21 : 40] ^= 1;
                    var exception = assertThrows(java.io.IOException.class,
                            () -> pair.left().sendRtp(ByteBuffer.wrap(changed)));
                    assertTrue(exception.getMessage().contains("REPLAY_FAIL"), exception.getMessage());
                    assertEquals(3, sent.size(), "nothing reaches the wire");
                }
            }
        }

        @Test
        @DisplayName("resends a packet under its original index with AES-CM, as a NACK answered without RTX does")
        void resend() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                var packet = rtp(5, 77, 120);
                pair.left().sendRtp(ByteBuffer.wrap(packet.clone()).asReadOnlyBuffer());
                pair.left().sendRtp(ByteBuffer.wrap(packet.clone()).asReadOnlyBuffer());
                var sent = pair.link().left.sent;
                assertArrayEquals(sent.get(sent.size() - 2), sent.getLast());
                assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                // the receiver drops the second copy as a replay
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (pair.right().statistics().replayedPackets() == 0 && System.nanoTime() < deadline) {
                    Thread.sleep(5);
                }
                assertEquals(1, pair.right().statistics().replayedPackets());
                assertTrue(pair.rtpAtRight().isEmpty());
            }
        }

        @Test
        @DisplayName("refuses other bytes under an index already protected with AES-CM, which would reuse the keystream")
        void noKeystreamReuse() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                var first = rtp(5, 1000, 16);
                var second = rtp(5, 1000, 16);
                second[20] ^= 1;
                pair.left().sendRtp(ByteBuffer.wrap(first.clone()).asReadOnlyBuffer());
                var sent = pair.link().left.sent.size();
                var exception = assertThrows(java.io.IOException.class,
                        () -> pair.left().sendRtp(ByteBuffer.wrap(second.clone()).asReadOnlyBuffer()));
                assertTrue(exception.getMessage().contains("REPLAY_FAIL"), exception.getMessage());
                assertEquals(sent, pair.link().left.sent.size(), "nothing reaches the wire");
                // the same bytes, in a buffer of the other byte order, are still a resend
                pair.left().sendRtp(ByteBuffer.wrap(first.clone()).order(java.nio.ByteOrder.LITTLE_ENDIAN).asReadOnlyBuffer());
                assertEquals(sent + 1, pair.link().left.sent.size());
                assertArrayEquals(first, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
        }

        @Test
        @DisplayName("protects a late first packet inside the send window and refuses an index older than it")
        void sendWindow() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                pair.left().sendRtp(ByteBuffer.wrap(rtp(5, 3000, 40)));
                pair.left().sendRtp(ByteBuffer.wrap(rtp(5, 2990, 40)));
                pair.left().sendRtp(ByteBuffer.wrap(rtp(5, 3000 + SrtpSendIndexGuard.WINDOW, 40)));
                var exception = assertThrows(java.io.IOException.class,
                        () -> pair.left().sendRtp(ByteBuffer.wrap(rtp(5, 2999, 40))));
                assertTrue(exception.getMessage().contains("REPLAY_OLD"), exception.getMessage());
                pair.left().sendRtp(ByteBuffer.wrap(rtp(6, 2999, 40)));
                assertEquals(4, pair.link().left.sent.size());
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32",
                "AES_256_CM_HMAC_SHA1_80", "AEAD_AES_128_GCM", "AEAD_AES_256_GCM"})
        @DisplayName("resends only identical bytes under a repeated index, for random packets and one-bit changes")
        void guardFuzz(SrtpCryptoSuite suite) throws Exception {
            try (var pair = Pair.sdes(suite, SrtpOptions.DEFAULT)) {
                pair.link().left.dropFilter = _ -> true;
                var random = FuzzInputs.random(0x5EC0DE);
                var packets = new java.util.ArrayList<byte[]>();
                var wire = new java.util.ArrayList<byte[]>();
                for (var sequence = 0; sequence < 600; sequence++) {
                    var packet = rtp(random.nextInt(3), sequence, random.nextInt(1200));
                    var payload = new byte[packet.length - 12];
                    random.nextBytes(payload);
                    System.arraycopy(payload, 0, packet, 12, payload.length);
                    pair.left().sendRtp(withTailroom(packet, pair.left().protectionOverhead()));
                    packets.add(packet);
                    wire.add(pair.link().left.sent.getLast());
                }
                for (var round = 0; round < FuzzInputs.iterations(2_000); round++) {
                    var which = random.nextInt(packets.size());
                    var packet = packets.get(which);
                    var sent = pair.link().left.sent.size();
                    if (random.nextBoolean()) {
                        var buffer = withTailroom(packet, pair.left().protectionOverhead());
                        pair.left().sendRtp(random.nextBoolean() ? buffer : buffer.asReadOnlyBuffer());
                        assertEquals(sent + 1, pair.link().left.sent.size());
                        assertArrayEquals(wire.get(which), pair.link().left.sent.getLast(), "a resend is the same datagram");
                    } else {
                        // any bit but those of the version, flags, CSRC count, sequence number and SSRC, which name
                        // another packet or none
                        var changed = packet.clone();
                        int bit;
                        do {
                            bit = random.nextInt(changed.length * 8);
                        } while (bit < 8 || (bit >= 16 && bit < 32) || (bit >= 64 && bit < 96));
                        changed[bit / 8] ^= (byte) (1 << (bit % 8));
                        var buffer = withTailroom(changed, pair.left().protectionOverhead());
                        var before = buffer.array().clone();
                        var exception = assertThrows(java.io.IOException.class, () -> pair.left().sendRtp(buffer));
                        assertTrue(exception.getMessage().contains("REPLAY_FAIL"), exception.getMessage());
                        assertEquals(sent, pair.link().left.sent.size(), "nothing reaches the wire");
                        assertArrayEquals(before, buffer.array(), "the refused packet is left as it was");
                    }
                }
            }
        }

        @Test
        @DisplayName("counts the cryptex extension once in the protection overhead")
        void cryptexOverhead() {
            for (var suite : List.of(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpCryptoSuite.AEAD_AES_128_GCM)) {
                try (var pair = Pair.sdes(suite, SrtpOptions.DEFAULT.withCryptex(true))) {
                    var rtpOverhead = suite.policy().authenticationTagLength() + 4;
                    var rtcpOverhead = suite.policy().authenticationTagLength() + 4;
                    assertEquals(Math.max(rtpOverhead, rtcpOverhead), pair.left().protectionOverhead());
                }
            }
        }

        @Test
        @DisplayName("unprotects received datagrams held in direct and read-only buffers")
        void receivedBuffers() throws Exception {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var keys = Keys.of(suite, 9);
            var captured = new AtomicReference<com.github.auties00.parley.net.PacketReceiver>();
            var lower = new com.github.auties00.parley.net.DatagramTransport() {
                @Override
                public void send(ByteBuffer datagram) {
                }

                @Override
                public void setReceiver(com.github.auties00.parley.net.PacketReceiver receiver) {
                    captured.set(receiver);
                }

                @Override
                public int maxDatagramSize() {
                    return 1500;
                }

                @Override
                public void close() {
                }
            };
            var link = new MemoryLink();
            try (var sender = SrtpTransport.sdes(link.left, keys.first(suite), keys.second(suite));
                 var receiver = SrtpTransport.sdes(lower, keys.second(suite), keys.first(suite))) {
                var received = new LinkedBlockingQueue<byte[]>();
                receiver.setRtpReceiver((packet, _) -> {
                    var copy = new byte[packet.remaining()];
                    packet.duplicate().get(copy);
                    received.add(copy);
                });
                for (var sequence = 0; sequence < 3; sequence++) {
                    var plain = rtp(3, sequence, 64);
                    sender.sendRtp(withTailroom(plain, sender.protectionOverhead()));
                    var wire = link.left.sent.getLast();
                    var datagram = switch (sequence) {
                        case 0 -> ByteBuffer.allocateDirect(wire.length + 3).position(3).put(wire).flip().position(3);
                        case 1 -> ByteBuffer.wrap(wire.clone()).asReadOnlyBuffer();
                        default -> ByteBuffer.wrap(wire.clone());
                    };
                    captured.get().receive(datagram, 0);
                    assertArrayEquals(plain, received.poll(5, TimeUnit.SECONDS), "datagram " + sequence);
                }
            } finally {
                link.close();
            }
        }

        @Test
        @DisplayName("rejects packets too short to be RTP or RTCP")
        void tooShort() {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AEAD_AES_128_GCM, SrtpOptions.DEFAULT)) {
                assertThrows(IllegalArgumentException.class, () -> pair.left().sendRtp(ByteBuffer.wrap(new byte[11])));
                assertThrows(IllegalArgumentException.class, () -> pair.left().sendRetainedRtp(ByteBuffer.wrap(new byte[0])));
                assertThrows(IllegalArgumentException.class, () -> pair.left().sendRtcp(ByteBuffer.wrap(new byte[7])));
            }
        }
    }

    @Nested
    @DisplayName("receiving")
    class Receiving {
        @Test
        @DisplayName("drops a received packet longer than MAX_RECEIVED_PACKET_LENGTH as malformed, before unprotecting it")
        void tooLong() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                pair.link().left.maxDatagramSize = 65_535;
                // The RTP authentication tag of the suite
                var overhead = 10;
                var longest = rtp(1, 1, SrtpOptions.DEFAULT_MAX_RECEIVED_PACKET_LENGTH - 12 - overhead);
                pair.left().sendRtp(ByteBuffer.wrap(longest));
                assertArrayEquals(longest, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                // A peer's 60,000-byte packets reached the jitter buffers whole, which copy what they hold
                pair.left().sendRtp(ByteBuffer.wrap(rtp(1, 2, 60_000)));
                pair.left().sendRtp(ByteBuffer.wrap(rtp(1, 3, SrtpOptions.DEFAULT_MAX_RECEIVED_PACKET_LENGTH - 11
                        - overhead)));
                var last = rtp(1, 4, 30);
                pair.left().sendRtp(ByteBuffer.wrap(last));
                assertArrayEquals(last, pair.rtpAtRight().poll(5, TimeUnit.SECONDS), "a packet too long was delivered");
                var statistics = pair.right().statistics();
                assertEquals(2, statistics.malformedPackets());
                assertEquals(2, statistics.rtpPacketsReceived());
            }
        }

        @Test
        @DisplayName("keeps one context per SSRC")
        void perSsrc() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                for (var sequence = 0; sequence < 10; sequence++) {
                    for (var ssrc : new long[]{1, 2, 0xFFFFFFFFL}) {
                        var packet = rtp(ssrc, sequence * 1000, 30);
                        pair.left().sendRtp(ByteBuffer.wrap(packet));
                        assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                    }
                }
            }
        }

        @Test
        @DisplayName("keeps at most MAX_INBOUND_SOURCES crypto contexts while a keyed peer churns SSRCs")
        void boundedSources() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                var sources = SrtpTransport.MAX_INBOUND_SOURCES + 1000;
                for (var ssrc = 1; ssrc <= sources; ssrc++) {
                    pair.left().sendRtp(ByteBuffer.wrap(rtp(ssrc, 1, 20)));
                    assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                }
                assertTrue(pair.right().inboundSourceCount() <= SrtpTransport.MAX_INBOUND_SOURCES,
                        () -> pair.right().inboundSourceCount() + " contexts");
            }
        }

        @Test
        @DisplayName("refuses a recorded packet of an SSRC whose crypto context was evicted, as a replay")
        void replayAfterEviction() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                var first = rtp(1, 1, 20);
                pair.left().sendRtp(ByteBuffer.wrap(first));
                assertArrayEquals(first, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                var recorded = pair.link().left.sent.getFirst().clone();
                // enough other SSRCs to evict SSRC 1, the least recently used
                for (var ssrc = 2; ssrc <= SrtpTransport.MAX_INBOUND_SOURCES + 1; ssrc++) {
                    pair.left().sendRtp(ByteBuffer.wrap(rtp(ssrc, 1, 20)));
                    assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                }
                assertEquals(0, pair.right().statistics().replayedPackets());
                pair.link().left.inject(recorded);
                assertNull(pair.rtpAtRight().poll(300, TimeUnit.MILLISECONDS));
                assertEquals(1, pair.right().statistics().replayedPackets());
                // the evicted SSRC resumes where it stopped
                var next = rtp(1, 2, 20);
                pair.left().sendRtp(ByteBuffer.wrap(next));
                assertArrayEquals(next, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
        }

        @Test
        @DisplayName("drops replayed packets and counts them")
        void replay() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AEAD_AES_256_GCM, SrtpOptions.DEFAULT)) {
                pair.left().sendRtp(ByteBuffer.wrap(rtp(7, 1, 40)));
                assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                pair.link().left.inject(pair.link().left.sent.getLast());
                assertNull(pair.rtpAtRight().poll(300, TimeUnit.MILLISECONDS));
                assertEquals(1, pair.right().statistics().replayedPackets());
            }
        }

        @Test
        @DisplayName("accepts replays when replay protection is off")
        void replayAllowed() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AEAD_AES_256_GCM, SrtpOptions.DEFAULT.withReplayProtection(false))) {
                pair.left().sendRtp(ByteBuffer.wrap(rtp(7, 1, 40)));
                assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                pair.link().left.inject(pair.link().left.sent.getLast());
                assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
        }

        @Test
        @DisplayName("records refused packets in the parley.SrtpErrors event of the period")
        void recorded() throws Exception {
            // the events of this pair alone: another transport of the JVM may count failures too
            var connection = "srt" + java.util.UUID.randomUUID().toString().substring(0, 12);
            try (var jfr = JfrCapture.of("parley.SrtpErrors");
                 var pair = com.github.auties00.parley.diagnostics.LogContext.EMPTY.withConnection(connection)
                         .call(() -> Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT))) {
                pair.link().left.dropFilter = _ -> true;
                for (var sequence = 0; sequence < 3; sequence++) {
                    pair.left().sendRtp(ByteBuffer.wrap(rtp(7, sequence, 40)));
                    var wire = pair.link().left.sent.getLast().clone();
                    wire[20] ^= 1;
                    pair.link().left.inject(wire);
                }
                pair.link().left.inject(pair.link().left.sent.getLast());
                var event = jfr.await("parley.SrtpErrors", recorded -> connection.equals(recorded.getString(
                        "connection")) && recorded.getLong("authenticationFailures") > 0);
                assertEquals("srtp", event.getString("component"));
                var total = jfr.events("parley.SrtpErrors").stream()
                        .filter(recorded -> connection.equals(recorded.getString("connection")))
                        .mapToLong(recorded -> recorded.getLong("authenticationFailures")).sum();
                assertTrue(total <= 4, "failures are counted once: " + total);
                pair.link().left.dropFilter = null;
            }
        }

        @Test
        @DisplayName("drops tampered packets and counts them since the last authenticated one")
        void tampered() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, SrtpOptions.DEFAULT)) {
                pair.link().left.dropFilter = _ -> true;
                for (var sequence = 0; sequence < 3; sequence++) {
                    pair.left().sendRtp(ByteBuffer.wrap(rtp(7, sequence, 40)));
                    var wire = pair.link().left.sent.getLast().clone();
                    wire[20] ^= 1;
                    pair.link().left.inject(wire);
                }
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (pair.right().statistics().authenticationFailures() < 3 && System.nanoTime() < deadline) {
                    Thread.sleep(5);
                }
                assertEquals(3, pair.right().statistics().authenticationFailures());
                assertEquals(3, pair.right().failuresSinceAuthenticated());
                pair.link().left.dropFilter = null;
                pair.left().sendRtp(ByteBuffer.wrap(rtp(7, 10, 40)));
                assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                assertEquals(0, pair.right().failuresSinceAuthenticated());
            }
        }

        @Test
        @DisplayName("survives random datagrams")
        void fuzz() throws Exception {
            try (var pair = Pair.sdes(SrtpCryptoSuite.AEAD_AES_128_GCM, SrtpOptions.DEFAULT)) {
                var random = FuzzInputs.random(3);
                for (var index = 0; index < FuzzInputs.iterations(5000); index++) {
                    var bytes = new byte[random.nextInt(120)];
                    random.nextBytes(bytes);
                    if (bytes.length > 0) {
                        bytes[0] = (byte) (0x80 | (bytes[0] & 0x3F));
                    }
                    pair.link().left.inject(bytes);
                }
                var packet = rtp(9, 9, 9);
                pair.left().sendRtp(ByteBuffer.wrap(packet));
                byte[] received;
                do {
                    received = pair.rtpAtRight().poll(10, TimeUnit.SECONDS);
                    assertNotNull(received);
                } while (!Arrays.equals(packet, received));
                var statistics = pair.right().statistics();
                assertTrue(statistics.authenticationFailures() + statistics.malformedPackets() > 0);
            }
        }
    }

    @Test
    @DisplayName("encrypts header extensions and CSRCs with cryptex")
    void cryptex() throws Exception {
        try (var pair = Pair.sdes(SrtpCryptoSuite.AEAD_AES_128_GCM, SrtpOptions.DEFAULT.withCryptex(true))) {
            var packet = ByteBuffer.allocate(12 + 4 + 8 + 20);
            packet.put((byte) 0x91).put((byte) 96).putShort((short) 5).putInt(900).putInt(0x1234)
                    .putInt(0xCAFEBABE)
                    .putShort((short) 0xBEDE).putShort((short) 1).put((byte) 0x10).put((byte) 0x42).putShort((short) 0);
            for (var index = 0; index < 20; index++) {
                packet.put((byte) index);
            }
            var plain = packet.array();
            pair.left().sendRtp(withTailroom(plain, pair.left().protectionOverhead()));
            assertArrayEquals(plain, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            var wire = pair.link().left.sent.getLast();
            assertEquals(0xC0, wire[16] & 0xFF);
            assertEquals(0xDE, wire[17] & 0xFF);
            assertFalse(wire[12] == (byte) 0xCA && wire[13] == (byte) 0xFE, "the CSRC is encrypted");
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("applies cryptex to every stream of the transport, as one BUNDLE group must")
    void cryptexEveryStream(SrtpCryptoSuite suite) throws Exception {
        try (var pair = Pair.sdes(suite, SrtpOptions.DEFAULT.withCryptex(true))) {
            for (var ssrc = 0x10; ssrc < 0x14; ssrc++) {
                var packet = ByteBuffer.allocate(12 + 8 + 10);
                packet.put((byte) 0x90).put((byte) 96).putShort((short) ssrc).putInt(900).putInt(ssrc)
                        .putShort((short) 0xBEDE).putShort((short) 1).put((byte) 0x10).put((byte) 0x5A).putShort((short) 0);
                for (var index = 0; index < 10; index++) {
                    packet.put((byte) index);
                }
                var plain = packet.array();
                pair.left().sendRtp(withTailroom(plain, pair.left().protectionOverhead()));
                assertArrayEquals(plain, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
                var wire = pair.link().left.sent.getLast();
                assertEquals(0xC0DE, (wire[12] & 0xFF) << 8 | (wire[13] & 0xFF), "stream " + ssrc);
                assertFalse(Arrays.equals(Arrays.copyOfRange(plain, 16, 20), Arrays.copyOfRange(wire, 16, 20)),
                        "the extension of stream " + ssrc + " is encrypted");
            }
        }
    }

    @ParameterizedTest(name = "WSH={0}")
    @ValueSource(ints = {0, 64, 256, 1_000_000})
    @DisplayName("widens the receive replay window to the peer's SDES window size hint, never narrows it")
    void windowSizeHint(int hint) throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = Keys.of(suite, 7);
        var plain = keys.first(suite);
        var sending = hint == 0 ? plain
                : new SdesCrypto(plain.tag(), suite, plain.keySalt(), List.of("WSH=" + hint));
        var link = new MemoryLink();
        var options = SrtpOptions.DEFAULT.withReplayWindow(64);
        try (var pair = Pair.wire(SrtpTransport.sdes(link.left, sending, keys.second(suite), options),
                SrtpTransport.sdes(link.right, keys.second(suite), sending, options), link)) {
            pair.left().sendRtp(ByteBuffer.wrap(rtp(9, 3000, 40)));
            assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            // 100 sequence numbers behind the newest: outside a 64-packet window, inside a 256-packet one
            pair.left().sendRtp(ByteBuffer.wrap(rtp(9, 2900, 40)));
            var late = pair.rtpAtRight().poll(hint > 100 ? 5 : 1, TimeUnit.SECONDS);
            assertEquals(hint > 100, late != null, "the late packet is delivered only inside the widened window");
        }
    }

    @Nested
    @DisplayName("keyed by DTLS-SRTP")
    class DtlsKeyed {
        @ParameterizedTest(name = "{0}")
        @EnumSource(SrtpProfile.class)
        @DisplayName("keys itself after the handshake and carries media both ways")
        void roundTrip(SrtpProfile profile) throws Exception {
            var link = new MemoryLink();
            var clientConfig = DtlsConfig.of(DtlsCertificate.generateEcdsa()).withSrtpProfiles(List.of(profile));
            var serverConfig = DtlsConfig.of(DtlsCertificate.generateEcdsa());
            var client = DtlsTransport.over(link.left, clientConfig);
            var server = DtlsTransport.over(link.right, serverConfig);
            var left = SrtpTransport.dtlsSrtp(client);
            var right = SrtpTransport.dtlsSrtp(server);
            var pair = Pair.wire(left, right, link);
            assertThrows(ClosedChannelException.class, () -> left.sendRtp(ByteBuffer.wrap(rtp(1, 1, 10))));
            assertFalse(left.isKeyed());
            var serverError = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, clientConfig.certificates().getFirst().fingerprints(),
                            Duration.ofSeconds(10));
                } catch (Throwable throwable) {
                    serverError.set(throwable);
                }
            });
            client.handshake(DtlsRole.CLIENT, serverConfig.certificates().getFirst().fingerprints(), Duration.ofSeconds(10));
            thread.join(10_000);
            assertNull(serverError.get());
            assertTrue(left.isKeyed());
            var packet = rtp(0xABCDEF, 100, 200);
            left.sendRtp(ByteBuffer.wrap(packet));
            assertArrayEquals(packet, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            var back = rtp(0x123, 7, 50);
            right.sendRtp(ByteBuffer.wrap(back));
            assertArrayEquals(back, pair.rtpAtLeft().poll(5, TimeUnit.SECONDS));
            assertEquals(profile.suite(), left.statistics().suite().orElseThrow());
            pair.close();
            client.close();
            server.close();
        }

        @Test
        @DisplayName("counts media that arrives before the keys")
        void unkeyed() throws Exception {
            var link = new MemoryLink();
            var dtls = DtlsTransport.over(link.right, DtlsConfig.of(DtlsCertificate.generateEcdsa()));
            var srtp = SrtpTransport.dtlsSrtp(dtls);
            var count = new AtomicInteger();
            srtp.setRtpReceiver((_, _) -> count.incrementAndGet());
            link.left.inject(rtp(1, 1, 30));
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (srtp.statistics().unkeyedPackets() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(1, srtp.statistics().unkeyedPackets());
            assertEquals(0, count.get());
            dtls.close();
            link.close();
        }
    }

    @Test
    @DisplayName("refuses keys of the wrong length")
    void wrongKeys() {
        var link = new MemoryLink();
        assertThrows(IllegalArgumentException.class, () -> SrtpTransport.sdes(link.left,
                SdesCrypto.generate(1, SrtpCryptoSuite.AEAD_AES_128_GCM), SdesCrypto.generate(1, SrtpCryptoSuite.AEAD_AES_256_GCM)));
        link.close();
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, mode = EnumSource.Mode.MATCH_NONE, names = "NULL_.*")
    @DisplayName("refuses a remote SDES line that carries the local master key or salt, as an echoed offer does")
    void echoedKeyRefused(SrtpCryptoSuite suite) {
        var link = new MemoryLink();
        var keys = Keys.of(suite, 11);
        var local = keys.first(suite);
        var sameKey = Keys.crypto(suite, keys.key1(), keys.salt2());
        var sameSalt = Keys.crypto(suite, keys.key2(), keys.salt1());
        for (var remote : List.of(local, SdesCrypto.parse(local.value()), sameKey, sameSalt)) {
            var failure = assertThrows(IllegalArgumentException.class, () -> SrtpTransport.sdes(link.left, local, remote));
            assertTrue(failure.getMessage().contains("master key or salt"), failure.getMessage());
        }
        assertDoesNotThrow(() -> SrtpTransport.sdes(link.left, local, keys.second(suite)).close());
        link.close();
    }

    @Test
    @DisplayName("refuses an SDES line with an MKI, which the transport cannot key")
    void mkiRefused() {
        var link = new MemoryLink();
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var plain = SdesCrypto.generate(1, suite);
        var withMki = SdesCrypto.parse(SdesCrypto.generate(1, suite).value() + "|2^20|1:4");
        assertThrows(IllegalArgumentException.class, () -> SrtpTransport.sdes(link.left, plain, withMki));
        assertThrows(IllegalArgumentException.class, () -> SrtpTransport.sdes(link.left, withMki, plain));
        link.close();
    }

    @Test
    @DisplayName("stops using an SDES key once its lifetime of packets is spent, in both directions")
    void lifetime() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var link = new MemoryLink();
        var keys = Keys.of(suite, 7);
        var first = keys.first(suite);
        var second = keys.second(suite);
        var limitedFirst = SdesCrypto.parse(first.value() + "|4");
        var left = SrtpTransport.sdes(link.left, limitedFirst, second);
        var right = SrtpTransport.sdes(link.right, second, limitedFirst);
        try (var pair = Pair.wire(left, right, link)) {
            // RFC 4568 section 6.1: each packet count stays below the lifetime
            for (var sequence = 0; sequence < 3; sequence++) {
                left.sendRtp(withTailroom(rtp(1, sequence, 20), 32));
            }
            var exception = assertThrows(java.io.IOException.class,
                    () -> left.sendRtp(withTailroom(rtp(1, 3, 20), 32)));
            assertTrue(exception.getMessage().contains("lifetime"));
            for (var sequence = 0; sequence < 3; sequence++) {
                assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
            assertEquals(3, right.statistics().rtpPacketsReceived());
        }
        var link2 = new MemoryLink();
        var sender = SrtpTransport.sdes(link2.left, first, second);
        var receiver = SrtpTransport.sdes(link2.right, second, SdesCrypto.parse(first.value() + "|2^1"));
        try (var pair = Pair.wire(sender, receiver, link2)) {
            for (var sequence = 0; sequence < 3; sequence++) {
                sender.sendRtp(withTailroom(rtp(1, sequence, 20), 32));
            }
            assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (receiver.statistics().unkeyedPackets() < 2 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(2, receiver.statistics().unkeyedPackets());
            assertNull(pair.rtpAtRight().poll());
        }
    }

    @Test
    @DisplayName("authenticates exactly one packet less than an SDES lifetime when several threads receive at once")
    void concurrentLifetime() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = Keys.of(suite, 11);
        var lifetime = 64;
        var threads = 16;
        var perThread = 32;
        for (var round = 0; round < 20; round++) {
            var link = new MemoryLink();
            var captured = new AtomicReference<com.github.auties00.parley.net.PacketReceiver>();
            var lower = new com.github.auties00.parley.net.DatagramTransport() {
                @Override
                public void send(ByteBuffer datagram) {
                }

                @Override
                public void setReceiver(com.github.auties00.parley.net.PacketReceiver receiver) {
                    captured.set(receiver);
                }

                @Override
                public int maxDatagramSize() {
                    return 1500;
                }

                @Override
                public void close() {
                }
            };
            var limited = SdesCrypto.parse(keys.first(suite).value() + "|" + lifetime);
            try (var sender = SrtpTransport.sdes(link.left, keys.first(suite), keys.second(suite));
                 var receiver = SrtpTransport.sdes(lower, keys.second(suite), limited)) {
                var delivered = new AtomicInteger();
                receiver.setRtpReceiver((_, _) -> delivered.incrementAndGet());
                // one source per thread, each on its own unprotect stripe
                var wire = new byte[threads][perThread][];
                for (var thread = 0; thread < threads; thread++) {
                    for (var sequence = 0; sequence < perThread; sequence++) {
                        sender.sendRtp(withTailroom(rtp(thread + 1, sequence, 20), 32));
                        wire[thread][sequence] = link.left.sent.getLast();
                    }
                }
                var start = new java.util.concurrent.CountDownLatch(1);
                var workers = new java.util.ArrayList<Thread>();
                for (var thread = 0; thread < threads; thread++) {
                    var packets = wire[thread];
                    workers.add(Thread.ofPlatform().start(() -> {
                        try {
                            start.await();
                        } catch (InterruptedException exception) {
                            return;
                        }
                        for (var packet : packets) {
                            captured.get().receive(ByteBuffer.wrap(packet.clone()), 0);
                        }
                    }));
                }
                start.countDown();
                for (var worker : workers) {
                    worker.join();
                }
                assertEquals(lifetime - 1, delivered.get(), "round " + round);
                assertEquals(lifetime - 1, receiver.statistics().rtpPacketsReceived());
                assertEquals(threads * perThread - (lifetime - 1), receiver.statistics().unkeyedPackets());
            } finally {
                link.close();
            }
        }
    }

    @Test
    @DisplayName("hands a packet that does not start its buffer to the receiver at index 0")
    void offsetPacket() throws Exception {
        var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
        var keys = Keys.of(suite, 13);
        var link = new MemoryLink();
        var captured = new AtomicReference<com.github.auties00.parley.net.PacketReceiver>();
        var lower = new com.github.auties00.parley.net.DatagramTransport() {
            @Override
            public void send(ByteBuffer datagram) {
            }

            @Override
            public void setReceiver(com.github.auties00.parley.net.PacketReceiver receiver) {
                captured.set(receiver);
            }

            @Override
            public int maxDatagramSize() {
                return 1500;
            }

            @Override
            public void close() {
            }
        };
        try (var sender = SrtpTransport.sdes(link.left, keys.first(suite), keys.second(suite));
             var receiver = SrtpTransport.sdes(lower, keys.second(suite), keys.first(suite))) {
            var got = new AtomicReference<ByteBuffer>();
            receiver.setRtpReceiver((packet, _) -> got.set(packet));
            var plain = rtp(5, 0, 40);
            sender.sendRtp(withTailroom(plain, 32));
            var protectedPacket = link.left.sent.getLast();
            // a 2-byte RFC 4571 length prefix in front, as ICE-TCP framing leaves it
            var framed = ByteBuffer.allocate(protectedPacket.length + 2).putShort((short) protectedPacket.length)
                    .put(protectedPacket).position(2);
            captured.get().receive(framed, 0);
            var packet = got.get();
            assertNotNull(packet);
            assertEquals(0, packet.position());
            assertEquals(plain.length, packet.remaining());
            var copy = new byte[packet.remaining()];
            packet.get(0, copy);
            assertArrayEquals(plain, copy);
        } finally {
            link.close();
        }
    }

    @Test
    @DisplayName("refuses to send after close")
    void closed() {
        try (var pair = Pair.sdes(SrtpCryptoSuite.AEAD_AES_128_GCM, SrtpOptions.DEFAULT)) {
            pair.left().close();
            assertThrows(ClosedChannelException.class, () -> pair.left().sendRtp(ByteBuffer.wrap(rtp(1, 1, 1))));
        }
    }

    @Test
    @DisplayName("options default to a 1024-packet replay window and refuse one outside 64 to 32768")
    void replayWindowOptions() {
        assertEquals(1024, SrtpOptions.DEFAULT.replayWindow());
        assertEquals(64, SrtpOptions.DEFAULT.withReplayWindow(64).replayWindow());
        assertEquals(32768, SrtpOptions.DEFAULT.withReplayWindow(32768).withCryptex(true).replayWindow());
        assertThrows(IllegalArgumentException.class, () -> SrtpOptions.DEFAULT.withReplayWindow(63));
        assertThrows(IllegalArgumentException.class, () -> SrtpOptions.DEFAULT.withReplayWindow(32769));
    }
}
