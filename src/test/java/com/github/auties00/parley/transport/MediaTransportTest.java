package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.Arrays;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs [MediaTransport] in UDP mode over real loopback sockets: SDES with symmetric RTP, DTLS-SRTP without ICE,
/// failure reporting and misuse. ICE mode is covered by [MediaTransportDtlsIceTest] and [MediaTransportSdesIceTest].
@DisplayName("MediaTransport in UDP mode")
class MediaTransportTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);

    static MediaTransport.Builder builder(LinkedBlockingQueue<MediaTransportEvent> events) {
        return MediaTransport.builder().networkStack(new LoopbackNetworkStack()).eventListener(events::add);
    }

    static <T extends MediaTransportEvent> T next(LinkedBlockingQueue<MediaTransportEvent> events, Class<T> type)
            throws InterruptedException {
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (System.nanoTime() < deadline) {
            var event = events.poll(100, TimeUnit.MILLISECONDS);
            if (type.isInstance(event)) {
                return type.cast(event);
            }
        }
        throw new AssertionError("no " + type.getSimpleName() + " event");
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32",
            "AES_256_CM_HMAC_SHA1_80", "AES_256_CM_HMAC_SHA1_32", "AEAD_AES_128_GCM", "AEAD_AES_256_GCM"})
    @DisplayName("carries media with SDES keys and follows the peer's source address")
    void sdes(SrtpCryptoSuite suite) throws Exception {
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        var eventsB = new LinkedBlockingQueue<MediaTransportEvent>();
        var atA = new LinkedBlockingQueue<byte[]>();
        var atB = new LinkedBlockingQueue<byte[]>();
        try (var a = builder(eventsA).rtpReceiver((packet, _) -> atA.add(SrtpTransportTest.bytes(packet))).buildUdp(LOOPBACK);
             var b = builder(eventsB).rtpReceiver((packet, _) -> atB.add(SrtpTransportTest.bytes(packet))).buildUdp(LOOPBACK)) {
            var keys = SrtpTransportTest.Keys.of(suite, 9);
            var wrongPort = new InetSocketAddress(InetAddress.getLoopbackAddress(), 9);
            a.establishSdes(b.localAddress().orElseThrow(), keys.first(suite), keys.second(suite));
            b.establishSdes(wrongPort, keys.second(suite), keys.first(suite));
            var established = next(eventsA, MediaTransportEvent.Established.class);
            assertEquals(new MediaTransportProtection.Sdes(suite, true, true, true), established.protection());
            assertTrue(established.protection().isProtected());
            assertEquals(java.util.Optional.empty(), established.profile());
            var packet = SrtpTransportTest.rtp(1, 1, 100);
            a.sendRtp(ByteBuffer.wrap(packet));
            assertArrayEquals(packet, atB.poll(5, TimeUnit.SECONDS));
            assertEquals(a.localAddress(), b.remoteAddress(), "B latched onto A's address");
            var reply = SrtpTransportTest.rtp(2, 1, 50);
            b.sendRtp(ByteBuffer.wrap(reply));
            assertArrayEquals(reply, atA.poll(5, TimeUnit.SECONDS));
            assertTrue(b.statistics().lastMediaNanos().isPresent());
            assertEquals(1, b.statistics().rtp().orElseThrow().rtpPacketsReceived());
        }
    }

    @Test
    @DisplayName("fails at once when the peer closes the DTLS association in the datagram that completes the handshake")
    void closedDuringEstablishment() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var versions = java.util.Set.of(com.github.auties00.parley.dtls.DtlsVersion.DTLS_1_2);
        var transport = builder(events).dtlsVersions(versions).mediaTimeout(Duration.ofSeconds(60)).buildUdp(LOOPBACK);
        var certificate = com.github.auties00.parley.dtls.DtlsCertificate.generateEcdsa();
        try (var channel = java.nio.channels.DatagramChannel.open().bind(LOOPBACK)) {
            var remote = transport.localAddress().orElseThrow();
            // the peer's last flight (it starts with change_cipher_spec) is held back and sent with its close_notify
            // in one datagram, so the client completes its handshake and sees the association close before
            // establishDtlsSrtp returns
            var held = new AtomicReference<byte[]>();
            var receiver = new AtomicReference<com.github.auties00.parley.net.PacketReceiver>((_, _) -> {
            });
            var path = new com.github.auties00.parley.net.DatagramTransport() {
                @Override
                public void send(ByteBuffer datagram) throws IOException {
                    var bytes = SrtpTransportTest.bytes(datagram);
                    if (bytes[0] == 20) {
                        held.set(bytes);
                        return;
                    }
                    var pending = held.getAndSet(null);
                    if (pending != null && bytes[0] == 21) {
                        var joined = java.util.Arrays.copyOf(pending, pending.length + bytes.length);
                        System.arraycopy(bytes, 0, joined, pending.length, bytes.length);
                        bytes = joined;
                    }
                    channel.send(ByteBuffer.wrap(bytes), remote);
                }

                @Override
                public void setReceiver(com.github.auties00.parley.net.PacketReceiver next) {
                    receiver.set(next);
                }

                @Override
                public int maxDatagramSize() {
                    return 1200;
                }

                @Override
                public void close() {
                }
            };
            var peer = com.github.auties00.parley.dtls.DtlsTransport.over(path,
                    com.github.auties00.parley.dtls.DtlsConfig.of(certificate).withVersions(versions));
            var reader = Thread.ofVirtual().start(() -> {
                var buffer = ByteBuffer.allocate(2048);
                try {
                    while (true) {
                        buffer.clear();
                        channel.receive(buffer);
                        receiver.get().receive(buffer.flip(), System.nanoTime());
                    }
                } catch (IOException exception) {
                    // the channel closed
                }
            });
            var peerThread = Thread.ofVirtual().start(() -> {
                try {
                    peer.handshake(DtlsRole.SERVER, transport.fingerprints(), Duration.ofSeconds(10));
                    peer.close();
                } catch (Exception exception) {
                    throw new RuntimeException(exception);
                }
            });
            transport.establishDtlsSrtp((InetSocketAddress) channel.getLocalAddress(), DtlsRole.CLIENT,
                    certificate.fingerprints(), Duration.ofSeconds(10));
            peerThread.join(10_000);
            var failed = next(events, MediaTransportEvent.Failed.class);
            assertInstanceOf(MediaTransportFailure.DtlsClosedByPeer.class, failed.failure());
            channel.close();
            reader.join(5_000);
        } finally {
            transport.close();
        }
    }

    @Test
    @DisplayName("keys media with a DTLS-SRTP handshake to a fixed address and reports the peer's close")
    void dtlsSrtp() throws Exception {
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        var eventsB = new LinkedBlockingQueue<MediaTransportEvent>();
        var atB = new LinkedBlockingQueue<byte[]>();
        var a = builder(eventsA).buildUdp(LOOPBACK);
        var b = builder(eventsB).rtpReceiver((packet, _) -> atB.add(SrtpTransportTest.bytes(packet))).buildUdp(LOOPBACK);
        var serverResult = new AtomicReference<Object>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                serverResult.set(b.establishDtlsSrtp(a.localAddress().orElseThrow(), DtlsRole.SERVER,
                        a.fingerprints(), Duration.ofSeconds(10)));
            } catch (Throwable throwable) {
                serverResult.set(throwable);
            }
        });
        var profile = a.establishDtlsSrtp(b.localAddress().orElseThrow(), DtlsRole.CLIENT, b.fingerprints(),
                Duration.ofSeconds(10));
        thread.join(10_000);
        assertEquals(profile, serverResult.get());
        assertEquals(SrtpProfile.AEAD_AES_128_GCM, profile);
        var packet = SrtpTransportTest.rtp(3, 3, 120);
        a.sendRtp(ByteBuffer.wrap(packet));
        assertArrayEquals(packet, atB.poll(5, TimeUnit.SECONDS));
        assertTrue(a.statistics().dtls().isPresent());
        a.close();
        var failed = next(eventsB, MediaTransportEvent.Failed.class);
        assertInstanceOf(MediaTransportFailure.DtlsClosedByPeer.class, failed.failure());
        assertThrows(ClosedChannelException.class, () -> b.sendRtp(ByteBuffer.wrap(packet)));
    }

    @Test
    @DisplayName("survives 250 garbage datagrams from a third host and keeps its latched peer")
    void garbageNeverFails() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var atB = new LinkedBlockingQueue<byte[]>();
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 5);
        try (var a = builder(new LinkedBlockingQueue<>()).buildUdp(LOOPBACK);
             var b = builder(events).rtpReceiver((packet, _) -> atB.add(SrtpTransportTest.bytes(packet))).buildUdp(LOOPBACK);
             var attacker = java.nio.channels.DatagramChannel.open().bind(LOOPBACK)) {
            a.establishSdes(b.localAddress().orElseThrow(), keys.first(suite), keys.second(suite));
            b.establishSdes(a.localAddress().orElseThrow(), keys.second(suite), keys.first(suite));
            a.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 1, 40)));
            assertTrue(atB.poll(5, TimeUnit.SECONDS) != null);
            var random = FuzzInputs.random(250);
            for (var index = 0; index < 250; index++) {
                var garbage = SrtpTransportTest.rtp(1, 2 + index, 40);
                for (var offset = 12; offset < garbage.length; offset++) {
                    garbage[offset] = (byte) random.nextInt(256);
                }
                attacker.send(ByteBuffer.wrap(garbage), b.localAddress().orElseThrow());
            }
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (b.statistics().rtp().orElseThrow().authenticationFailures() < 250 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(250, b.statistics().rtp().orElseThrow().authenticationFailures());
            assertEquals(a.localAddress(), b.remoteAddress(), "garbage must not move the latched address");
            a.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 300, 40)));
            assertTrue(atB.poll(5, TimeUnit.SECONDS) != null);
            Thread.sleep(200);
            assertTrue(events.stream().noneMatch(MediaTransportEvent.Failed.class::isInstance), events.toString());
        }
    }

    /// {@return `line` with the session parameters `parameters` appended, or `line` itself when they are blank}
    private static SdesCrypto withParameters(SdesCrypto line, String parameters) {
        return parameters.isBlank() ? line : SdesCrypto.parse(line.value() + " " + parameters);
    }

    /// {@return every datagram the SRTP layer of `transport` has counted, delivered or dropped}
    private static long counted(MediaTransport transport) {
        var statistics = transport.rtp().orElseThrow().statistics();
        return statistics.rtpPacketsReceived() + statistics.rtcpPacketsReceived()
                + statistics.authenticationFailures() + statistics.replayedPackets() + statistics.malformedPackets()
                + statistics.unkeyedPackets();
    }

    @ParameterizedTest(name = "[{0}]")
    @ValueSource(strings = {"", "UNENCRYPTED_SRTP", "UNENCRYPTED_SRTCP", "UNAUTHENTICATED_SRTP",
            "UNENCRYPTED_SRTP UNENCRYPTED_SRTCP", "UNENCRYPTED_SRTP UNAUTHENTICATED_SRTP",
            "UNENCRYPTED_SRTCP UNAUTHENTICATED_SRTP", "UNENCRYPTED_SRTP UNENCRYPTED_SRTCP UNAUTHENTICATED_SRTP"})
    @DisplayName("reports what the SDES session parameters left on, and RTP unprotected when they turn off both")
    void sdesProtectionFollowsSessionParameters(String parameters) throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 4568);
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var a = builder(events).buildUdp(LOOPBACK);
             var sniffer = new java.net.DatagramSocket(LOOPBACK)) {
            sniffer.setSoTimeout(5_000);
            a.establishSdes((InetSocketAddress) sniffer.getLocalSocketAddress(), withParameters(keys.first(suite), parameters),
                    withParameters(keys.second(suite), parameters));
            var protection = next(events, MediaTransportEvent.Established.class).protection();
            var rtpEncrypted = !parameters.contains("UNENCRYPTED_SRTP");
            var rtpAuthenticated = !parameters.contains("UNAUTHENTICATED_SRTP");
            assertEquals(new MediaTransportProtection.Sdes(suite, rtpEncrypted, rtpAuthenticated,
                    !parameters.contains("UNENCRYPTED_SRTCP")), protection);
            var packet = SrtpTransportTest.rtp(7, 1, 16);
            a.sendRtp(ByteBuffer.wrap(packet));
            var wire = new java.net.DatagramPacket(new byte[2048], 2048);
            sniffer.receive(wire);
            var sent = Arrays.copyOf(wire.getData(), wire.getLength());
            var readable = Arrays.equals(packet, 0, packet.length, sent, 0, Math.min(packet.length, sent.length))
                    && sent.length == packet.length;
            // isProtected() is false exactly when anyone on the path reads and alters the RTP packet unnoticed
            assertEquals(readable, !protection.isProtected(), () -> parameters + ": " + sent.length + " bytes on the wire");
            assertEquals(rtpEncrypted || rtpAuthenticated, protection.isProtected());
        }
    }

    @ParameterizedTest(name = "[{0}]")
    @ValueSource(strings = {"", "UNENCRYPTED_SRTP", "UNENCRYPTED_SRTCP", "UNAUTHENTICATED_SRTP",
            "UNENCRYPTED_SRTP UNENCRYPTED_SRTCP", "UNENCRYPTED_SRTP UNAUTHENTICATED_SRTP",
            "UNENCRYPTED_SRTCP UNAUTHENTICATED_SRTP", "UNENCRYPTED_SRTP UNENCRYPTED_SRTCP UNAUTHENTICATED_SRTP"})
    @DisplayName("keeps its latched peer and defers no media timeout after 200 forged datagrams from a third host")
    void forgedDatagramsNeverMoveTheLatch(String parameters) throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 3711);
        var atA = new LinkedBlockingQueue<byte[]>();
        try (var a = builder(new LinkedBlockingQueue<>()).rtpReceiver((packet, _) -> atA.add(SrtpTransportTest.bytes(packet))).buildUdp(LOOPBACK);
             var b = builder(new LinkedBlockingQueue<>()).buildUdp(LOOPBACK);
             var attacker = java.nio.channels.DatagramChannel.open().bind(LOOPBACK)) {
            a.establishSdes(b.localAddress().orElseThrow(), withParameters(keys.first(suite), parameters),
                    withParameters(keys.second(suite), parameters));
            b.establishSdes(a.localAddress().orElseThrow(), withParameters(keys.second(suite), parameters),
                    withParameters(keys.first(suite), parameters));
            var random = FuzzInputs.random(parameters.hashCode());
            var forged = 200;
            for (var index = 0; index < forged; index++) {
                var datagram = new byte[12 + random.nextInt(189)];
                random.nextBytes(datagram);
                // version 2, so every datagram reaches the SRTP layer as RTP or, by its second byte, RTCP
                datagram[0] = (byte) (0x80 | (datagram[0] & 0x3F));
                attacker.send(ByteBuffer.wrap(datagram), b.localAddress().orElseThrow());
            }
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (counted(b) < forged && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(forged, counted(b));
            assertEquals(a.localAddress(), b.remoteAddress(), "a forged datagram moved the latched address");
            assertTrue(b.statistics().lastMediaNanos().isEmpty(), "a forged datagram deferred the media timeout");
            var reply = SrtpTransportTest.rtp(2, 1, 50);
            b.sendRtp(ByteBuffer.wrap(reply));
            assertArrayEquals(reply, atA.poll(5, TimeUnit.SECONDS));
            b.sendRtcp(ByteBuffer.wrap(SrtpTransportTest.senderReport(2)));
            attacker.configureBlocking(false);
            Thread.sleep(200);
            assertNull(attacker.receive(ByteBuffer.allocate(2048)), "the attacker received this side's media");
        }
    }

    // the AEAD suites refuse UNAUTHENTICATED_SRTP
    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32",
            "AES_256_CM_HMAC_SHA1_80", "AES_256_CM_HMAC_SHA1_32"})
    @DisplayName("follows a relocated peer by its SRTCP, never by its RTP, under UNAUTHENTICATED_SRTP")
    void unauthenticatedSrtpLatchesOnSrtcp(SrtpCryptoSuite suite) throws Exception {
        var keys = SrtpTransportTest.Keys.of(suite, 4568);
        var atA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var rtcpAtB = new LinkedBlockingQueue<byte[]>();
        try (var a = builder(new LinkedBlockingQueue<>()).rtpReceiver((packet, _) -> atA.add(SrtpTransportTest.bytes(packet))).buildUdp(LOOPBACK);
             var b = builder(new LinkedBlockingQueue<>())
                     .rtpReceiver((packet, _) -> rtpAtB.add(SrtpTransportTest.bytes(packet)))
                     .rtcpReceiver((packet, _) -> rtcpAtB.add(SrtpTransportTest.bytes(packet)))
                     .buildUdp(LOOPBACK)) {
            var wrongPort = new InetSocketAddress(InetAddress.getLoopbackAddress(), 9);
            a.establishSdes(b.localAddress().orElseThrow(), withParameters(keys.first(suite), "UNAUTHENTICATED_SRTP"),
                    withParameters(keys.second(suite), "UNAUTHENTICATED_SRTP"));
            b.establishSdes(wrongPort, withParameters(keys.second(suite), "UNAUTHENTICATED_SRTP"),
                    withParameters(keys.first(suite), "UNAUTHENTICATED_SRTP"));
            var packet = SrtpTransportTest.rtp(1, 1, 100);
            a.sendRtp(ByteBuffer.wrap(packet));
            assertArrayEquals(packet, rtpAtB.poll(5, TimeUnit.SECONDS));
            assertEquals(java.util.Optional.of(wrongPort), b.remoteAddress(), "RTP without a tag moved the address");
            assertTrue(b.statistics().lastMediaNanos().isEmpty(), "RTP without a tag deferred the media timeout");
            var report = SrtpTransportTest.senderReport(1);
            a.sendRtcp(ByteBuffer.wrap(report));
            assertArrayEquals(report, rtcpAtB.poll(5, TimeUnit.SECONDS));
            assertEquals(a.localAddress(), b.remoteAddress(), "B latched onto A's address by its SRTCP");
            assertTrue(b.statistics().lastMediaNanos().isPresent());
            var reply = SrtpTransportTest.rtp(2, 1, 50);
            b.sendRtp(ByteBuffer.wrap(reply));
            assertArrayEquals(reply, atA.poll(5, TimeUnit.SECONDS));
        }
    }

    @ParameterizedTest
    @EnumSource(SrtpProfile.class)
    @DisplayName("RTP alone, without RTCP, defers the media timeout of a DTLS-SRTP transport")
    void rtpAloneDefersMediaTimeout(SrtpProfile profile) throws Exception {
        var eventsB = new LinkedBlockingQueue<MediaTransportEvent>();
        var timeout = Duration.ofSeconds(1);
        var received = new java.util.concurrent.atomic.AtomicInteger();
        try (var a = builder(new LinkedBlockingQueue<>()).srtpProfiles(List.of(profile))
                .mediaTimeout(Duration.ofSeconds(60)).buildUdp(LOOPBACK);
             var b = builder(eventsB).srtpProfiles(List.of(profile)).mediaTimeout(timeout)
                     .rtpReceiver((_, _) -> received.incrementAndGet()).buildUdp(LOOPBACK)) {
            var server = Thread.ofVirtual().start(() -> {
                try {
                    b.establishDtlsSrtp(a.localAddress().orElseThrow(), DtlsRole.SERVER, a.fingerprints(),
                            Duration.ofSeconds(10));
                } catch (Exception exception) {
                    throw new RuntimeException(exception);
                }
            });
            assertEquals(profile, a.establishDtlsSrtp(b.localAddress().orElseThrow(), DtlsRole.CLIENT,
                    b.fingerprints(), Duration.ofSeconds(10)));
            server.join(10_000);
            var end = System.nanoTime() + timeout.multipliedBy(3).toNanos();
            for (var sequence = 0; System.nanoTime() < end; sequence++) {
                a.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, sequence, 20)));
                Thread.sleep(20);
            }
            assertTrue(eventsB.stream().noneMatch(MediaTransportEvent.Failed.class::isInstance), eventsB.toString());
            assertTrue(received.get() > 0);
            assertTrue(b.statistics().lastMediaNanos().isPresent());
            assertEquals(0, b.statistics().rtp().orElseThrow().rtcpPacketsReceived());
        }
    }

    @Test
    @DisplayName("an RtpSession built over rtp() keeps the media timeout fed while media flows")
    void rtpSessionKeepsTransportAlive() throws Exception {
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        var eventsB = new LinkedBlockingQueue<MediaTransportEvent>();
        // The timeout runs from establishment, before the sessions exist; 1.5 s covers building them on a loaded host
        var timeout = Duration.ofMillis(1500);
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 11);
        try (var a = builder(eventsA).mediaTimeout(timeout).buildUdp(LOOPBACK);
             var b = builder(eventsB).mediaTimeout(timeout).buildUdp(LOOPBACK)) {
            a.establishSdes(b.localAddress().orElseThrow(), keys.first(suite), keys.second(suite));
            b.establishSdes(a.localAddress().orElseThrow(), keys.second(suite), keys.first(suite));
            var received = new java.util.concurrent.atomic.AtomicInteger();
            try (var sessionA = com.github.auties00.parley.rtp.session.RtpSession.builder(a.rtp().orElseThrow())
                    .cname("a").build();
                 var sessionB = com.github.auties00.parley.rtp.session.RtpSession.builder(b.rtp().orElseThrow())
                         .cname("b").unsignaledStreamListener(_ -> received.incrementAndGet()).build()) {
                var stream = sessionA.createSendStream(com.github.auties00.parley.rtp.session.SendStreamConfig
                        .builder("0", 0x1234, 111, 48_000).build());
                var reverse = sessionB.createSendStream(com.github.auties00.parley.rtp.session.SendStreamConfig
                        .builder("0", 0x5678, 111, 48_000).build());
                var payload = List.of(com.github.auties00.parley.payload.PacketizedPayload.of(
                        ByteBuffer.wrap(new byte[]{1, 2, 3}), false));
                var end = System.nanoTime() + timeout.multipliedBy(3).toNanos();
                for (var timestamp = 0L; System.nanoTime() < end; timestamp += 960) {
                    stream.send(payload, timestamp, com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO);
                    reverse.send(payload, timestamp, com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO);
                    Thread.sleep(20);
                }
                for (var events : List.of(eventsA, eventsB)) {
                    for (var event : events) {
                        assertTrue(!(event instanceof MediaTransportEvent.Failed), "the transport failed: " + event);
                    }
                }
                assertTrue(a.statistics().lastMediaNanos().isPresent());
                assertTrue(b.statistics().lastMediaNanos().isPresent());
                b.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(7, 1, 10)));
            }
        }
    }

    @Test
    @DisplayName("fails with MediaTimeout when nothing authenticates for the media timeout")
    void mediaTimeout() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
        var keys = SrtpTransportTest.Keys.of(suite, 1);
        var other = SrtpTransportTest.Keys.of(suite, 2);
        try (var sender = builder(new LinkedBlockingQueue<>()).buildUdp(LOOPBACK);
             var receiver = builder(events).mediaTimeout(Duration.ofMillis(400)).buildUdp(LOOPBACK)) {
            sender.establishSdes(receiver.localAddress().orElseThrow(), keys.first(suite), keys.second(suite));
            receiver.establishSdes(sender.localAddress().orElseThrow(), other.second(suite), other.first(suite));
            for (var sequence = 0; sequence < 10; sequence++) {
                sender.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, sequence, 10)));
            }
            var failed = next(events, MediaTransportEvent.Failed.class);
            var failure = assertInstanceOf(MediaTransportFailure.MediaTimeout.class, failed.failure());
            assertTrue(failure.silence().compareTo(Duration.ofMillis(400)) >= 0);
            assertEquals(10, failure.authenticationFailures());
            assertTrue(failure.message().contains("SRTP"));
            assertThrows(IllegalArgumentException.class, () -> MediaTransport.builder().mediaTimeout(Duration.ZERO));
        }
    }

    @Test
    @DisplayName("fails with MediaTimeout on time while the event listener blocks")
    void mediaTimeoutWithBlockedListener() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var release = new java.util.concurrent.CountDownLatch(1);
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 3);
        var peer = new InetSocketAddress(InetAddress.getLoopbackAddress(), 9);
        try (var transport = MediaTransport.builder()
                .networkStack(new LoopbackNetworkStack())
                .mediaTimeout(Duration.ofMillis(300))
                .eventListener(event -> {
                    events.add(event);
                    if (event instanceof MediaTransportEvent.Established) {
                        try {
                            release.await();
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                    }
                })
                .buildUdp(LOOPBACK)) {
            transport.establishSdes(peer, keys.first(suite), keys.second(suite));
            next(events, MediaTransportEvent.Established.class);
            // The listener is now blocked on the Established event: the timeout must still close the transport
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            var closed = false;
            while (!closed && System.nanoTime() < deadline) {
                try {
                    transport.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 0, 10)));
                    Thread.sleep(50);
                } catch (ClosedChannelException exception) {
                    closed = true;
                } catch (java.io.IOException exception) {
                    Thread.sleep(50);
                }
            }
            assertTrue(closed, "the media timeout closed the transport while the listener blocked");
            release.countDown();
            var failed = next(events, MediaTransportEvent.Failed.class);
            assertInstanceOf(MediaTransportFailure.MediaTimeout.class, failed.failure());
        } finally {
            release.countDown();
        }
    }

    /// {@return a UDP-mode transport on an ephemeral loopback port, retried for up to 10 s while Windows reports no
    /// buffer space}
    ///
    /// The race test below binds hundreds of sockets in a row, beside a full suite and other processes, and Windows
    /// then refuses a bind for a while with `WSAENOBUFS`: the race is about the close, not about the bind.
    private static MediaTransport bindRetrying(MediaTransport.Builder builder) throws IOException, InterruptedException {
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (true) {
            try {
                return builder.buildUdp(LOOPBACK);
            } catch (java.net.SocketException exception) {
                if (!String.valueOf(exception.getMessage()).contains("No buffer space")
                        || System.nanoTime() > deadline) {
                    throw exception;
                }
                Thread.sleep(50);
            }
        }
    }

    @Test
    @DisplayName("closes the SRTP layer an establishment creates while close() runs")
    void closeRacingEstablish() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 1);
        var nowhere = new InetSocketAddress(InetAddress.getLoopbackAddress(), 9);
        for (var round = 0; round < 600; round++) {
            var transport = bindRetrying(builder(new LinkedBlockingQueue<>()));
            var start = new CountDownLatch(1);
            var establisher = Thread.ofPlatform().start(() -> {
                try {
                    start.await();
                    transport.establishSdes(nowhere, keys.first(suite), keys.second(suite));
                } catch (IllegalStateException | InterruptedException exception) {
                    // closed first
                }
            });
            start.countDown();
            // land close() at a different point of the establishment each round
            var spinUntil = System.nanoTime() + (round % 60) * 10_000L;
            while (System.nanoTime() < spinUntil) {
                Thread.onSpinWait();
            }
            transport.close();
            establisher.join(Duration.ofSeconds(5));
            assertTrue(transport.layersClosed(), "a layer created during close() was left open in round " + round);
        }
    }

    @Test
    @DisplayName("refuses an establishment of the other mode, a second establishment and sends before one")
    void misuse() throws Exception {
        try (var transport = builder(new LinkedBlockingQueue<>()).buildUdp(LOOPBACK)) {
            assertThrows(ClosedChannelException.class, () -> transport.sendRtp(ByteBuffer.wrap(new byte[12])));
            assertThrows(IllegalStateException.class, () -> transport.establishDtlsSrtp(
                    new IceParameters("ufrag", "password", false), List.of(), DtlsRole.CLIENT,
                    transport.fingerprints(), Duration.ofSeconds(1)));
            var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
            var keys = SrtpTransportTest.Keys.of(suite, 1);
            var nowhere = new InetSocketAddress(InetAddress.getLoopbackAddress(), 9);
            assertThrows(IllegalArgumentException.class, () -> transport.establishSdes(nowhere, keys.first(suite),
                    keys.second(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80)));
            transport.establishSdes(nowhere, keys.first(suite), keys.second(suite));
            assertThrows(IllegalStateException.class, () -> transport.establishSdes(nowhere, keys.first(suite),
                    keys.second(suite)));
            assertTrue(transport.iceAgent().isEmpty());
            assertTrue(transport.dtls().isEmpty());
        }
    }

    @Test
    @DisplayName("rejects missing fingerprints at once in UDP mode and leaves the transport usable")
    void fingerprintsCheckedFirstUdp() throws Exception {
        try (var transport = builder(new LinkedBlockingQueue<>()).buildUdp(LOOPBACK)) {
            var nowhere = new InetSocketAddress(InetAddress.getLoopbackAddress(), 9);
            assertThrows(NullPointerException.class, () -> transport.establishDtlsSrtp(nowhere, DtlsRole.CLIENT, null,
                    Duration.ofSeconds(5)));
            var started = System.nanoTime();
            assertThrows(IllegalArgumentException.class, () -> transport.establishDtlsSrtp(nowhere, DtlsRole.CLIENT,
                    List.of(), Duration.ofSeconds(5)));
            assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(1));
            assertTrue(transport.dtls().isEmpty());
            var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
            var keys = SrtpTransportTest.Keys.of(suite, 1);
            transport.establishSdes(nowhere, keys.first(suite), keys.second(suite));
            assertTrue(transport.rtp().isPresent());
        }
    }

    @Test
    @DisplayName("rejects empty fingerprints in ICE mode before waiting for ICE, and closes the transport when ICE times out")
    void fingerprintsCheckedFirstIce() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var transport = MediaTransport.builder().eventListener(events::add).build()) {
            var remote = new IceParameters("remoteufrag", "remotepassword0123456789", false);
            var started = System.nanoTime();
            var rejected = assertThrows(IllegalArgumentException.class, () -> transport.establishDtlsSrtp(remote,
                    List.of(), DtlsRole.CLIENT, List.of(), Duration.ofSeconds(5)));
            assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(1), rejected.toString());
            assertTrue(transport.dtls().isEmpty());
            var timedOut = assertThrows(com.github.auties00.parley.ice.IceException.class, () -> transport.establishDtlsSrtp(
                    remote, List.of(), DtlsRole.CLIENT, transport.fingerprints(), Duration.ofMillis(700)));
            assertTrue(timedOut.getMessage().contains("700 ms"), timedOut.getMessage());
            var again = assertThrows(IllegalStateException.class, () -> transport.establishDtlsSrtp(remote, List.of(),
                    DtlsRole.CLIENT, transport.fingerprints(), Duration.ofMillis(700)));
            assertTrue(again.getMessage().contains("closed"), again.getMessage());
            assertTrue(events.stream().noneMatch(MediaTransportEvent.Failed.class::isInstance));
        }
    }

    @Test
    @DisplayName("closes quietly, with no failure event")
    void closeQuietly() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var transport = builder(events).buildUdp(LOOPBACK);
        transport.close();
        transport.close();
        assertNull(events.poll(300, TimeUnit.MILLISECONDS));
    }

    /// A stack whose endpoints fail their first receive while still open, as a JDK endpoint does when it cannot
    /// rebind after an interrupt, and record whether they were closed.
    static final class FailingReceiveStack extends LoopbackNetworkStack {
        final CountDownLatch closed = new CountDownLatch(1);
        final CountDownLatch failing = new CountDownLatch(1);
        final CountDownLatch failed = new CountDownLatch(1);

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local)
                throws IOException {
            var real = new LoopbackNetworkStack().bindUdp(local);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return real.localAddress();
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                    real.send(datagram, remote);
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    try {
                        failing.await();
                    } catch (InterruptedException exception) {
                        throw new InterruptedIOException();
                    }
                    if (closed.getCount() == 0) {
                        throw new ClosedChannelException();
                    }
                    failed.countDown();
                    throw new IOException("cannot rebind");
                }

                @Override
                public void close() {
                    closed.countDown();
                    real.close();
                }
            };
        }
    }

    @Test
    @DisplayName("closes the socket and reports a failure when the path stops reading before establishment")
    void pathFailureBeforeEstablishment() throws Exception {
        var stack = new FailingReceiveStack();
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var transport = MediaTransport.builder().networkStack(stack).eventListener(events::add).buildUdp(LOOPBACK);
        try {
            stack.failing.countDown();
            var failed = next(events, MediaTransportEvent.Failed.class);
            var pathFailed = assertInstanceOf(MediaTransportFailure.PathFailed.class, failed.failure());
            assertEquals("cannot rebind", pathFailed.cause().getMessage(), "the socket's own failure is the cause");
            assertFalse(pathFailed.message().contains("cannot rebind"), "the message copies the socket's text");
            assertFalse(pathFailed.toString().contains("cannot rebind"), "the string form copies the socket's text");
            assertFalse(failed.toString().contains("cannot rebind"), "the event's string form copies the socket's text");
            assertTrue(stack.closed.await(5, TimeUnit.SECONDS), "the endpoint stayed open after the read failure");
            assertThrows(IllegalStateException.class, () -> transport.establishSdes(LOOPBACK,
                    SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80),
                    SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80)));
        } finally {
            transport.close();
        }
    }

    @Test
    @DisplayName("closes the socket of a path whose reader failed when the transport closes")
    void pathFailureThenClose() throws Exception {
        var stack = new FailingReceiveStack();
        var transport = MediaTransport.builder().networkStack(stack).buildUdp(LOOPBACK);
        stack.failing.countDown();
        assertTrue(stack.failed.await(5, TimeUnit.SECONDS));
        // let the reader take the failure before the transport closes
        Thread.sleep(200);
        transport.close();
        assertTrue(stack.closed.await(5, TimeUnit.SECONDS), "the endpoint leaked");
    }
}
