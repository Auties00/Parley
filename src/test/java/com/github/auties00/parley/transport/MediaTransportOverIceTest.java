package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceEvent;
import com.github.auties00.parley.ice.IceException;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A [MediaTransport] built over an ICE transport the application set up: a [MemoryIceTransport] of the test's
/// own, whose connectivity the test drives, and an [IceAgent] configured outside the media transport. Covers the
/// establishments without remote parameters, the wait for the given transport, and the failures it reports.
@DisplayName("MediaTransport over a given ICE transport")
@Timeout(60)
class MediaTransportOverIceTest {
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

    private static byte[] bytes(ByteBuffer packet) {
        var copy = new byte[packet.remaining()];
        packet.duplicate().get(copy);
        return copy;
    }

    @Test
    @DisplayName("waits for a custom transport to connect, runs DTLS-SRTP over it and carries RTP both ways")
    void dtlsSrtp() throws Exception {
        var paths = MemoryIceTransport.linked();
        var rtpAtA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var a = MediaTransport.builder().eventListener(eventsA::add)
                .rtpReceiver((packet, _) -> rtpAtA.add(bytes(packet))).buildOver(paths[0]);
             var b = MediaTransport.builder().rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet)))
                     .buildOver(paths[1])) {
            assertSame(paths[0], a.iceTransport().orElseThrow());
            assertTrue(a.iceAgent().isEmpty());
            var server = new AtomicReference<SrtpProfile>();
            var failure = new AtomicReference<Throwable>();
            var other = Thread.ofVirtual().start(() -> {
                try {
                    server.set(b.establishDtlsSrtp(DtlsRole.SERVER, a.fingerprints(), Duration.ofSeconds(20)));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            // the paths connect while both sides already wait
            Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(200);
                } catch (InterruptedException exception) {
                    return;
                }
                paths[0].connect();
                paths[1].connect();
            });
            var client = a.establishDtlsSrtp(DtlsRole.CLIENT, b.fingerprints(), Duration.ofSeconds(20));
            other.join();
            assertNull(failure.get(), () -> "the server side failed: " + failure.get());
            assertEquals(client, server.get());
            var toB = SrtpTransportTest.rtp(0xA1L, 1, 160);
            a.sendRtp(ByteBuffer.wrap(toB));
            assertArrayEquals(toB, rtpAtB.poll(10, TimeUnit.SECONDS));
            var toA = SrtpTransportTest.rtp(0xB2L, 1, 160);
            b.sendRtp(ByteBuffer.wrap(toA));
            assertArrayEquals(toA, rtpAtA.poll(10, TimeUnit.SECONDS));
            assertInstanceOf(MediaTransportProtection.DtlsSrtp.class,
                    MediaTransportTest.next(eventsA, MediaTransportEvent.Established.class).protection());
            assertTrue(eventsA.stream().noneMatch(MediaTransportEvent.Failed.class::isInstance));
            assertTrue(paths[0].statistics().packetsSent() > 0);
        }
        // closing b sends close_notify, so a may fail and close its path on the delivery thread while the
        // try-with-resources closes it
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!(paths[0].isClosed() && paths[1].isClosed()) && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertTrue(paths[0].isClosed() && paths[1].isClosed(), "a media transport closes the path it was built over");
    }

    @Test
    @DisplayName("keys SDES over a custom transport and fails once the transport reports failed")
    void sdesThenFailure() throws Exception {
        var keys = SrtpTransportTest.Keys.of(SUITE, 21);
        var paths = MemoryIceTransport.linked();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var a = MediaTransport.builder().eventListener(eventsA::add).buildOver(paths[0]);
             var b = MediaTransport.builder().rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet)))
                     .buildOver(paths[1])) {
            paths[0].connect();
            paths[1].connect();
            a.establishSdes(keys.first(SUITE), keys.second(SUITE), Duration.ofSeconds(5));
            b.establishSdes(keys.second(SUITE), keys.first(SUITE), Duration.ofSeconds(5));
            var toB = SrtpTransportTest.rtp(0xA1L, 7, 80);
            a.sendRtp(ByteBuffer.wrap(toB));
            assertArrayEquals(toB, rtpAtB.poll(10, TimeUnit.SECONDS));
            paths[0].fail();
            var failed = MediaTransportTest.next(eventsA, MediaTransportEvent.Failed.class);
            assertInstanceOf(MediaTransportFailure.ConsentExpired.class, failed.failure());
            assertThrows(java.nio.channels.ClosedChannelException.class,
                    () -> a.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(0xA1L, 8, 80))));
            assertTrue(paths[0].isClosed());
        }
    }

    @Test
    @DisplayName("fails when the custom transport is closed by someone else after establishment")
    void closedUnderneath() throws Exception {
        var paths = MemoryIceTransport.linked();
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var a = MediaTransport.builder().eventListener(events::add).buildOver(paths[0])) {
            paths[0].connect();
            a.establishPlain(Duration.ofSeconds(5));
            paths[0].close();
            var failed = MediaTransportTest.next(events, MediaTransportEvent.Failed.class);
            assertInstanceOf(MediaTransportFailure.PathFailed.class, failed.failure());
        }
    }

    @Test
    @DisplayName("times out on a transport that never connects, and fails at once on one that fails first")
    void neverConnects() throws Exception {
        var path = MemoryIceTransport.alone();
        try (var transport = MediaTransport.builder().buildOver(path)) {
            var started = System.nanoTime();
            var timedOut = assertThrows(IceException.class, () -> transport.establishPlain(Duration.ofMillis(300)));
            assertTrue(timedOut.getMessage().contains("300 ms"), timedOut.getMessage());
            assertTrue(System.nanoTime() - started >= TimeUnit.MILLISECONDS.toNanos(300));
            assertTrue(path.isClosed(), "a failed establishment closes the transport and its path");
            assertThrows(IllegalStateException.class, () -> transport.establishPlain(Duration.ofSeconds(1)));
        }
        var failing = MemoryIceTransport.alone();
        try (var transport = MediaTransport.builder().buildOver(failing)) {
            Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(100);
                } catch (InterruptedException exception) {
                    return;
                }
                failing.fail();
            });
            var started = System.nanoTime();
            assertThrows(IceException.class, () -> transport.establishPlain(Duration.ofSeconds(30)));
            assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(10), "the failure ends the wait");
        }
    }

    @Test
    @DisplayName("refuses the establishments of the other modes, and a closed transport to build over")
    void modes() throws Exception {
        var keys = SrtpTransportTest.Keys.of(SUITE, 22);
        try (var over = MediaTransport.builder().buildOver(MemoryIceTransport.alone())) {
            var remote = new IceParameters("remoteufrag", "remotepassword0123456789", false);
            assertThrows(IllegalStateException.class, () -> over.establishPlain(remote, List.of(), Duration.ofSeconds(1)));
            assertThrows(IllegalStateException.class, () -> over.establishPlain(
                    new InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 4000)));
            assertThrows(IllegalArgumentException.class, () -> over.establishDtlsSrtp(DtlsRole.CLIENT, List.of(),
                    Duration.ofSeconds(1)));
            assertThrows(IllegalArgumentException.class, () -> over.establishSdes(keys.first(SUITE),
                    keys.first(SUITE), Duration.ofSeconds(1)), "an echoed crypto line, checked before claiming");
        }
        try (var ice = MediaTransport.builder().networkStack(new IceLoopbackStack()).build()) {
            assertThrows(IllegalStateException.class, () -> ice.establishPlain(Duration.ofSeconds(1)));
            assertSame(ice.iceAgent().orElseThrow(), ice.iceTransport().orElseThrow());
        }
        var closed = MemoryIceTransport.alone();
        closed.close();
        assertThrows(IllegalStateException.class, () -> MediaTransport.builder().buildOver(closed));
    }

    @Test
    @DisplayName("runs over IceAgents the application configured and connected itself")
    void overAgents() throws Exception {
        var keys = SrtpTransportTest.Keys.of(SUITE, 23);
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var first = IceAgent.builder().networkStack(new IceLoopbackStack()).role(IceRole.CONTROLLING).build();
        var second = IceAgent.builder().networkStack(new IceLoopbackStack()).role(IceRole.CONTROLLED).build();
        try (var a = MediaTransport.builder().buildOver(first);
             var b = MediaTransport.builder().rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet))).buildOver(second)) {
            assertSame(first, a.iceAgent().orElseThrow());
            first.gather();
            second.gather();
            assertTrue(first.awaitGatheringComplete(Duration.ofSeconds(10)));
            assertTrue(second.awaitGatheringComplete(Duration.ofSeconds(10)));
            first.setRemoteParameters(second.localParameters());
            second.setRemoteParameters(first.localParameters());
            second.localCandidates().forEach(first::addRemoteCandidate);
            first.localCandidates().forEach(second::addRemoteCandidate);
            var failure = new AtomicReference<Throwable>();
            var other = Thread.ofVirtual().start(() -> {
                try {
                    b.establishSdes(keys.second(SUITE), keys.first(SUITE), Duration.ofSeconds(20));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            a.establishSdes(keys.first(SUITE), keys.second(SUITE), Duration.ofSeconds(20));
            other.join();
            assertNull(failure.get());
            var toB = SrtpTransportTest.rtp(0xC3L, 1, 160);
            a.sendRtp(ByteBuffer.wrap(toB));
            assertArrayEquals(toB, rtpAtB.poll(10, TimeUnit.SECONDS));
            assertEquals(IceGatheringState.COMPLETE, first.gatheringState());
        }
        assertEquals(IceTransportState.CLOSED, first.state());
        assertEquals(IceTransportState.CLOSED, second.state());
        assertThrows(IllegalStateException.class, () -> first.addEventListener(_ -> {
        }));
    }

    @Test
    @DisplayName("forwards the custom transport's events to the media transport's listener")
    void events() throws Exception {
        var path = MemoryIceTransport.alone();
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var transport = MediaTransport.builder().eventListener(events::add).buildOver(path)) {
            path.connect();
            var ice = MediaTransportTest.next(events, MediaTransportEvent.Ice.class);
            assertInstanceOf(IceEvent.StateChanged.class, ice.event());
            assertEquals(IceTransportState.CONNECTED, ((IceEvent.StateChanged) ice.event()).state());
            assertTrue(transport.iceTransport().isPresent());
        }
    }
}
