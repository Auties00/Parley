package com.github.auties00.parley.transport;

import com.github.auties00.parley.ice.IceException;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// SDES keying over ICE, the mode a SIP or WebRTC gateway runs: two ICE-mode transports on the loopback interface
/// connect, carry RTP and RTCP both ways, and a transport whose peer never answers fails within its timeout and
/// closes.
@DisplayName("MediaTransport SDES over ICE")
@Timeout(60)
class MediaTransportSdesIceTest {
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

    private static byte[] bytes(ByteBuffer packet) {
        var copy = new byte[packet.remaining()];
        packet.duplicate().get(copy);
        return copy;
    }

    /// Waits until the transport's agent has gathered every candidate.
    private static void awaitGathered(MediaTransport transport) throws InterruptedException {
        var agent = transport.iceAgent().orElseThrow();
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (agent.gatheringState() != IceGatheringState.COMPLETE) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("gathering did not complete");
            }
            Thread.sleep(10);
        }
    }

    @Test
    @DisplayName("connects over ICE and carries RTP and RTCP both ways under SDES keys")
    void connectsAndCarriesMedia() throws Exception {
        var keys = SrtpTransportTest.Keys.of(SUITE, 13);
        var rtpAtA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var rtcpAtB = new LinkedBlockingQueue<byte[]>();
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        var eventsB = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var a = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLING)
                .eventListener(eventsA::add).rtpReceiver((packet, _) -> rtpAtA.add(bytes(packet))).build();
             var b = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLED)
                     .eventListener(eventsB::add).rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet)))
                     .rtcpReceiver((packet, _) -> rtcpAtB.add(bytes(packet))).build()) {
            awaitGathered(a);
            awaitGathered(b);
            var agentA = a.iceAgent().orElseThrow();
            var agentB = b.iceAgent().orElseThrow();
            var failure = new AtomicReference<Throwable>();
            var other = Thread.ofVirtual().start(() -> {
                try {
                    b.establishSdes(agentA.localParameters(), agentA.localCandidates(), keys.second(SUITE),
                            keys.first(SUITE), Duration.ofSeconds(20));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            a.establishSdes(agentB.localParameters(), agentB.localCandidates(), keys.first(SUITE), keys.second(SUITE),
                    Duration.ofSeconds(20));
            other.join();
            assertNull(failure.get(), () -> "the controlled side failed: " + failure.get());
            assertEquals(new MediaTransportProtection.Sdes(SUITE, true, true, true),
                    MediaTransportTest.next(eventsA, MediaTransportEvent.Established.class).protection());
            assertNotNull(MediaTransportTest.next(eventsB, MediaTransportEvent.Established.class));
            var toB = SrtpTransportTest.rtp(0xA1L, 1, 160);
            a.sendRtp(ByteBuffer.wrap(toB));
            assertArrayEquals(toB, rtpAtB.poll(10, TimeUnit.SECONDS));
            var toA = SrtpTransportTest.rtp(0xB2L, 1, 160);
            b.sendRtp(ByteBuffer.wrap(toA));
            assertArrayEquals(toA, rtpAtA.poll(10, TimeUnit.SECONDS));
            var report = SrtpTransportTest.senderReport(0xA1L);
            a.sendRtcp(ByteBuffer.wrap(report));
            assertArrayEquals(report, rtcpAtB.poll(10, TimeUnit.SECONDS));
            assertTrue(eventsA.stream().noneMatch(MediaTransportEvent.Failed.class::isInstance), eventsA.toString());
        }
    }

    @Test
    @DisplayName("checks the crypto lines before ICE, and closes the transport when ICE does not connect in time")
    void failsBeforeKeying() throws Exception {
        var keys = SrtpTransportTest.Keys.of(SUITE, 14);
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var transport = MediaTransport.builder().networkStack(new IceLoopbackStack()).eventListener(events::add)
                .build()) {
            var remote = new IceParameters("remoteufrag", "remotepassword0123456789", false);
            var started = System.nanoTime();
            assertThrows(IllegalArgumentException.class, () -> transport.establishSdes(remote, List.of(),
                    keys.first(SUITE), keys.first(SUITE), Duration.ofSeconds(5)), "an echoed crypto line");
            assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(1), "the lines were checked after ICE");
            var timedOut = assertThrows(IceException.class, () -> transport.establishSdes(remote, List.of(),
                    keys.first(SUITE), keys.second(SUITE), Duration.ofMillis(700)));
            assertTrue(timedOut.getMessage().contains("700 ms"), timedOut.getMessage());
            var again = assertThrows(IllegalStateException.class, () -> transport.establishSdes(remote, List.of(),
                    keys.first(SUITE), keys.second(SUITE), Duration.ofMillis(700)));
            assertTrue(again.getMessage().contains("closed"), again.getMessage());
            assertThrows(java.nio.channels.ClosedChannelException.class,
                    () -> transport.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 1, 10))));
            assertEquals(0, events.stream().filter(MediaTransportEvent.Failed.class::isInstance).count());
        }
    }
}
