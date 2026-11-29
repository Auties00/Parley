package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// DTLS-SRTP keying over ICE, the default mode of a WebRTC endpoint: two ICE-mode transports on the loopback
/// interface exchange their parameters, candidates and fingerprints, connect, agree on an SRTP profile through the
/// handshake over the selected pair, and carry RTP and RTCP both ways on it.
@DisplayName("MediaTransport DTLS-SRTP over ICE")
@Timeout(60)
class MediaTransportDtlsIceTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static byte[] bytes(ByteBuffer packet) {
        var copy = new byte[packet.remaining()];
        packet.duplicate().get(copy);
        return copy;
    }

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
    @DisplayName("connects over ICE, agrees on an SRTP profile with the DTLS handshake and carries RTP and RTCP both ways")
    void connectsAndCarriesMedia() throws Exception {
        var rtpAtA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var rtcpAtA = new LinkedBlockingQueue<byte[]>();
        var rtcpAtB = new LinkedBlockingQueue<byte[]>();
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        var eventsB = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var a = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLING)
                .eventListener(eventsA::add).rtpReceiver((packet, _) -> rtpAtA.add(bytes(packet)))
                .rtcpReceiver((packet, _) -> rtcpAtA.add(bytes(packet))).build();
             var b = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLED)
                     .eventListener(eventsB::add).rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet)))
                     .rtcpReceiver((packet, _) -> rtcpAtB.add(bytes(packet))).build()) {
            awaitGathered(a);
            awaitGathered(b);
            var agentA = a.iceAgent().orElseThrow();
            var agentB = b.iceAgent().orElseThrow();
            var serverResult = new AtomicReference<Object>();
            var server = Thread.ofVirtual().start(() -> {
                try {
                    serverResult.set(b.establishDtlsSrtp(agentA.localParameters(), agentA.localCandidates(),
                            DtlsRole.SERVER, a.fingerprints(), TIMEOUT));
                } catch (Throwable throwable) {
                    serverResult.set(throwable);
                }
            });
            var profile = a.establishDtlsSrtp(agentB.localParameters(), agentB.localCandidates(), DtlsRole.CLIENT,
                    b.fingerprints(), TIMEOUT);
            server.join(TIMEOUT.toMillis());
            assertInstanceOf(SrtpProfile.class, serverResult.get(), () -> "the server side failed: " + serverResult.get());
            assertEquals(profile, serverResult.get());
            assertEquals(SrtpProfile.AEAD_AES_128_GCM, profile);
            assertEquals(new MediaTransportProtection.DtlsSrtp(profile),
                    MediaTransportTest.next(eventsA, MediaTransportEvent.Established.class).protection());
            assertEquals(profile, MediaTransportTest.next(eventsB, MediaTransportEvent.Established.class).profile().orElseThrow());
            assertTrue(a.dtls().isPresent() && b.dtls().isPresent());
            assertTrue(agentA.selectedPair().isPresent() && agentB.selectedPair().isPresent());

            var toB = SrtpTransportTest.rtp(0xA1L, 1, 160);
            a.sendRtp(ByteBuffer.wrap(toB));
            assertArrayEquals(toB, rtpAtB.poll(10, TimeUnit.SECONDS));
            var toA = SrtpTransportTest.rtp(0xB2L, 1, 160);
            b.sendRtp(ByteBuffer.wrap(toA));
            assertArrayEquals(toA, rtpAtA.poll(10, TimeUnit.SECONDS));
            var reportToB = SrtpTransportTest.senderReport(0xA1L);
            a.sendRtcp(ByteBuffer.wrap(reportToB));
            assertArrayEquals(reportToB, rtcpAtB.poll(10, TimeUnit.SECONDS));
            var reportToA = SrtpTransportTest.senderReport(0xB2L);
            b.sendRtcp(ByteBuffer.wrap(reportToA));
            assertArrayEquals(reportToA, rtcpAtA.poll(10, TimeUnit.SECONDS));
            assertTrue(agentA.statistics().packetsSent() > 0 && agentB.statistics().packetsReceived() > 0,
                    "the media did not cross the selected ICE pair");
            assertTrue(eventsA.stream().noneMatch(MediaTransportEvent.Failed.class::isInstance), eventsA.toString());
            assertTrue(eventsB.stream().noneMatch(MediaTransportEvent.Failed.class::isInstance), eventsB.toString());
        }
    }
}
