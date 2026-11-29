package com.github.auties00.parley.transport;

import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceUdpMux;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the ICE gathering settings of [MediaTransport.Builder] reach the transport's agent: ICE-TCP, loopback
/// and address filters, a shared UDP port, and the announced address of a one-to-one NAT.
@DisplayName("MediaTransport ICE settings")
@Timeout(60)
class MediaTransportIceSettingsTest {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    // TEST-NET-1, never routed, so nothing answers checks sent to it
    private static final InetAddress ANNOUNCED = InetAddress.ofLiteral("192.0.2.7");

    private static List<IceCandidate> gathered(MediaTransport transport) throws InterruptedException {
        var agent = transport.iceAgent().orElseThrow();
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (agent.gatheringState() != IceGatheringState.COMPLETE) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("gathering did not complete");
            }
            Thread.sleep(10);
        }
        return agent.localCandidates();
    }

    @Test
    @DisplayName("gathers on a shared UDP port and announces its NAT address, with no ICE-TCP listener")
    void serverSettings() throws Exception {
        var stack = NetworkStack.system(Thread.ofVirtual().factory());
        try (var mux = IceUdpMux.open(stack, new InetSocketAddress(LOOPBACK, 0));
             var transport = MediaTransport.builder()
                     .tcpCandidates(false)
                     .loopbackCandidates(true)
                     .addressFilter(address -> address.address().isLoopbackAddress())
                     .udpMuxes(List.of(mux))
                     .announcedAddresses(Map.of(LOOPBACK, ANNOUNCED))
                     .maxCandidatePairs(4)
                     .build()) {
            var candidates = gathered(transport);
            assertTrue(candidates.stream().noneMatch(candidate -> candidate.protocol() == IceProtocol.TCP),
                    () -> "an ICE-TCP candidate was gathered: " + candidates);
            var port = mux.localAddress().getPort();
            assertTrue(candidates.stream().anyMatch(candidate -> candidate.type() == IceCandidateType.HOST
                    && candidate.address().equals(LOOPBACK.getHostAddress()) && candidate.port() == port),
                    () -> "no host candidate on the mux: " + candidates);
            assertTrue(candidates.stream().anyMatch(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE
                    && candidate.address().equals(ANNOUNCED.getHostAddress()) && candidate.port() == port),
                    () -> "no announced candidate: " + candidates);
            assertTrue(candidates.stream().allMatch(candidate -> candidate.port() == port),
                    () -> "a candidate does not use the mux: " + candidates);
        }
    }

    @Test
    @DisplayName("connects two transports of one host over loopback with the system stack")
    void loopbackConnects() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 6544);
        var atB = new LinkedBlockingQueue<byte[]>();
        try (var a = MediaTransport.builder().iceRole(IceRole.CONTROLLING).tcpCandidates(false)
                .loopbackCandidates(true).addressFilter(address -> address.address().isLoopbackAddress()).build();
             var b = MediaTransport.builder().iceRole(IceRole.CONTROLLED).tcpCandidates(false)
                     .loopbackCandidates(true).addressFilter(address -> address.address().isLoopbackAddress())
                     .remoteAddressFilter(address -> address.getAddress().isLoopbackAddress())
                     .rtpReceiver((packet, _) -> atB.add(SrtpTransportTest.bytes(packet))).build()) {
            var candidatesA = gathered(a);
            var candidatesB = gathered(b);
            assertTrue(candidatesA.stream().allMatch(candidate -> InetAddress.ofLiteral(candidate.address()).isLoopbackAddress()
                    && candidate.protocol() == IceProtocol.UDP), () -> "unexpected candidates: " + candidatesA);
            var agentA = a.iceAgent().orElseThrow();
            var agentB = b.iceAgent().orElseThrow();
            var failure = new AtomicReference<Throwable>();
            var other = Thread.ofVirtual().start(() -> {
                try {
                    b.establishSdes(agentA.localParameters(), candidatesA, keys.second(suite), keys.first(suite),
                            Duration.ofSeconds(20));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            a.establishSdes(agentB.localParameters(), candidatesB, keys.first(suite), keys.second(suite),
                    Duration.ofSeconds(20));
            other.join();
            assertNull(failure.get(), () -> "the controlled side failed: " + failure.get());
            var packet = SrtpTransportTest.rtp(0xC1L, 1, 160);
            a.sendRtp(ByteBuffer.wrap(packet));
            assertArrayEquals(packet, atB.poll(10, TimeUnit.SECONDS));
            assertEquals(1, b.statistics().rtp().orElseThrow().rtpPacketsReceived());
        }
    }
}
