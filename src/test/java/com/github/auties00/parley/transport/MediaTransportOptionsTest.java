package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.ice.HostCandidatePolicy;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The ICE, DTLS and SRTP options of [MediaTransport.Builder] reach the layers they configure: each case builds two
/// ICE-mode transports on the loopback interface with one option set and checks its effect on the wire or on the
/// negotiated session, so a setter the builder stops forwarding fails here.
@DisplayName("MediaTransport builder options")
@Timeout(60)
class MediaTransportOptionsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static byte[] bytes(ByteBuffer packet) {
        var copy = new byte[packet.remaining()];
        packet.duplicate().get(copy);
        return copy;
    }

    /// Establishes DTLS-SRTP between `client` (the DTLS client) and `server`, after both finished gathering.
    ///
    /// @return the profile the client negotiated, once the server negotiated the same
    private static SrtpProfile establish(MediaTransport client, MediaTransport server) throws Exception {
        var clientAgent = client.iceAgent().orElseThrow();
        var serverAgent = server.iceAgent().orElseThrow();
        assertTrue(clientAgent.awaitGatheringComplete(TIMEOUT) && serverAgent.awaitGatheringComplete(TIMEOUT));
        var serverResult = new AtomicReference<Object>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                serverResult.set(server.establishDtlsSrtp(clientAgent.localParameters(), clientAgent.localCandidates(),
                        DtlsRole.SERVER, client.fingerprints(), TIMEOUT));
            } catch (Throwable throwable) {
                serverResult.set(throwable);
            }
        });
        var profile = client.establishDtlsSrtp(serverAgent.localParameters(), serverAgent.localCandidates(),
                DtlsRole.CLIENT, server.fingerprints(), TIMEOUT);
        thread.join(TIMEOUT.toMillis());
        assertInstanceOf(SrtpProfile.class, serverResult.get(), () -> "the server side failed: " + serverResult.get());
        assertEquals(profile, serverResult.get());
        return profile;
    }

    /// Sends one RTP packet each way and checks both arrive unchanged.
    private static void exchange(MediaTransport a, LinkedBlockingQueue<byte[]> rtpAtA,
                                 MediaTransport b, LinkedBlockingQueue<byte[]> rtpAtB) throws Exception {
        var toB = SrtpTransportTest.rtp(0xA1L, 1, 160);
        a.sendRtp(ByteBuffer.wrap(toB));
        assertArrayEquals(toB, rtpAtB.poll(10, TimeUnit.SECONDS));
        var toA = SrtpTransportTest.rtp(0xB2L, 1, 160);
        b.sendRtp(ByteBuffer.wrap(toA));
        assertArrayEquals(toA, rtpAtA.poll(10, TimeUnit.SECONDS));
    }

    @Test
    @DisplayName("relays through TURN under the relay-only policy set with iceServers and iceTransportPolicy")
    void relayOnly() throws Exception {
        var rtpAtA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        try (var server = TestTurnServer.start()) {
            var turn = IceServer.of(server.turnUri(TurnTransport.UDP).toString(), TestTurnServer.USERNAME,
                    TestTurnServer.PASSWORD);
            try (var a = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLING)
                    .iceServers(List.of(turn)).iceTransportPolicy(IceTransportPolicy.RELAY)
                    .rtpReceiver((packet, _) -> rtpAtA.add(bytes(packet))).build();
                 var b = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLED)
                         .rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet))).build()) {
                establish(a, b);
                var agent = a.iceAgent().orElseThrow();
                assertFalse(agent.localCandidates().isEmpty());
                assertTrue(agent.localCandidates().stream().allMatch(candidate -> candidate.type() == IceCandidateType.RELAY),
                        agent.localCandidates()::toString);
                assertEquals(IceCandidateType.RELAY, agent.selectedPair().orElseThrow().local().type());
                exchange(a, rtpAtA, b, rtpAtB);
                assertTrue(server.allocations() >= 1);
            }
        }
    }

    @Test
    @DisplayName("an ICE-lite transport set with iceLite connects to a full one and carries media")
    void lite() throws Exception {
        var rtpAtA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        try (var a = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLING)
                .rtpReceiver((packet, _) -> rtpAtA.add(bytes(packet))).build();
             var b = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLED)
                     .iceLite(true).rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet))).build()) {
            var liteAgent = b.iceAgent().orElseThrow();
            assertTrue(liteAgent.localParameters().lite(), "the lite agent signals a=ice-lite");
            assertTrue(liteAgent.awaitGatheringComplete(TIMEOUT));
            assertTrue(liteAgent.localCandidates().stream().allMatch(candidate -> candidate.type() == IceCandidateType.HOST));
            establish(a, b);
            exchange(a, rtpAtA, b, rtpAtB);
            assertTrue(liteAgent.statistics().pairs().stream().allMatch(pair -> pair.requestsSent() == 0),
                    () -> "a lite agent sends no checks: " + liteAgent.statistics());
        }
    }

    @Test
    @DisplayName("uses the preset ICE parameters, the supplied certificate, the SRTP profile list and the clock")
    void presets() throws Exception {
        var rtpAtA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var preset = IceParameters.generate();
        var certificate = DtlsCertificate.generateEcdsa();
        var reads = new AtomicLong();
        MonotonicClock clock = () -> {
            reads.incrementAndGet();
            return System.nanoTime();
        };
        var profiles = List.of(SrtpProfile.AES128_CM_HMAC_SHA1_80);
        try (var a = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLING)
                .iceParameters(preset).certificate(certificate).srtpProfiles(profiles).clock(clock)
                .rtpReceiver((packet, _) -> rtpAtA.add(bytes(packet))).build();
             var b = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLED)
                     .rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet))).build()) {
            assertEquals(preset, a.iceAgent().orElseThrow().localParameters());
            assertSame(certificate, a.certificate());
            assertEquals(certificate.fingerprints(), a.fingerprints());
            assertEquals(SrtpProfile.AES128_CM_HMAC_SHA1_80, establish(a, b),
                    "the only profile the client offers, below the default preference");
            exchange(a, rtpAtA, b, rtpAtB);
            assertTrue(reads.get() > 0, "the transport never read its clock");
        }
    }

    @Test
    @DisplayName("withholds host candidates under hostCandidatePolicy NONE")
    void hostCandidatePolicy() throws Exception {
        try (var hidden = MediaTransport.builder().networkStack(new IceLoopbackStack())
                .hostCandidatePolicy(HostCandidatePolicy.NONE).build();
             var exposed = MediaTransport.builder().networkStack(new IceLoopbackStack()).build()) {
            assertTrue(hidden.iceAgent().orElseThrow().awaitGatheringComplete(TIMEOUT));
            assertTrue(exposed.iceAgent().orElseThrow().awaitGatheringComplete(TIMEOUT));
            assertEquals(List.of(), hidden.iceAgent().orElseThrow().localCandidates());
            assertFalse(exposed.iceAgent().orElseThrow().localCandidates().isEmpty());
        }
    }

    @Test
    @DisplayName("retransmits the first ClientHello after dtlsInitialRetransmit, skips the cookie under dtlsCookieExchange(false), and accepts a replay under srtpOptions")
    void dtlsAndSrtpOptions() throws Exception {
        var rtpAtA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var clientStack = new SniffingStack();
        var serverStack = new SniffingStack();
        var droppedFirst = new AtomicBoolean();
        clientStack.drop = datagram -> isClientHello(datagram) && droppedFirst.compareAndSet(false, true);
        var dtls12 = Set.of(DtlsVersion.DTLS_1_2);
        try (var a = MediaTransport.builder().networkStack(clientStack).iceRole(IceRole.CONTROLLING)
                .dtlsVersions(dtls12).dtlsInitialRetransmit(Duration.ofMillis(1500))
                .rtpReceiver((packet, _) -> rtpAtA.add(bytes(packet))).build();
             var b = MediaTransport.builder().networkStack(serverStack).iceRole(IceRole.CONTROLLED)
                     .dtlsVersions(dtls12).dtlsCookieExchange(false)
                     .srtpOptions(SrtpOptions.DEFAULT.withReplayProtection(false))
                     .rtpReceiver((packet, _) -> rtpAtB.add(bytes(packet))).build()) {
            establish(a, b);
            assertEquals(IceProtocol.UDP, a.iceAgent().orElseThrow().selectedPair().orElseThrow().local().protocol());
            var hellos = clientStack.sent.stream().filter(sent -> isClientHello(sent.bytes())).toList();
            assertTrue(hellos.size() >= 2, "the dropped ClientHello was not retransmitted: " + hellos.size());
            var gap = Duration.ofNanos(hellos.get(1).nanos() - hellos.getFirst().nanos());
            assertTrue(gap.compareTo(Duration.ofMillis(1400)) >= 0,
                    () -> "retransmitted after " + gap.toMillis() + " ms, not the 1500 ms set (the default is 400 ms)");
            assertTrue(hellos.stream().noneMatch(sent -> hasCookie(sent.bytes())), "the client was sent a cookie");
            assertTrue(serverStack.sent.stream().noneMatch(sent -> isHelloVerifyRequest(sent.bytes())),
                    "the server demanded a cookie");

            var packet = SrtpTransportTest.rtp(0xA1L, 7, 160);
            a.sendRtp(ByteBuffer.wrap(packet));
            assertArrayEquals(packet, rtpAtB.poll(10, TimeUnit.SECONDS));
            var wire = clientStack.sent.reversed().stream().filter(sent -> isRtp(sent.bytes())).findFirst().orElseThrow();
            wire.endpoint().send(ByteBuffer.wrap(wire.bytes()), wire.to());
            assertNotNull(rtpAtB.poll(10, TimeUnit.SECONDS), "the replayed packet was dropped despite replay protection off");
        }
    }

    /// {@return whether a datagram is a plaintext DTLS 1.2 handshake record holding a message of `type`}
    private static boolean isHandshake(byte[] datagram, int type) {
        return datagram.length > 25 && datagram[0] == 22 && (datagram[1] & 0xFF) == 0xFE && datagram[13] == type;
    }

    private static boolean isClientHello(byte[] datagram) {
        return isHandshake(datagram, 1);
    }

    private static boolean isHelloVerifyRequest(byte[] datagram) {
        return isHandshake(datagram, 3);
    }

    /// {@return whether a ClientHello datagram carries a non-empty cookie}
    private static boolean hasCookie(byte[] datagram) {
        // record header 13, handshake header 12, client_version 2, random 32, then the session id and the cookie
        var sessionIdLength = datagram[13 + 12 + 2 + 32] & 0xFF;
        return (datagram[13 + 12 + 2 + 32 + 1 + sessionIdLength] & 0xFF) != 0;
    }

    /// {@return whether a datagram is SRTP rather than STUN, DTLS or SRTCP}
    private static boolean isRtp(byte[] datagram) {
        var payloadType = datagram[1] & 0x7F;
        return datagram.length >= 12 && (datagram[0] & 0xC0) == 0x80 && (payloadType < 64 || payloadType > 95);
    }

    /// One datagram a [SniffingStack] endpoint sent.
    ///
    /// @param endpoint the endpoint of the system stack that sent it, which sends again without recording
    /// @param to       the destination
    /// @param bytes    the datagram
    /// @param nanos    when it was sent, by [System#nanoTime()]
    private record Sent(DatagramEndpoint endpoint, InetSocketAddress to, byte[] bytes, long nanos) {
    }

    /// The loopback stack, recording every UDP datagram its endpoints send and dropping those [#drop] selects.
    private static final class SniffingStack implements NetworkStack {
        private final IceLoopbackStack delegate = new IceLoopbackStack();

        final List<Sent> sent = new CopyOnWriteArrayList<>();

        volatile Predicate<byte[]> drop = _ -> false;

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = delegate.bindUdp(local);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return endpoint.localAddress();
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                    var bytes = bytes(datagram);
                    sent.add(new Sent(endpoint, remote, bytes, System.nanoTime()));
                    if (drop.test(bytes)) {
                        datagram.position(datagram.limit());
                        return;
                    }
                    endpoint.send(datagram, remote);
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    return endpoint.receive(destination);
                }

                @Override
                public boolean setTrafficClass(int dscp) {
                    return endpoint.setTrafficClass(dscp);
                }

                @Override
                public void close() {
                    endpoint.close();
                }
            };
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return delegate.interfaceAddresses();
        }

        @Override
        public List<InetAddress> resolve(String hostName) throws IOException {
            return delegate.resolve(hostName);
        }

        @Override
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }
}
