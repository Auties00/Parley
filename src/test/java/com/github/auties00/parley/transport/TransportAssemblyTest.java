package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.net.MemoryDatagramPath;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The assembly of hand-composed layers: one runtime, the folded state of its layers, their statistics, and a
/// top-down close.
@DisplayName("TransportAssembly")
@Timeout(60)
class TransportAssemblyTest {
    /// A layer that records when it is closed.
    private record Recorded(String name, List<String> closes) implements AutoCloseable {
        @Override
        public void close() {
            closes.add(name);
        }
    }

    @Test
    @DisplayName("closes its layers top-down, once, going on past a layer that fails to close")
    void orderedClose() {
        var closes = Collections.synchronizedList(new ArrayList<String>());
        var states = new CopyOnWriteArrayList<TransportAssembly.State>();
        var assembly = TransportAssembly.create(ParleyRuntime.defaults(), states::add);
        assembly.add("bottom", new Recorded("bottom", closes));
        assembly.add("broken", () -> {
            closes.add("broken");
            throw new IllegalStateException("cannot close");
        });
        assembly.add("top", new Recorded("top", closes));
        assembly.add("top", new Recorded("top-2", closes));
        assertEquals(List.of("bottom", "broken", "top", "top-2"),
                assembly.layerStates().stream().map(TransportAssembly.LayerState::name).toList());
        assembly.close();
        assembly.close();
        assertEquals(List.of("top-2", "top", "broken", "bottom"), closes);
        assertEquals(TransportAssembly.State.CLOSED, assembly.state());
        assertEquals(TransportAssembly.State.CLOSED, states.getLast());
        var late = new Recorded("late", closes);
        assertThrows(IllegalStateException.class, () -> assembly.add("late", late));
        assertEquals("late", closes.getLast(), "a layer added after the close was left open");
    }

    @Test
    @DisplayName("folds the states of its layers and tells each change once, in order")
    void foldedState() {
        var states = new CopyOnWriteArrayList<TransportAssembly.State>();
        var closes = new ArrayList<String>();
        try (var assembly = TransportAssembly.create(ParleyRuntime.defaults(), states::add)) {
            assertEquals(TransportAssembly.State.NEW, assembly.state());
            assembly.add("a", new Recorded("a", closes));
            assembly.add("b", new Recorded("b", closes));
            assertEquals(TransportAssembly.State.CONNECTED, assembly.state());
            assembly.reportState("b", TransportAssembly.State.CONNECTING);
            assembly.reportState("b", TransportAssembly.State.CONNECTING);
            assembly.reportState("a", TransportAssembly.State.DISCONNECTED);
            assembly.reportState("a", TransportAssembly.State.CONNECTED);
            assembly.reportState("b", TransportAssembly.State.CONNECTED);
            assembly.reportState("b", TransportAssembly.State.FAILED);
            assembly.reportState("a", TransportAssembly.State.CLOSED);
            assertThrows(IllegalArgumentException.class, () -> assembly.reportState("c", TransportAssembly.State.NEW));
            assertEquals(List.of(TransportAssembly.State.CONNECTED, TransportAssembly.State.CONNECTING,
                    TransportAssembly.State.DISCONNECTED, TransportAssembly.State.CONNECTING,
                    TransportAssembly.State.CONNECTED, TransportAssembly.State.FAILED), states);
        }
        assertEquals(TransportAssembly.State.CLOSED, states.getLast());
    }

    @Test
    @DisplayName("follows a DTLS layer it created from new to connected, and lists its statistics")
    void dtlsLayer() throws Exception {
        var states = new CopyOnWriteArrayList<TransportAssembly.State>();
        var link = MemoryDatagramPath.pair("dtls");
        var clientCertificate = DtlsCertificate.generateEcdsa();
        var serverCertificate = DtlsCertificate.generateEcdsa();
        try (var assembly = TransportAssembly.create(ParleyRuntime.defaults(), states::add);
             var server = DtlsTransport.over(link[1], DtlsConfig.of(serverCertificate))) {
            var path = assembly.add("path", link[0]);
            var dtls = assembly.dtls(path, DtlsConfig.of(clientCertificate).withSrtpProfiles(List.of()));
            assertEquals(TransportAssembly.State.NEW, assembly.state());
            var failure = new AtomicReference<Throwable>();
            var serverThread = Thread.ofPlatform().start(() -> {
                try {
                    server.handshakeWithoutSrtp(DtlsRole.SERVER, clientCertificate.fingerprints(),
                            Duration.ofSeconds(10));
                } catch (Throwable exception) {
                    failure.set(exception);
                }
            });
            dtls.handshakeWithoutSrtp(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(10));
            serverThread.join();
            assertEquals(null, failure.get());
            assertEquals(TransportAssembly.State.CONNECTED, assembly.state());
            assertTrue(states.contains(TransportAssembly.State.CONNECTING));
            assertEquals(TransportAssembly.State.CONNECTED, states.getLast());
            var statistics = assembly.statistics();
            assertEquals(1, statistics.size());
            var layer = assertInstanceOf(AssemblyLayerStatistics.Dtls.class, statistics.getFirst());
            assertEquals("dtls", layer.name());
            assertTrue(layer.statistics().bytesSent() > 0);
            assertSame(dtls, assembly.layer("dtls", DtlsTransport.class).orElseThrow());
            assertTrue(assembly.layer("dtls", RtpSession.class).isEmpty());
        }
        assertTrue(link[0].isClosed(), "the assembly left a layer open");
    }

    @Test
    @DisplayName("runs a relay-shaped stack without ICE: UDP, keyed SRTP and an RTP session, closed top-down")
    void relayWithoutIce() throws Exception {
        var runtime = ParleyRuntime.builder()
                .networkStack(NetworkStack.system(Thread.ofVirtual().factory()))
                .build();
        var local = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 11);
        var remote = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 12);
        var loopback = InetAddress.getLoopbackAddress();
        try (var left = TransportAssembly.create(runtime);
             var right = TransportAssembly.create(runtime)) {
            var leftPath = left.udp(new InetSocketAddress(loopback, 0), false);
            var rightPath = right.udp(new InetSocketAddress(loopback, 0), true);
            leftPath.connect(rightPath.localAddress());
            // the right side is told a stale address and latches onto the real one from the first authentic packet
            rightPath.connect(new InetSocketAddress(loopback, 9));
            var leftSrtp = left.srtpKeyed(leftPath, SrtpKeying.directional(local, remote), SrtpOptions.DEFAULT);
            var rightSrtp = right.srtpKeyed(rightPath, SrtpKeying.directional(remote, local), SrtpOptions.DEFAULT);
            rightSrtp.setAuthenticatedObserver(_ -> rightPath.confirmSource());
            var received = new CopyOnWriteArrayList<Integer>();
            rightSrtp.setRtpReceiver((packet, _) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF));
            var session = left.rtpSession(RtpSession.builder(leftSrtp).localSsrc(77).cname("left"));
            for (var sequence = 0; sequence < 5; sequence++) {
                var packet = ByteBuffer.allocate(12 + 20 + 32);
                packet.put((byte) 0x80).put((byte) 96).putShort((short) sequence).putInt(0).putInt(77)
                        .put(new byte[20]).flip();
                leftSrtp.sendRtp(packet);
            }
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (received.size() < 5 && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertEquals(List.of(0, 1, 2, 3, 4), received);
            assertEquals(leftPath.localAddress(), rightPath.remoteAddress().orElseThrow());
            assertEquals(TransportAssembly.State.CONNECTED, left.state());
            var rtp = left.statistics().stream()
                    .filter(AssemblyLayerStatistics.Rtp.class::isInstance)
                    .map(AssemblyLayerStatistics.Rtp.class::cast)
                    .findFirst().orElseThrow();
            assertEquals(5, rtp.statistics().rtpPacketsSent());
            assertSame(runtime, left.runtime());
            left.close();
            assertTrue(leftPath.isClosed());
            assertTrue(leftSrtp.isClosed());
            assertTrue(session.toString().contains("closed"));
        }
    }

    @Test
    @DisplayName("lists the counters of a media transport added over one of its paths, and closes it with the rest")
    void mediaTransportStatistics() throws Exception {
        var link = MemoryDatagramPath.pair("media");
        try (var assembly = TransportAssembly.create(ParleyRuntime.defaults())) {
            var path = assembly.switchable(link[0]);
            var media = assembly.add("media", MediaTransport.builder().buildOver(path));
            var listed = assembly.statistics().stream()
                    .filter(AssemblyLayerStatistics.Media.class::isInstance)
                    .map(AssemblyLayerStatistics.Media.class::cast)
                    .toList();
            assertEquals(1, listed.size(), "the media transport's counters are not listed");
            assertEquals("media", listed.getFirst().name());
            assertEquals(media.statistics().rtp(), listed.getFirst().statistics().rtp());
        }
        assertTrue(link[0].isClosed(), "the media transport's path outlived the assembly");
    }

    @Test
    @DisplayName("lists a custom layer's statistics and demultiplexes over its own layers")
    void customStatisticsAndDemux() throws Exception {
        record TunnelStatistics(String name, long frames) implements AssemblyLayerStatistics.Custom {
        }
        var link = MemoryDatagramPath.pair("tunnel");
        try (var assembly = TransportAssembly.create(ParleyRuntime.defaults())) {
            var tunnel = assembly.add("tunnel", link[0], () -> new TunnelStatistics("tunnel", link[0].sent()));
            var demux = assembly.demux(tunnel, PacketClassifier.RFC7983);
            var routed = new CopyOnWriteArrayList<Integer>();
            demux.route(PacketClassifier.STUN).setReceiver((packet, _) -> routed.add(packet.get(packet.position()) & 0xFF));
            link[1].send(ByteBuffer.wrap(new byte[]{0x01, 0x01, 0, 0}));
            link[1].send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 0, 0, 0}));
            demux.route(PacketClassifier.STUN).send(ByteBuffer.wrap(new byte[]{0, 1, 0, 0}));
            assertEquals(List.of(1), routed);
            var statistics = assertInstanceOf(TunnelStatistics.class, assembly.statistics().getFirst());
            assertEquals(1, statistics.frames());
        }
        assertTrue(link[0].isClosed());
    }

    @Test
    @DisplayName("builds an ICE agent with its runtime, follows its state and keeps the application's listener")
    void iceLayer() throws Exception {
        var network = new com.github.auties00.parley.net.MemoryNetworkStack.Network();
        var stack = new com.github.auties00.parley.net.MemoryNetworkStack(network, List.of(
                new com.github.auties00.parley.net.NetworkInterfaceAddress("eth0", InetAddress.ofLiteral("10.0.0.1"),
                        24, false, false, false)));
        var scheduler = com.github.auties00.parley.net.Scheduler.deterministic();
        var runtime = ParleyRuntime.builder().scheduler(scheduler).networkStack(stack).build();
        var events = new CopyOnWriteArrayList<com.github.auties00.parley.ice.IceEvent>();
        var states = new CopyOnWriteArrayList<TransportAssembly.State>();
        try (var assembly = TransportAssembly.create(runtime, states::add)) {
            var agent = assembly.ice(com.github.auties00.parley.ice.IceAgent.builder().tcpCandidates(false),
                    events::add);
            assertEquals(TransportAssembly.State.NEW, assembly.state());
            agent.setRemoteParameters(com.github.auties00.parley.ice.IceParameters.generate());
            agent.addRemoteCandidate(com.github.auties00.parley.ice.IceCandidate.parse(
                    "candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.endOfRemoteCandidates();
            agent.gather();
            for (var step = 0; step < 600 && assembly.state() != TransportAssembly.State.FAILED; step++) {
                scheduler.advance(Duration.ofMillis(100));
                Thread.sleep(1);
            }
            assertEquals(TransportAssembly.State.FAILED, assembly.state());
            assertTrue(states.contains(TransportAssembly.State.CONNECTING));
            assertTrue(events.stream().anyMatch(com.github.auties00.parley.ice.IceEvent.StateChanged.class::isInstance),
                    "the application's listener lost the agent's events");
            assertInstanceOf(AssemblyLayerStatistics.Ice.class, assembly.statistics().getFirst());
        }
        assertEquals(0, scheduler.pendingTasks(), "the closed agent left tasks on the runtime's scheduler");
    }

    @Test
    @DisplayName("lists a media or RTP layer's statistics when they are read as soon as the layer is published, from "
            + "the state listener its registration calls")
    void statisticsAtRegistration() throws Exception {
        var link = MemoryDatagramPath.pair("published");
        var assemblies = new AtomicReference<TransportAssembly>();
        var read = new CopyOnWriteArrayList<Object>();
        java.util.function.Consumer<TransportAssembly.State> listener = state -> {
            if (state == TransportAssembly.State.CONNECTED) {
                try {
                    read.add(assemblies.get().statistics());
                } catch (RuntimeException exception) {
                    read.add(exception);
                }
            }
        };
        try (var assembly = TransportAssembly.create(ParleyRuntime.defaults(), listener)) {
            assemblies.set(assembly);
            assembly.add("media", MediaTransport.builder().buildOver(link[0]));
        }
        try (var assembly = TransportAssembly.create(ParleyRuntime.defaults(), listener)) {
            assemblies.set(assembly);
            var key = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            assembly.srtpKeyed(link[1], SrtpKeying.symmetric(key), SrtpOptions.DEFAULT);
        }
        assertEquals(2, read.size());
        var media = assertInstanceOf(List.class, read.get(0), () -> "reading the statistics failed: " + read.get(0));
        assertEquals("media", assertInstanceOf(AssemblyLayerStatistics.Media.class, media.getFirst()).name());
        var rtp = assertInstanceOf(List.class, read.get(1), () -> "reading the statistics failed: " + read.get(1));
        assertEquals("srtp", assertInstanceOf(AssemblyLayerStatistics.Rtp.class, rtp.getFirst()).name());
    }

    @Test
    @DisplayName("reads the statistics on another thread while media and RTP layers are added, never failing")
    void statisticsWhileAdding() throws Exception {
        var failure = new AtomicReference<Throwable>();
        var paths = new ArrayList<MemoryDatagramPath>();
        try (var assembly = TransportAssembly.create(ParleyRuntime.defaults())) {
            var stop = new java.util.concurrent.atomic.AtomicBoolean();
            var reader = Thread.ofPlatform().start(() -> {
                while (!stop.get()) {
                    try {
                        for (var statistics : assembly.statistics()) {
                            if (statistics.name() == null) {
                                throw new AssertionError("a layer was listed without its name");
                            }
                        }
                    } catch (Throwable exception) {
                        failure.compareAndSet(null, exception);
                        return;
                    }
                }
            });
            try {
                var key = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 2);
                for (var round = 0; round < 300 && failure.get() == null; round++) {
                    var link = MemoryDatagramPath.pair("adding-" + round);
                    paths.addAll(List.of(link));
                    assembly.add("media", MediaTransport.builder().buildOver(link[0]));
                    assembly.srtpKeyed(link[1], SrtpKeying.symmetric(key), SrtpOptions.DEFAULT);
                }
            } finally {
                stop.set(true);
                reader.join();
            }
            if (failure.get() != null) {
                throw new AssertionError("reading the statistics failed while layers were added", failure.get());
            }
            assertEquals(600, assembly.statistics().size());
        }
        for (var path : paths) {
            path.close();
        }
    }
}
