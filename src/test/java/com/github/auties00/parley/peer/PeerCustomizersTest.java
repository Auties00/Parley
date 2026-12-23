package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.Nomination;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.PayloadFormatRegistry;
import com.github.auties00.parley.transport.RtpTransport;
import com.github.auties00.parley.transport.RtpTransportFactory;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The per-layer customizers of a peer connection's configuration: each reaches the layer it customizes, the
/// connection keeps what its descriptions depend on, and none can be swapped on a running connection.
@DisplayName("peer connection customizers")
@Timeout(60)
class PeerCustomizersTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// A classifier that sends first byte 9 to a custom class, as an application with a control protocol of its own
    /// on the path would.
    private static final PacketClassifier CLASSIFIER = PacketClassifier.builder(PacketClassifier.RFC7983)
            .route(9, 9, PacketClassifier.CUSTOM_BASE)
            .build();

    private static void waitUntil(BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("condition not met in time");
            }
            Thread.sleep(5);
        }
    }

    @Test
    @DisplayName("reach the ICE agent, the DTLS configuration, the RTP transport and the payload formats")
    void reachEachLayer() throws Exception {
        var iceBuilders = new CopyOnWriteArrayList<IceAgent.Builder>();
        var dtlsConfigs = new CopyOnWriteArrayList<DtlsConfig>();
        var rtpTransports = new CopyOnWriteArrayList<RtpTransport>();
        var formats = new AtomicInteger();
        var stranger = DtlsCertificate.generateEcdsa();
        Consumer<IceAgent.Builder> iceCustomizer = builder -> {
            iceBuilders.add(builder);
            builder.nomination(Nomination.AGGRESSIVE);
        };
        UnaryOperator<DtlsConfig> dtlsCustomizer = config -> {
            dtlsConfigs.add(config);
            // a customizer cannot change the certificates the descriptions signal
            return config.withCertificates(List.of(stranger)).withInitialRetransmit(Duration.ofMillis(200));
        };
        RtpTransportFactory rtpFactory = (dtls, options) -> {
            var transport = SrtpTransport.dtlsSrtp(dtls, options);
            rtpTransports.add(transport);
            return transport;
        };
        var registry = PayloadFormatRegistry.builder()
                .register("audio/opus", codec -> {
                    formats.incrementAndGet();
                    return PayloadFormat.of(codec);
                })
                .build();
        var configuration = Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .iceAgentCustomizer(iceCustomizer)
                .dtlsConfigCustomizer(dtlsCustomizer)
                .rtpTransportFactory(rtpFactory)
                .packetClassifier(CLASSIFIER)
                .payloadFormats(registry)
                .build();
        var copy = configuration.toBuilder().build();
        assertEquals(configuration, copy);
        assertSame(iceCustomizer, copy.iceAgentCustomizer());
        assertSame(rtpFactory, copy.rtpTransportFactory());
        try (var a = PeerConnection.create(configuration);
             var b = PeerConnection.create(Configuration.builder().loopbackCandidates(true).tcpCandidates(false)
                     .networkStack(new LoopbackStack()).build())) {
            a.addTrack(LocalTrack.audio("mic"));
            b.addTrack(LocalTrack.audio("mic"));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT),
                    "the connection did not connect: its certificates were not the signalled ones");
            waitUntil(() -> !rtpTransports.isEmpty());
            assertTrue(!iceBuilders.isEmpty(), "the ICE customizer was not called");
            assertEquals(1, dtlsConfigs.size());
            assertEquals(CLASSIFIER, dtlsConfigs.getFirst().classifier(),
                    "the DTLS configuration did not carry the connection's classifier");
            assertEquals(1, rtpTransports.size());
            waitUntil(() -> formats.get() > 0);
        }
    }

    @Test
    @DisplayName("are fixed for the life of a connection")
    void fixed() {
        var configuration = Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build();
        try (var pc = PeerConnection.create(configuration)) {
            var current = pc.getConfiguration();
            assertThrows(InvalidModificationException.class,
                    () -> pc.setConfiguration(current.toBuilder().iceAgentCustomizer(_ -> {
                    }).build()));
            assertThrows(InvalidModificationException.class,
                    () -> pc.setConfiguration(current.toBuilder().dtlsConfigCustomizer(config -> config).build()));
            assertThrows(InvalidModificationException.class,
                    () -> pc.setConfiguration(current.toBuilder()
                            .rtpTransportFactory((dtls, options) -> SrtpTransport.dtlsSrtp(dtls, options)).build()));
            assertThrows(InvalidModificationException.class,
                    () -> pc.setConfiguration(current.toBuilder().packetClassifier(CLASSIFIER).build()));
            assertThrows(InvalidModificationException.class,
                    () -> pc.setConfiguration(current.toBuilder().payloadFormats(PayloadFormatRegistry.builder()
                            .register("audio/opus", PayloadFormat::of).build()).build()));
            pc.setConfiguration(current.toBuilder().handshakeTimeout(Duration.ofSeconds(5)).build());
        }
    }

    @Test
    @DisplayName("default to the behaviour of a connection without them")
    void defaults() {
        var configuration = Configuration.builder().build();
        assertSame(RtpTransportFactory.dtlsSrtp(), configuration.rtpTransportFactory());
        assertSame(PacketClassifier.RFC7983, configuration.packetClassifier());
        assertEquals(PayloadFormatRegistry.empty(), configuration.payloadFormats());
        assertEquals(configuration, Configuration.builder().build(),
                "two default configurations built apart differ");
        var config = DtlsConfig.of(DtlsCertificate.generateEcdsa());
        assertSame(config, configuration.dtlsConfigCustomizer().apply(config));
        assertThrows(NullPointerException.class, () -> Configuration.builder().iceAgentCustomizer(null));
        assertThrows(NullPointerException.class, () -> Configuration.builder().rtpTransportFactory(null));
        var options = SrtpOptions.DEFAULT;
        assertTrue(options.equals(SrtpOptions.DEFAULT));
    }
}
