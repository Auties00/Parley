package com.github.auties00.parley.peer;

import com.github.auties00.parley.cc.ComposedController;
import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionControllerFactory;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers a congestion controller of the application's own in a peer connection: the configuration's factory builds
/// the controller of the transport's RTP session from the connection's bitrates, the statistics report its target,
/// a new ceiling reaches it, and the connection closes it.
@DisplayName("peer connection with a custom congestion controller")
class CongestionControllerFactoryTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @DisplayName("builds, informs and closes the controller the configuration's factory makes")
    void factory() throws Exception {
        var made = new CopyOnWriteArrayList<ComposedController>();
        var configs = new CopyOnWriteArrayList<CongestionConfig>();
        CongestionControllerFactory factory = config -> {
            configs.add(config);
            var controller = new ComposedController(config);
            made.add(controller);
            return controller;
        };
        var bitrates = new Bitrates(100_000, 450_000, 3_000_000);
        var configuration = Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .bitrates(bitrates)
                .congestionControllerFactory(factory)
                .build();
        assertEquals(factory, configuration.toBuilder().build().congestionControllerFactory());
        assertNotEquals(configuration, configuration.toBuilder()
                .congestionControllerFactory(CongestionControllerFactory.gcc()).build());
        try (var a = PeerConnection.create(configuration);
             var b = PeerConnection.create(Configuration.builder().loopbackCandidates(true).tcpCandidates(false)
                     .networkStack(new LoopbackStack()).build())) {
            a.addTrack(LocalTrack.audio("mic"));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            waitUntil(() -> !made.isEmpty());
            assertEquals(1, made.size(), "one transport, one controller");
            var config = configs.getFirst();
            assertEquals(List.of(100_000L, 450_000L, 3_000_000L),
                    List.of(config.minBitrateBps(), config.startBitrateBps(), config.maxBitrateBps()));
            var controller = made.getFirst();
            controller.onExternalEstimate(321_000, config.clock().nanos());
            assertEquals(321_000, outgoing(a), "the statistics report the custom controller's target");
            var current = a.getConfiguration();
            a.setConfiguration(current.toBuilder().bitrates(new Bitrates(100_000, 150_000, 200_000))
                    .threadFactory(current.threadFactory()).clock(current.clock()).build());
            assertEquals(List.of(200_000L), controller.ceilings, "the new ceiling reached the controller");
            assertEquals(200_000, outgoing(a));
        }
        assertTrue(made.getFirst().closed, "the connection closed its controller");
    }

    @Test
    @DisplayName("rejects a configuration change that swaps the factory, which only the next transports would use")
    void factoryIsFixed() {
        CongestionControllerFactory factory = ComposedController::new;
        var configuration = Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .congestionControllerFactory(factory)
                .build();
        try (var pc = PeerConnection.create(configuration)) {
            var current = pc.getConfiguration();
            assertThrows(InvalidModificationException.class, () -> pc.setConfiguration(current.toBuilder()
                    .congestionControllerFactory(CongestionControllerFactory.gcc()).build()));
            assertSame(factory, pc.getConfiguration().congestionControllerFactory());
            pc.setConfiguration(current.toBuilder().bitrates(new Bitrates(100_000, 150_000, 200_000)).build());
            assertSame(factory, pc.getConfiguration().congestionControllerFactory());
        }
    }

    /// {@return the send estimate of the selected candidate pair, in bits per second}
    private static double outgoing(PeerConnection pc) {
        return pc.getStats().all(IceCandidatePairStats.class).stream()
                .filter(pair -> pair.availableOutgoingBitrate().isPresent())
                .mapToDouble(pair -> pair.availableOutgoingBitrate().getAsDouble()).findFirst().orElseThrow();
    }

    private static void waitUntil(java.util.function.BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("condition not met in time");
            }
            Thread.sleep(5);
        }
    }
}
