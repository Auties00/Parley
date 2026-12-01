package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A transport whose media path cannot be wired once DTLS connected reports `FAILED`, so the connection never reads
/// `CONNECTED` while no stream or data channel of it works; the failure is injected through the backend's
/// `wiringFault`, over real loopback transports.
@DisplayName("wiring failure of a connected transport")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class WiringFailureTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection loopback() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// Runs one complete exchange with every candidate in the descriptions.
    private static void exchange(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    @Test
    @DisplayName("a wiring failure at the first connect reports FAILED, never CONNECTED")
    void firstConnect() throws Exception {
        try (var a = loopback(); var b = loopback()) {
            var connected = new AtomicBoolean();
            var events = a.events();
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        var event = events.next(Duration.ofSeconds(30));
                        if (event.isPresent() && event.get() instanceof PeerConnectionEvent.ConnectionStateChanged(
                                var state) && state == PeerConnectionState.CONNECTED) {
                            connected.set(true);
                        }
                    }
                } catch (Exception ended) {
                    // the connection closed
                }
            });
            ((TransportBackend) a.backend()).wiringFault = id -> {
                throw new IllegalStateException("injected wiring failure");
            };
            a.addTrack(LocalTrack.audio("mic"), List.of());
            a.createDataChannel("chat");
            exchange(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.FAILED, TIMEOUT),
                    "the connection reads " + a.connectionState());
            assertFalse(connected.get(), "the connection reported CONNECTED with no media path");
        }
    }

    @Test
    @DisplayName("a wiring failure at a renegotiation of a connected transport reports FAILED")
    void renegotiation() throws Exception {
        try (var a = loopback(); var b = loopback()) {
            a.addTrack(LocalTrack.audio("mic"), List.of());
            exchange(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            ((TransportBackend) a.backend()).wiringFault = id -> {
                throw new IllegalStateException("injected wiring failure");
            };
            a.addTrack(LocalTrack.audio("second"), List.of());
            exchange(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.FAILED, TIMEOUT),
                    "the connection reads " + a.connectionState());
            assertEquals(PeerConnectionState.FAILED, a.connectionState());
        }
    }

    @Test
    @DisplayName("a wiring failure of the transport carrying the data section closes its channels, without close()")
    void dataChannels() throws Exception {
        try (var a = loopback(); var b = loopback()) {
            ((TransportBackend) a.backend()).wiringFault = id -> {
                throw new IllegalStateException("injected wiring failure");
            };
            a.addTrack(LocalTrack.audio("mic"), List.of());
            var channel = a.createDataChannel("chat");
            exchange(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.FAILED, TIMEOUT),
                    "the connection reads " + a.connectionState());
            assertTrue(channel.awaitClosed(TIMEOUT), "the channel stays " + channel.readyState());
            assertThrows(java.nio.channels.ClosedChannelException.class, channel::awaitOpen);
        }
    }
}
