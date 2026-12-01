package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the send and receive bindings the transports keep for the statistics of a stopping transceiver: they are
/// released when the negotiation stops the transceiver, on a connection whose statistics are never read too.
@DisplayName("held stream bindings of stopped transceivers")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class HeldBindingsReleaseTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription();
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription();
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    /// {@return how many bindings the backend of `connection` holds in the map named `name`}
    private static int held(PeerConnection connection, String name) throws ReflectiveOperationException {
        var field = TransportBackend.class.getDeclaredField(name);
        field.setAccessible(true);
        return ((Map<?, ?>) field.get(connection.backend())).size();
    }

    @Test
    @DisplayName("are released without getStats when transceivers are added, used, stopped and renegotiated")
    void recycledTransceivers() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.addTrack(LocalTrack.audio("keep"), "s");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            for (var round = 0; round < 4; round++) {
                var track = LocalTrack.video("v" + round);
                var transceiver = a.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
                negotiate(a, b);
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (!track.isSending() && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                assertTrue(track.isSending(), "the sender is wired");
                for (var index = 0; index < 5; index++) {
                    var payload = new byte[300];
                    payload[0] = (byte) (index == 0 ? 0x10 : 0x11);
                    track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload), index * 3000L, index == 0));
                }
                transceiver.stop();
                assertEquals(1, held(a, "heldSenders"), "a stopping transceiver's streams stay for the statistics");
                negotiate(a, b);
                assertEquals(1, a.getTransceivers().size());
                assertEquals(1, b.getTransceivers().size());
                assertEquals(0, held(a, "heldSenders"), "round " + round);
                assertEquals(0, held(a, "heldReceivers"), "round " + round);
                assertEquals(0, held(b, "heldSenders"), "round " + round);
                assertEquals(0, held(b, "heldReceivers"), "round " + round);
            }
        }
    }
}
