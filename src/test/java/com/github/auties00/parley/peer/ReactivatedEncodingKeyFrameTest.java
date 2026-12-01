package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The frames a sender drops while `setParameters` holds a video encoding inactive never reach the peer, so the first
/// frame sent after the encoding is made active again refers to pictures the peer never got (its sequence numbers and
/// picture ids continue, so the peer sees no loss and never asks for a key frame). Re-enabling a disabled track
/// raises `KeyFrameRequested` for exactly this reason; reactivating an encoding must too.
@DisplayName("key frame after an encoding is reactivated")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReactivatedEncodingKeyFrameTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("making an inactive video encoding active again raises KeyFrameRequested")
    void reactivation() throws Exception {
        var camera = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[1200];
            for (var index = 0; !stop.get(); index++) {
                try {
                    camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload.clone()), index * 3000L,
                            index == 0));
                    Thread.sleep(15);
                } catch (IllegalStateException | InterruptedException ended) {
                    return;
                }
            }
        });
        var a = peer();
        var b = peer();
        try {
            var sender = a.addTrack(camera, "s");
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            Thread.sleep(500);
            var parameters = sender.getParameters();
            sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst().withActive(false))));
            // the writer keeps writing delta frames, which the inactive encoding drops
            Thread.sleep(500);
            var events = new CopyOnWriteArrayList<LocalTrackEvent>();
            try (var ignored = camera.addListener(events::add)) {
                Thread.sleep(200);
                events.clear();
                parameters = sender.getParameters();
                sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst()
                        .withActive(true))));
                Thread.sleep(1000);
            }
            assertTrue(events.stream().anyMatch(LocalTrackEvent.KeyFrameRequested.class::isInstance),
                    "no key frame was requested after the encoding became active again; events: " + events);
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
