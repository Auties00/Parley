package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// While a video sender is on hold (its direction renegotiated to `recvonly`) the frames its encoder writes are
/// dropped and never reach the peer. When the sender resumes, its stream goes on with the same SSRC and continuous
/// sequence numbers, so the peer detects no loss and sends no PLI by itself (a selective forwarding unit that
/// receives raw packets never does), while the first frames sent are delta frames that refer to pictures the peer
/// never got. As when a disabled track is enabled, an inactive encoding is reactivated or a track is replaced, the
/// track must be asked for a key frame when its sender starts sending again.
@DisplayName("key frame after a hold and resume")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ResumedSenderKeyFrameTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .remoteTrackMode(mode)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    @Test
    @DisplayName("the track of a sender that resumes is asked for a key frame")
    void resume() throws Exception {
        var camera = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[1000];
            payload[0] = 0x11;
            for (var index = 0; !stop.get(); index++) {
                // one key frame at the start, then delta frames: an encoder sends a key frame only when asked
                var frame = payload.clone();
                frame[0] = (byte) (index == 0 ? 0x10 : 0x11);
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame), index * 3000L, index == 0));
                try {
                    Thread.sleep(33);
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        var a = peer(RemoteTrackMode.JITTER_BUFFERED);
        // the peer forwards raw packets, as an SFU does, so it asks for no key frame of its own
        var b = peer(RemoteTrackMode.RAW_PACKETS);
        try {
            a.addTrack(camera, "s");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var received = new AtomicLong();
            var remote = b.getReceivers().getFirst().track();
            Thread.ofVirtual().start(() -> {
                try (var packets = remote.packets()) {
                    for (var ignored : packets) {
                        received.incrementAndGet();
                    }
                }
            });
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (received.get() < 30) {
                assertTrue(System.nanoTime() < deadline, "no media arrived");
                Thread.sleep(10);
            }

            var transceiver = a.getTransceivers().getFirst();
            transceiver.setDirection(TransceiverDirection.RECVONLY);
            negotiate(a, b);
            Thread.sleep(1000);

            var events = new CopyOnWriteArrayList<LocalTrackEvent>();
            try (var _ = camera.addListener(events::add)) {
                Thread.sleep(200);
                events.clear();
                var before = received.get();
                transceiver.setDirection(TransceiverDirection.SENDRECV);
                negotiate(a, b);
                deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (received.get() < before + 30) {
                    assertTrue(System.nanoTime() < deadline, "no media arrived after the resume");
                    Thread.sleep(10);
                }
                Thread.sleep(1000);
            }
            assertTrue(events.stream().anyMatch(LocalTrackEvent.KeyFrameRequested.class::isInstance),
                    "the sender resumed with delta frames and its track was never asked for a key frame; events: "
                            + events.stream().map(event -> event.getClass().getSimpleName()).toList());
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
