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

/// `replaceTrack` mid-call hands the sender a track whose encoder has been producing frames this peer never received
/// (it was attached nowhere, or fed another connection), so the first frames sent from it are delta frames referring
/// to pictures the peer never got; the stream continues on the same SSRC with continuous sequence numbers and picture
/// ids, so the peer detects no loss and never sends a PLI. The new track must be asked for a key frame on each of the
/// sender's encodings, as `setEnabled(true)` does for the frames a disabled track dropped.
@DisplayName("key frame after replaceTrack")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReplacedTrackKeyFrameTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("the track replaceTrack attaches mid-call is asked for a key frame")
    void replacement() throws Exception {
        var camera = LocalTrack.video("cam");
        var screen = LocalTrack.video("screen");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[1200];
            for (var index = 0; !stop.get(); index++) {
                for (var track : List.of(camera, screen)) {
                    try {
                        track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload.clone()), index * 3000L,
                                index == 0));
                    } catch (IllegalStateException ended) {
                        return;
                    }
                }
                try {
                    Thread.sleep(15);
                } catch (InterruptedException exception) {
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
            Thread.sleep(1000);
            var events = new CopyOnWriteArrayList<LocalTrackEvent>();
            try (var ignored = screen.addListener(events::add)) {
                Thread.sleep(200);
                events.clear();
                sender.replaceTrack(screen);
                Thread.sleep(1000);
            }
            assertTrue(events.stream().anyMatch(LocalTrackEvent.KeyFrameRequested.class::isInstance),
                    "the replacing track was never asked for a key frame; events: " + events);
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
