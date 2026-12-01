package com.github.auties00.parley.peer;

import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.lang.ref.WeakReference;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A video [RemoteTrack] watches each open [RemoteTrack#frames()] stream to ask for a key frame when its reader
/// falls behind. A reader that opens and closes frame streams while no video arrives (the peer's camera is off, or
/// the peer never sends on the section) must not leave the closed streams reachable from the track, and the first
/// frame that then arrives must not pay a cost that grows with their number.
@DisplayName("closed video frame streams of a remote track")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ClosedFrameStreamRetentionTest {
    @Test
    @DisplayName("a closed frame stream is not kept reachable by the track while no frame arrives")
    void closedStreamsReleased() throws Exception {
        var track = new RemoteTrack("track", MediaKind.VIDEO, RemoteTrackMode.JITTER_BUFFERED,
                Thread.ofVirtual().factory(), () -> {
        });
        var references = new ArrayList<WeakReference<EventStream<EncodedFrame>>>();
        for (var index = 0; index < 1_000; index++) {
            var stream = track.frames();
            references.add(new WeakReference<>(stream));
            stream.close();
        }
        for (var attempt = 0; attempt < 20 && references.stream().anyMatch(reference -> reference.get() != null);
             attempt++) {
            System.gc();
            Thread.sleep(50);
        }
        var retained = references.stream().filter(reference -> reference.get() != null).count();
        assertTrue(retained == 0, retained + " of 1000 closed frame streams are still reachable from the track");
    }

    @Test
    @DisplayName("the first frame after many closed streams is delivered without a quadratic stall")
    void firstFrameAfterClosedStreams() {
        var track = new RemoteTrack("track", MediaKind.VIDEO, RemoteTrackMode.JITTER_BUFFERED,
                Thread.ofVirtual().factory(), () -> {
        });
        for (var index = 0; index < 40_000; index++) {
            track.frames().close();
        }
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x10, 1, 2, 3}), 90_000, true);
        var started = System.nanoTime();
        track.deliverFrame(frame);
        var millis = (System.nanoTime() - started) / 1_000_000;
        assertTrue(millis < 200, "delivering one frame took " + millis + " ms");
    }
}
