package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionLoopbackTest.opusFrame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers a writer whose media clock keeps counting past the 32 bits of an RTP timestamp, on two connected peers.
@DisplayName("RTP timestamp wrap")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class TimestampWrapTest {
    /// The frames written, half of them before the clock passes 2^32.
    private static final int FRAMES = 100;

    @Test
    @DisplayName("an audio track takes a media clock that runs past 2^32 and the frames arrive in step")
    void audioClockPastWrap() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var received = new ArrayList<Long>();
            try (var frames = remote.frames()) {
                // 20 ms Opus frames on a 48 kHz clock, as the README's writer counts them, 24.86 hours in
                var first = (1L << 32) / 960 - FRAMES / 2;
                var start = System.nanoTime();
                for (var index = 0; index < FRAMES; index++) {
                    track.write(opusFrame((first + index) * 960));
                    var due = start + (index + 1) * 20_000_000L;
                    for (var wait = due - System.nanoTime(); wait > 0; wait = due - System.nanoTime()) {
                        var frame = frames.next(Duration.ofNanos(wait));
                        if (frame.isPresent() && frame.get().size() == 60) {
                            received.add(frame.get().rtpTimestamp());
                        }
                    }
                }
                for (var frame = frames.next(Duration.ofMillis(500)); frame.isPresent();
                     frame = frames.next(Duration.ofMillis(500))) {
                    if (frame.get().size() == 60) {
                        received.add(frame.get().rtpTimestamp());
                    }
                }
            }
            assertTrue(received.size() >= FRAMES * 9 / 10, "frames received: " + received.size());
            var wraps = 0;
            for (var index = 1; index < received.size(); index++) {
                var step = (received.get(index) - received.get(index - 1)) & 0xFFFFFFFFL;
                assertTrue(step > 0 && step % 960 == 0 && step <= 960 * 10, "step " + step + " at frame " + index);
                if (received.get(index) < received.get(index - 1)) {
                    wraps++;
                }
            }
            assertTrue(wraps <= 1, "the received timestamps wrap at most once: " + wraps);
        }
    }
}
