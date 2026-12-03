package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.LocalTrack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Pins the moment a connection reports `CONNECTED` to the moment its senders can send: the README's "await
/// `CONNECTED`, then write" must not lose the first frames, which for video is the key frame.
@DisplayName("readiness at CONNECTED")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ConnectedReadinessTest {
    /// Connections per run: the defect is a race, which most runs hit within a few connections.
    private static final int ROUNDS = 5;

    @Test
    @DisplayName("sends every frame written once both peers report CONNECTED")
    void firstFramesSent() throws Exception {
        for (var round = 0; round < ROUNDS; round++) {
            try (var a = peer(); var b = peer()) {
                var track = LocalTrack.audio("mic");
                a.pc.addTrack(track, List.of());
                connect(a, b);
                assertTrue(track.isSending(), "the sender is wired when the connection reports CONNECTED");
                for (var frame = 0; frame < 10; frame++) {
                    track.write(PeerConnectionLoopbackTest.opusFrame(frame * 960L));
                    Thread.sleep(20);
                }
                assertEquals(0, track.framesDropped(), "round " + round + " dropped first frames");
            }
        }
    }
}
