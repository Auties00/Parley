package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.negotiate;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.assertFrames;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.audioWriter;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// The loopback half of `peer.RecycledTagAnswerTlsIdTest`: a call whose first transceiver was stopped gets a new one,
/// which recycles the first media section and takes over the BUNDLE tag. The group keeps its transport, so the track
/// that was flowing must keep flowing and the new one must arrive.
@DisplayName("a transceiver recycling the first section of a running BUNDLE group")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class RecycledTagAnswerTlsIdLoopbackTest {
    @Test
    @DisplayName("media keeps flowing after a new transceiver recycles the rejected first section")
    void mediaSurvivesRecycledTag() throws Exception {
        try (var a = peer(); var b = peer()) {
            var first = LocalTrack.audio("first");
            var second = LocalTrack.audio("second");
            a.pc.addTrack(first, List.of("s"));
            a.pc.addTrack(second, List.of("s"));
            connect(a, b);
            var secondRemote = b.await(PeerConnectionEvent.Track.class,
                    event -> event.transceiver().mid().equals(Optional.of("1"))).receiver().track();
            try (var _ = audioWriter(second)) {
                assertFrames(secondRemote, 5);
            }

            a.pc.getTransceivers().getFirst().stop();
            negotiate(a, b);
            try (var _ = audioWriter(second)) {
                assertFrames(secondRemote, 5);
            }

            var third = LocalTrack.audio("third");
            a.pc.addTrack(third, List.of("s"));
            negotiate(a, b);
            var thirdRemote = b.await(PeerConnectionEvent.Track.class,
                    event -> event.transceiver().mid().equals(Optional.of("2"))).receiver().track();
            try (var _ = audioWriter(second); var _ = audioWriter(third)) {
                assertFrames(secondRemote, 5);
                assertFrames(thirdRemote, 5);
            }
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState(), "the offerer stays connected");
            assertEquals(PeerConnectionState.CONNECTED, b.pc.connectionState(), "the answerer stays connected");
        }
    }
}
