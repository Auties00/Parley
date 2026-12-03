package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.negotiate;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.assertFrames;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.audioWriter;

/// A call whose only transceiver is stopped and replaced by a new one in the same offer: the new section takes over
/// the BUNDLE tag, and the media of the new track must reach the peer over the transport the offer announced for it.
@DisplayName("a new section replacing the whole BUNDLE group")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReplacedTaggedSectionTransportTest {
    @Test
    @DisplayName("media of a transceiver added while the only one is stopped reaches the peer")
    void replacedSectionCarriesMedia() throws Exception {
        try (var a = peer(); var b = peer()) {
            var first = LocalTrack.audio("first");
            a.pc.addTrack(first, List.of("s"));
            connect(a, b);
            var firstRemote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = audioWriter(first)) {
                assertFrames(firstRemote, 5);
            }
            a.pc.getTransceivers().getFirst().stop();
            var second = LocalTrack.audio("second");
            a.pc.addTrack(second, List.of("s"));
            negotiate(a, b);
            var secondRemote = b.await(PeerConnectionEvent.Track.class,
                    event -> event.receiver().track() != firstRemote).receiver().track();
            try (var _ = audioWriter(second)) {
                assertFrames(secondRemote, 5);
            }
        }
    }
}
