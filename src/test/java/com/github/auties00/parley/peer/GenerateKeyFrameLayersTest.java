package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the checks of the webrtc-encoded-transform "generate key frame algorithm" `RtpSender.generateKeyFrame`
/// follows: an audio sender refuses it, and only the active layers of a video sender are asked for a key frame.
///
/// @spec https://www.w3.org/TR/webrtc-encoded-transform/ WebRTC Encoded Transform
@DisplayName("generateKeyFrame and the layers it asks")
class GenerateKeyFrameLayersTest {
    /// {@return the key frame requests `events` holds now}
    private static List<Optional<String>> requests(com.github.auties00.parley.event.EventStream<LocalTrackEvent> events)
            throws InterruptedException {
        var result = new ArrayList<Optional<String>>();
        while (true) {
            var event = events.next(Duration.ofMillis(100));
            if (event.isEmpty()) {
                return result;
            }
            if (event.get() instanceof LocalTrackEvent.KeyFrameRequested(var rid)) {
                result.add(rid);
            }
        }
    }

    @Test
    @DisplayName("an audio sender refuses generateKeyFrame with InvalidStateException and raises no request")
    void audioSender() throws Exception {
        var peer = Peers.peer();
        try {
            var track = LocalTrack.audio("mic");
            var events = track.events();
            var sender = peer.pc().addTrack(track, "s");
            assertThrows(InvalidStateException.class, sender::generateKeyFrame);
            assertEquals(List.of(), requests(events));
        } finally {
            peer.pc().close();
        }
    }

    @Test
    @DisplayName("generateKeyFrame asks only the active encodings of a video sender and refuses an inactive rid")
    void inactiveLayer() throws Exception {
        var peer = Peers.peer();
        try {
            var track = LocalTrack.video("cam");
            var events = track.events();
            var sender = peer.pc().addTransceiver(track, TransceiverInit.builder().sendEncodings(List.of(
                    Encoding.ofRid("h"), Encoding.ofRid("l"))).build()).sender();
            var parameters = sender.getParameters();
            sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst(),
                    parameters.encodings().getLast().withActive(false))));
            requests(events);
            sender.generateKeyFrame();
            assertEquals(List.of(Optional.of("h")), requests(events));
            assertThrows(InvalidStateException.class, () -> sender.generateKeyFrame("l"));
            assertEquals(List.of(), requests(events));
        } finally {
            peer.pc().close();
        }
    }
}
