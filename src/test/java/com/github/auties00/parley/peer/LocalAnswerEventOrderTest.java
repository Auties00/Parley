package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Duration;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the order of the events a local answer or provisional answer raises over real loopback transports:
/// webrtc-pc fires `signalingstatechange` while the description is set and queues the ICE agent's
/// `icegatheringstatechange` after it, so the signaling change comes first.
@DisplayName("local answer event order")
class LocalAnswerEventOrderTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @ParameterizedTest
    @EnumSource(value = JsepType.class, names = {"ANSWER", "PRANSWER"})
    @DisplayName("raises the signaling change of a local answer before the gathering change it starts")
    void signalingBeforeGathering(JsepType type) throws Exception {
        var configuration = Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build();
        try (var a = PeerConnection.create(configuration); var b = PeerConnection.create(configuration)) {
            a.addTransceiver(MediaKind.AUDIO);
            a.setLocalDescription(a.createOffer());
            var events = b.events();
            b.setRemoteDescription(a.pendingLocalDescription().orElseThrow());
            var answer = b.createAnswer();
            b.setLocalDescription(type == JsepType.ANSWER ? answer : JsepDescription.pranswer(answer.sdp()));
            var expected = new PeerConnectionEvent.SignalingStateChanged(type == JsepType.ANSWER
                    ? SignalingState.STABLE : SignalingState.HAVE_LOCAL_PRANSWER);
            var gathering = new PeerConnectionEvent.IceGatheringStateChanged(IceGatheringState.GATHERING);
            var seen = new ArrayList<PeerConnectionEvent>();
            while (!seen.contains(gathering)) {
                var event = events.next(TIMEOUT);
                assertTrue(event.isPresent(), "no gathering change after " + seen);
                seen.add(event.get());
            }
            assertTrue(seen.contains(expected) && seen.indexOf(expected) < seen.indexOf(gathering),
                    "the signaling change comes first: " + seen);
        }
    }
}
