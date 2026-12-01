package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 9429 section 5.3.1 has every media section of an answer carry an `a=mid` line "if and only if present in the
/// offer"; the tags RFC 9429 section 5.10 has the answerer generate for an offer without them stay internal.
@DisplayName("an answer to an offer without a=mid")
class AnswerMidWithoutOfferedMidTest {
    @Test
    @DisplayName("carries no a=mid line, created or applied, and is applied with the generated mids")
    void noMid() {
        var offerer = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        offerer.pc().addTransceiver(MediaKind.VIDEO);
        var legacy = String.join("\r\n", offerer.pc().createOffer().sdp().lines()
                .filter(line -> !line.startsWith("a=mid:") && !line.startsWith("a=group:")).toList()) + "\r\n";
        var answerer = peer();
        answerer.pc().setRemoteDescription(JsepDescription.offer(legacy));
        var answer = answerer.pc().createAnswer();
        answerer.pc().setLocalDescription(answer);
        assertEquals(0, answer.sdp().lines().filter(line -> line.startsWith("a=mid:")).count(), answer.sdp());
        var applied = answerer.pc().localDescription().orElseThrow().sdp();
        assertEquals(0, applied.lines().filter(line -> line.startsWith("a=mid:")).count(), applied);
        assertEquals(SignalingState.STABLE, answerer.pc().signalingState());
        assertEquals(2, answerer.pc().getTransceivers().stream()
                .filter(transceiver -> transceiver.mid().isPresent()).count());
    }
}
