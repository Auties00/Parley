package com.github.auties00.parley.it;

import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 8840 section 8.1 lets `a=end-of-candidates` stand at the session level, where "this indication applies to the
/// whole session". A remote description that ends its candidates there is read as one that never ended them: the
/// transport keeps waiting for more remote candidates, so `iceConnectionState` stops at `CONNECTED` and never reaches
/// `COMPLETED`, which it reaches with the same description when the attribute is written per media section.
@DisplayName("a remote description with a session-level a=end-of-candidates")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SessionLevelEndOfCandidatesTest {
    /// {@return `sdp` with its media-level `a=end-of-candidates` lines moved to one session-level line}
    private static String sessionLevel(String sdp) {
        var lines = sdp.lines().filter(line -> !line.equals("a=end-of-candidates")).toList();
        var result = new StringBuilder();
        for (var line : lines) {
            result.append(line).append("\r\n");
            if (line.startsWith("t=")) {
                result.append("a=end-of-candidates\r\n");
            }
        }
        return result.toString();
    }

    @ParameterizedTest(name = "media-level end-of-candidates moved to the session level: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("ends the peer's candidates, so the offerer's ICE completes")
    void completes(boolean moved) throws Exception {
        try (var a = Loopback.peer(); var b = Loopback.peer()) {
            a.pc.addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc.setLocalDescription(a.pc.createOffer());
            b.pc.setRemoteDescription(a.gatheredDescription());
            b.pc.setLocalDescription(b.pc.createAnswer());
            var answer = b.gatheredDescription().sdp();
            assertEquals(true, answer.contains("a=end-of-candidates"), "the gathered answer ends its candidates");
            a.pc.setRemoteDescription(JsepDescription.answer(moved ? sessionLevel(answer) : answer));
            var deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
            while (a.pc.iceConnectionState() != IceTransportState.COMPLETED && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(IceTransportState.COMPLETED, a.pc.iceConnectionState(), "the offerer's ICE state");
        }
    }
}
