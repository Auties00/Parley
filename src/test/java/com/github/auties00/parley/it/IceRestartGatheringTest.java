package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.JsepDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Pins `PeerConnection.awaitIceGatheringComplete` to its contract across ICE restarts: once it returns `true`, the
/// local description holds the candidates of the new credentials. A non-trickle application (and every browser
/// interop scenario that restarts ICE) sends the description it reads right then.
@DisplayName("gathering after an ICE restart")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class IceRestartGatheringTest {
    /// Restarts per side: the defect is a race, which most runs hit within a few restarts.
    private static final int RESTARTS = 25;

    @Test
    @DisplayName("returns only once the local description holds the new generation's candidates")
    void descriptionHoldsCandidates() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.pc.createDataChannel("restarts");
            connect(a, b);
            var failures = new StringBuilder();
            for (var restart = 0; restart < RESTARTS; restart++) {
                a.pc.restartIce();
                a.pc.setLocalDescription(a.pc.createOffer());
                assertTrue(a.pc.awaitIceGatheringComplete(Loopback.TIMEOUT));
                var offer = a.pc.localDescription().orElseThrow();
                check("offer " + restart, offer, failures);
                b.pc.setRemoteDescription(offer);
                b.pc.setLocalDescription(b.pc.createAnswer());
                assertTrue(b.pc.awaitIceGatheringComplete(Loopback.TIMEOUT));
                var answer = b.pc.localDescription().orElseThrow();
                check("answer " + restart, answer, failures);
                a.pc.setRemoteDescription(b.gatheredDescription());
            }
            assertTrue(failures.isEmpty(), "descriptions without candidates of their credentials:\n" + failures);
        }
    }

    /// Records `description` when no candidate carries its `a=ice-ufrag`.
    private static void check(String name, JsepDescription description, StringBuilder failures) {
        var sdp = description.sdp();
        var ufrag = sdp.lines().filter(line -> line.startsWith("a=ice-ufrag:")).findFirst().orElseThrow()
                .substring("a=ice-ufrag:".length());
        var candidates = sdp.lines().filter(line -> line.startsWith("a=candidate:")).toList();
        if (candidates.isEmpty() || candidates.stream().noneMatch(line -> line.endsWith(" ufrag " + ufrag))) {
            failures.append(name).append(": ufrag ").append(ufrag).append(", candidates ").append(candidates)
                    .append('\n');
        }
    }
}
