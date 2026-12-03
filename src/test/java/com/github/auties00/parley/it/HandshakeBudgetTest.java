package com.github.auties00.parley.it;

import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.peer.IceCandidateInit;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.stream.Collectors;

import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the handshake timeout as one budget for ICE connectivity and the DTLS handshake together.
///
/// The candidates are withheld from both descriptions and trickled late, so ICE connects only after part of the budget
/// has passed, and the answer the offerer applies names the same DTLS role the answerer took, so both sides wait for a
/// handshake neither starts.
@DisplayName("handshake timeout")
class HandshakeBudgetTest {
    /// The configured handshake timeout.
    private static final Duration TIMEOUT = Duration.ofSeconds(4);
    /// How long the candidates are withheld.
    private static final Duration ICE_DELAY = Duration.ofMillis(2500);

    /// {@return the candidate lines of a description, without their `a=` prefix}
    private static List<String> candidates(JsepDescription description) {
        return description.sdp().lines().filter(line -> line.startsWith("a=candidate:"))
                .map(line -> line.substring(2)).toList();
    }

    /// {@return the SDP of a description without its candidates and end-of-candidates lines}
    private static String withoutCandidates(String sdp) {
        return sdp.lines().filter(line -> !line.startsWith("a=candidate:") && !line.equals("a=end-of-candidates"))
                .collect(Collectors.joining("\r\n", "", "\r\n"));
    }

    @Test
    @DisplayName("fails the transport once ICE plus a stalled DTLS handshake exceed the timeout together")
    void sharedBudget() throws Exception {
        try (var a = peer(builder -> builder.handshakeTimeout(TIMEOUT)); var b = peer()) {
            a.pc.createDataChannel("budget");
            var start = System.nanoTime();
            a.pc.setLocalDescription(a.pc.createOffer());
            var offer = a.gatheredDescription();
            b.pc.setRemoteDescription(JsepDescription.offer(withoutCandidates(offer.sdp())));
            b.pc.setLocalDescription(b.pc.createAnswer());
            var answer = b.gatheredDescription();
            var sdp = withoutCandidates(answer.sdp());
            sdp = sdp.contains("a=setup:active") ? sdp.replace("a=setup:active", "a=setup:passive")
                    : sdp.replace("a=setup:passive", "a=setup:active");
            a.pc.setRemoteDescription(JsepDescription.answer(sdp));
            Thread.sleep(ICE_DELAY.toMillis());
            for (var candidate : candidates(answer)) {
                a.pc.addIceCandidate(IceCandidateInit.of(candidate, "0"));
            }
            for (var candidate : candidates(offer)) {
                b.pc.addIceCandidate(IceCandidateInit.of(candidate, "0"));
            }
            a.await(PeerConnectionEvent.IceConnectionStateChanged.class,
                    event -> event.state() == IceTransportState.CONNECTED);
            a.awaitState(PeerConnectionState.FAILED);
            var elapsed = Duration.ofNanos(System.nanoTime() - start);
            assertTrue(elapsed.compareTo(TIMEOUT.plusMillis(1500)) < 0,
                    "the transport failed after " + elapsed + ", not within the " + TIMEOUT + " budget");
            assertTrue(elapsed.compareTo(TIMEOUT.minusMillis(500)) > 0, "the transport failed early: " + elapsed);
        }
    }
}
