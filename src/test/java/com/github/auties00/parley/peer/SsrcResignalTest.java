package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The re-signaling of a sender whose SSRC an RFC 3550 collision changed: the connection asks for an offer with
/// `negotiationneeded`, and the offer announces the new SSRC in place of the old one. The backend is a fake whose
/// listener the test calls as the transport does when its RTP session resolves a collision.
@DisplayName("SSRC change re-signaling")
class SsrcResignalTest {
    private static final Pattern SSRC = Pattern.compile("a=ssrc:(\\d+) ");

    private static List<Long> ssrcs(String sdp) {
        return SSRC.matcher(sdp).results().map(match -> Long.parseLong(match.group(1))).distinct().toList();
    }

    @Test
    @DisplayName("a collision-driven SSRC change raises negotiationneeded and the next offer carries the new SSRC")
    void nextOfferCarriesNewSsrc() throws Exception {
        var a = Peers.peer();
        var b = Peers.peer();
        try {
            a.pc().addTrack(LocalTrack.audio("mic"), List.of());
            Peers.negotiate(a, b);
            var before = ssrcs(a.pc().localDescription().orElseThrow().sdp());
            assertEquals(1, before.size(), before.toString());
            var oldSsrc = before.getFirst();
            a.drain();
            var newSsrc = oldSsrc ^ 0x5A5A5A5AL;
            a.backend().listener.onSsrcChanged(a.pc().getSenders().getFirst(), oldSsrc, newSsrc);
            var needed = false;
            while (!needed) {
                var event = a.events().next(java.time.Duration.ofSeconds(5));
                if (event.isEmpty()) {
                    break;
                }
                needed = event.get() instanceof PeerConnectionEvent.NegotiationNeeded;
            }
            assertTrue(needed, "no negotiationneeded after the SSRC change");
            var offer = a.pc().createOffer();
            var after = ssrcs(offer.sdp());
            assertTrue(after.contains(newSsrc), "the offer does not announce the new SSRC: " + after);
            assertFalse(after.contains(oldSsrc), "the offer still announces the old SSRC: " + after);
            a.pc().setLocalDescription(offer);
            b.pc().setRemoteDescription(offer);
            var answer = b.pc().createAnswer();
            b.pc().setLocalDescription(answer);
            a.pc().setRemoteDescription(answer);
            assertTrue(ssrcs(a.pc().localDescription().orElseThrow().sdp()).contains(newSsrc));
        } finally {
            a.pc().close();
            b.pc().close();
        }
    }
}
