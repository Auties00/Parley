package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A sender whose SSRC an RFC 3550 collision replaced while a remote simulcast offer was pending must not go back
/// to the colliding SSRC when that offer is rolled back: the rollback restores the ridless encoding of the stable
/// snapshot on the source the collision chose.
@DisplayName("rollback of a remote simulcast offer and an SSRC collision")
class RollbackRestoresCollidedSsrcTest {
    private static final Pattern SSRC = Pattern.compile("a=ssrc:([0-9]+) ");

    private static List<Long> ssrcs(String sdp) {
        return SSRC.matcher(sdp).results().map(match -> Long.parseLong(match.group(1))).distinct().toList();
    }

    @Test
    @DisplayName("the next offer announces the SSRC the collision chose, never the colliding one")
    void keepsCollisionSsrc() {
        var a = Peers.peer();
        var b = Peers.peer();
        try {
            var sender = b.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
            Peers.negotiate(b, a);
            var before = ssrcs(b.pc().localDescription().orElseThrow().sdp());
            var oldSsrc = sender.layers().getFirst().ssrc();
            assertTrue(before.contains(oldSsrc), before.toString());
            // A asks to receive simulcast in its next offer, as a Chrome-like receiver can
            var offer = a.pc().createOffer().sdp();
            var video = offer.indexOf("m=video");
            var insertAt = offer.indexOf("a=mid:", video);
            insertAt = offer.indexOf("\r\n", insertAt) + 2;
            var munged = offer.substring(0, insertAt)
                    + "a=rid:q recv\r\na=rid:h recv\r\na=simulcast:recv q;h\r\n" + offer.substring(insertAt);
            b.pc().setRemoteDescription(JsepDescription.offer(munged));
            assertEquals(2, sender.layers().size(), "the remote offer proposes simulcast");
            assertEquals(oldSsrc, sender.layers().getFirst().ssrc());
            // The RTP session resolves a collision on the first layer's SSRC while the offer is pending
            var newSsrc = oldSsrc ^ 0x5A5A5A5AL;
            b.backend().listener.onSsrcChanged(sender, oldSsrc, newSsrc);
            assertEquals(newSsrc, sender.layers().getFirst().ssrc());
            b.pc().setRemoteDescription(JsepDescription.rollback());
            assertEquals(1, sender.layers().size());
            assertEquals(newSsrc, sender.layers().getFirst().ssrc(),
                    "the rollback brought back the SSRC that collided");
            var next = ssrcs(b.pc().createOffer().sdp());
            assertFalse(next.contains(oldSsrc), "the next offer announces the colliding SSRC: " + next);
        } finally {
            a.pc().close();
            b.pc().close();
        }
    }
}
