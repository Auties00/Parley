package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the clamping of the inter-tone gap that webrtc-pc `insertDTMF` applies at both ends.
@DisplayName("DTMF inter-tone gap")
class DtmfGapTest {
    @Test
    @DisplayName("clamps the gap to 30 to 6000 ms")
    void clampsGap() {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var dtmf = sender.dtmf().orElseThrow();
        assertTrue(dtmf.canInsertDtmf());
        dtmf.insertDtmf("1", Duration.ofMillis(100), Duration.ofHours(1));
        // W3C insertDTMF: the gap is clamped to at least 30 ms and at most 6000 ms
        assertEquals(Duration.ofMillis(6000), dtmf.interToneGap());
        assertEquals(Duration.ofMillis(6000), DtmfSender.MAX_GAP);
        dtmf.insertDtmf("1", Duration.ofMillis(100), Duration.ofMillis(1));
        assertEquals(Duration.ofMillis(30), dtmf.interToneGap());
        dtmf.insertDtmf("1", Duration.ofMillis(100), Duration.ofMillis(500));
        assertEquals(Duration.ofMillis(500), dtmf.interToneGap());
        dtmf.insertDtmf("");
    }
}
