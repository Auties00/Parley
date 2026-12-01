package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the final tone change of an empty insertion: webrtc-pc's `insertDTMF` aborts on an empty buffer before it
/// schedules a playout task, so only a playout task already scheduled (a tone playing) raises it.
@DisplayName("DTMF empty insertion")
class DtmfEmptyInsertTest {
    @Test
    @DisplayName("an empty insertion on an idle sender raises no tone change")
    void idle() throws InterruptedException {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var dtmf = sender.dtmf().orElseThrow();
        try (var events = dtmf.events()) {
            dtmf.insertDtmf("");
            dtmf.insertDtmf("");
            assertEquals(Optional.empty(), events.next(Duration.ofMillis(500)), "a tone change without a playout");
        }
        assertEquals("", dtmf.toneBuffer());
    }

    @Test
    @DisplayName("an empty insertion while a tone plays raises the final tone change once")
    void playing() throws InterruptedException {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var dtmf = sender.dtmf().orElseThrow();
        try (var events = dtmf.events()) {
            dtmf.insertDtmf(",1");
            assertEquals(Optional.of(new DtmfSender.ToneChange(Optional.of(','))), events.next(Duration.ofSeconds(5)));
            dtmf.insertDtmf("");
            var last = events.next(Duration.ofSeconds(5));
            assertTrue(last.isPresent(), "no final tone change");
            assertEquals(new DtmfSender.ToneChange(Optional.empty()), last.get());
            assertEquals(Optional.empty(), events.next(Duration.ofMillis(300)), "more than one final tone change");
        }
    }
}
