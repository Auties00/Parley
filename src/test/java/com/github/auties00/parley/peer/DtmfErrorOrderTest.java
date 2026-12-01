package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the order of `insertDTMF`'s checks in webrtc-pc: the "determine if DTMF can be sent" state check throws
/// before the tone characters are checked.
@DisplayName("DTMF insertion error order")
class DtmfErrorOrderTest {
    @Test
    @DisplayName("an invalid tone on a sender that is not connected throws the state error")
    void stateBeforeCharacters() {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        var dtmf = sender.dtmf().orElseThrow();
        assertFalse(dtmf.canInsertDtmf());
        assertThrows(InvalidStateException.class, () -> dtmf.insertDtmf("X"));
        assertEquals("", dtmf.toneBuffer());
    }

    @Test
    @DisplayName("an invalid tone on a connected sender throws the character error")
    void charactersWhenConnected() {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var dtmf = sender.dtmf().orElseThrow();
        assertThrows(IllegalArgumentException.class, () -> dtmf.insertDtmf("X"));
        assertEquals("", dtmf.toneBuffer());
    }
}
