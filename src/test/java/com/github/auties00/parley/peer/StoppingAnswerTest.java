package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the answer to an offer that arrives while a transceiver is stopping but not stopped: webrtc-pc keeps such a
/// transceiver out of `createAnswer` (RFC 8843 section 7.3.3 forbids rejecting the offerer-tagged section), so its
/// section is answered `a=inactive` inside the BUNDLE group and the next local offer rejects it.
@DisplayName("answer of a stopping transceiver")
class StoppingAnswerTest {
    @Test
    @DisplayName("answers the offerer-tagged section of a stopping transceiver inactive, kept in the BUNDLE group")
    void inactiveInGroup() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        var stopping = b.pc().getTransceivers().getFirst();
        assertEquals(Optional.of("0"), stopping.mid());
        stopping.stop();
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        var parsed = Peers.parse(answer);
        var section = parsed.media().getFirst();
        assertFalse(section.isRejected(), "the offerer-tagged section is not rejected:\n" + answer.sdp());
        assertEquals(Optional.of("0"), section.mid());
        assertEquals(com.github.auties00.parley.sdp.MediaDirection.INACTIVE, parsed.direction(section));
        var group = parsed.attributes(SdpAttribute.Group.class).stream()
                .filter(candidate -> candidate.semantics().equals("BUNDLE")).findFirst().orElseThrow();
        assertEquals(List.of("0", "1"), group.mids());
        b.pc().setLocalDescription(answer);
        a.pc().setRemoteDescription(answer);
        assertTrue(b.pc().getTransceivers().contains(stopping), "the local answer leaves it stopping");
        assertFalse(stopping.currentDirection().equals(Optional.of(TransceiverDirection.STOPPED)));
        var next = b.pc().createOffer();
        assertTrue(Peers.parse(next).media().getFirst().isRejected(), "the next local offer rejects it");
        b.pc().setLocalDescription(next);
        a.pc().setRemoteDescription(next);
        a.pc().setLocalDescription(a.pc().createAnswer());
        b.pc().setRemoteDescription(a.pc().localDescription().orElseThrow());
        assertEquals(Optional.of(TransceiverDirection.STOPPED), stopping.currentDirection());
        assertFalse(b.pc().getTransceivers().contains(stopping));
    }
}
