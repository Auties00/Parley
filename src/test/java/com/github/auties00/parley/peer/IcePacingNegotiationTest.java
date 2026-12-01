package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// The remote `a=ice-pacing` (RFC 8839 section 5.5) reaches the negotiated transport the ICE agent is configured
/// from.
@DisplayName("ice-pacing negotiation")
class IcePacingNegotiationTest {
    @Test
    @DisplayName("a remote session-level ice-pacing is carried into the negotiated transport; none leaves it empty")
    void remotePacing() {
        var offerer = peer();
        var answerer = peer();
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        var offer = offerer.pc().createOffer();
        offerer.pc().setLocalDescription(offer);
        var paced = offer.sdp().replaceFirst("t=0 0\r\n", "t=0 0\r\na=ice-pacing:100\r\n");
        answerer.pc().setRemoteDescription(JsepDescription.offer(paced));
        var answer = answerer.pc().createAnswer();
        answerer.pc().setLocalDescription(answer);
        assertEquals(Optional.of(Duration.ofMillis(100)),
                answerer.backend().last().transports().getFirst().remoteIcePacing());
        offerer.pc().setRemoteDescription(answer);
        assertEquals(Optional.empty(), offerer.backend().last().transports().getFirst().remoteIcePacing());
    }

    @Test
    @DisplayName("a malformed ice-pacing is ignored rather than failing the description")
    void malformedPacing() {
        var offerer = peer();
        var answerer = peer();
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        var offer = offerer.pc().createOffer();
        var paced = offer.sdp().replaceFirst("t=0 0\r\n", "t=0 0\r\na=ice-pacing:soon\r\n");
        answerer.pc().setRemoteDescription(JsepDescription.offer(paced));
        answerer.pc().setLocalDescription(answerer.pc().createAnswer());
        assertEquals(Optional.empty(), answerer.backend().last().transports().getFirst().remoteIcePacing());
    }
}
