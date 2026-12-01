package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the encodings of a sender across a rollback: webrtc-pc restores only the encodings a rolled-back remote
/// offer replaced, so what `setParameters` set while an offer was pending stays set.
@DisplayName("rollback and the encodings the application set")
class RollbackSendParametersTest {
    @ParameterizedTest(name = "implicit rollback: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("keeps an encoding deactivated and capped by setParameters while a local offer was pending")
    void keepsSetParameters(boolean implicit) {
        var a = peer();
        var b = peer();
        var track = LocalTrack.video("cam");
        var sender = a.pc().addTrack(track, List.of());
        negotiate(a, b);
        sender.setPipeline(new PeerApiTest.RecordingSink(new CopyOnWriteArrayList<EncodedFrame>(), sender),
                sender.layers());
        assertTrue(track.isSending());
        a.pc().setLocalDescription(a.pc().createOffer());
        var parameters = sender.getParameters();
        sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst().withActive(false)
                .withMaxBitrate(123_000))));
        assertFalse(track.isSending());
        if (implicit) {
            var offer = b.pc().createOffer();
            b.pc().setLocalDescription(offer);
            a.pc().setRemoteDescription(offer);
            var answer = a.pc().createAnswer();
            a.pc().setLocalDescription(answer);
            b.pc().setRemoteDescription(answer);
        } else {
            a.pc().setLocalDescription(JsepDescription.rollback());
        }
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
        var encoding = sender.getParameters().encodings().getFirst();
        assertFalse(encoding.active(), "the rollback reactivated the encoding");
        assertEquals(OptionalLong.of(123_000), encoding.maxBitrate());
        assertFalse(track.isSending(), "the track sends again");
        a.pc().close();
        b.pc().close();
    }
}
