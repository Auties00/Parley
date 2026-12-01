package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

/// The failure order of `setRemoteDescription`: a type that does not fit the signaling state is reported as
/// [InvalidStateException] before a malformed description is reported as [OperationErrorException], as the
/// webrtc-pc "set the session description" failure steps order them.
@DisplayName("remote description error order")
class RemoteDescriptionErrorOrderTest {
    private static final String GARBAGE = "garbage";

    @Test
    @DisplayName("a malformed answer in stable is refused for the state, not the syntax")
    void answerInStable() {
        var a = peer();
        assertThrowsExactly(InvalidStateException.class,
                () -> a.pc().setRemoteDescription(new JsepDescription(JsepType.ANSWER, GARBAGE)));
        assertThrowsExactly(InvalidStateException.class,
                () -> a.pc().setRemoteDescription(new JsepDescription(JsepType.PRANSWER, GARBAGE)));
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
    }

    @Test
    @DisplayName("a malformed answer in have-remote-offer and a malformed offer in have-local-pranswer are refused for the state")
    void wrongStates() {
        var a = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        var b = peer();
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        assertThrowsExactly(InvalidStateException.class,
                () -> b.pc().setRemoteDescription(new JsepDescription(JsepType.ANSWER, GARBAGE)));
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(new JsepDescription(JsepType.PRANSWER, answer.sdp()));
        assertEquals(SignalingState.HAVE_LOCAL_PRANSWER, b.pc().signalingState());
        assertThrowsExactly(InvalidStateException.class,
                () -> b.pc().setRemoteDescription(new JsepDescription(JsepType.OFFER, GARBAGE)));
        assertEquals(SignalingState.HAVE_LOCAL_PRANSWER, b.pc().signalingState());
    }

    @Test
    @DisplayName("a malformed description of a type that fits the state is still a syntax error")
    void syntaxInRightState() {
        var a = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().setLocalDescription(a.pc().createOffer());
        assertThrowsExactly(OperationErrorException.class,
                () -> a.pc().setRemoteDescription(new JsepDescription(JsepType.ANSWER, GARBAGE)));
        assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
        var b = peer();
        assertThrowsExactly(OperationErrorException.class,
                () -> b.pc().setRemoteDescription(new JsepDescription(JsepType.OFFER, GARBAGE)));
    }
}
