package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the secrets of a remote description: a malformed `a=ice-pwd` fails `setRemoteDescription` without the
/// password in the message an application may log.
@DisplayName("secrets in remote description failures")
class SecretRedactionTest {
    @Test
    @DisplayName("leaves a malformed ICE password out of the setRemoteDescription failure")
    void icePasswordNotEchoed() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        var offer = a.pc().createOffer();
        var munged = offer.sdp().replaceAll("a=ice-pwd:[^\r\n]*", "a=ice-pwd:SENTINEL PASSWORD");
        assertNotEquals(offer.sdp(), munged);
        var failure = assertThrows(RuntimeException.class,
                () -> b.pc().setRemoteDescription(new JsepDescription(JsepType.OFFER, munged)));
        assertTrue(failure.getMessage().contains("ice-pwd"), failure.getMessage());
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            assertFalse(String.valueOf(cause.getMessage()).contains("SENTINEL"), cause.toString());
        }
    }
}
