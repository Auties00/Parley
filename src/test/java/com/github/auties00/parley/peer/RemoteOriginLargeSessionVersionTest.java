package com.github.auties00.parley.peer;

import com.github.auties00.parley.sdp.BrowserFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 8866 section 9 writes the session version of the `o=` line as `sess-version = 1*DIGIT`, a decimal of any
/// length that section 5.2 recommends be an NTP timestamp; Parley reads it as a signed 64-bit value and refuses a
/// valid offer whose version does not fit as "not a session description".
@DisplayName("o= session versions beyond 63 bits")
class RemoteOriginLargeSessionVersionTest {
    private static String withVersion(String version) {
        return BrowserFixtures.CHROME_OFFER.replace("o=- 4611731400430051336 2 IN IP4 127.0.0.1",
                "o=- 4611731400430051336 " + version + " IN IP4 127.0.0.1");
    }

    @Test
    @DisplayName("accepts an offer whose session version is the largest unsigned 64-bit value")
    void unsigned64() {
        var answerer = peer();
        assertDoesNotThrow(() -> answerer.pc().setRemoteDescription(
                JsepDescription.offer(withVersion("18446744073709551615"))));
        assertEquals(SignalingState.HAVE_REMOTE_OFFER, answerer.pc().signalingState());
    }

    @Test
    @DisplayName("accepts an offer whose session version is one past the largest signed 64-bit value")
    void signed64PlusOne() {
        var answerer = peer();
        assertDoesNotThrow(() -> answerer.pc().setRemoteDescription(
                JsepDescription.offer(withVersion("9223372036854775808"))));
    }
}
