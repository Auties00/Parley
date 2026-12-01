package com.github.auties00.parley.peer;

import com.github.auties00.parley.sdp.BrowserFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

/// RFC 8841 section 6.2 writes the value of `a=max-message-size` as `1*DIGIT` with no upper bound; a value beyond
/// the largest signed 64-bit value saturates instead of making the critical attribute, and the offer, malformed.
@DisplayName("a=max-message-size beyond 63 bits")
class MaxMessageSizeBeyondLongTest {
    @Test
    @DisplayName("accepts an offer whose a=max-message-size exceeds the largest signed 64-bit value")
    void hugeValue() {
        var offer = BrowserFixtures.CHROME_OFFER.replace("a=max-message-size:262144",
                "a=max-message-size:99999999999999999999");
        var answerer = peer();
        assertDoesNotThrow(() -> answerer.pc().setRemoteDescription(JsepDescription.offer(offer)));
        assertDoesNotThrow(() -> answerer.pc().setLocalDescription(answerer.pc().createAnswer()));
    }
}
