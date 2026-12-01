package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/// Covers an offer with several `m=application` sections: a connection runs one SCTP association, so the answer
/// accepts the first data section and rejects the others, and the association runs on the accepted one.
@DisplayName("one data section per connection")
class SingleDataSectionTest {
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    @DisplayName("answers the first data section and rejects every later one")
    void rejectsLaterDataSections(boolean bundled) {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().createDataChannel("x");
        var sdp = a.pc().createOffer().sdp();
        var start = sdp.indexOf("m=application");
        var data = sdp.substring(start);
        var copy = data.replace("a=mid:1", "a=mid:7");
        var offer = sdp + copy;
        offer = bundled ? offer.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0 1 7")
                : offer.replaceAll("a=group:BUNDLE[^\r\n]*\r\n", "");
        b.pc().setRemoteDescription(JsepDescription.offer(offer));
        var answer = b.pc().createAnswer();
        var sections = parse(answer).media();
        assertEquals(3, sections.size());
        assertNotEquals(0, sections.get(1).port(), answer.sdp());
        assertEquals(0, sections.get(2).port(), "the second data section is rejected: " + answer.sdp());
        b.pc().setLocalDescription(answer);
        var negotiated = b.backend().last().data().orElseThrow();
        assertEquals("1", negotiated.mid());
        assertEquals(bundled ? "0" : "1", negotiated.transportId());
    }
}
