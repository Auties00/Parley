package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks the `m=` line round trip [SessionDescription] documents: the line is encoded back from its tokens with
/// single spaces and without a port count, while the lines around it stay verbatim.
@DisplayName("m= lines of a parsed session description")
class MediaLineRoundTripTest {
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "audio  9 RTP/AVP 0|audio 9 RTP/AVP 0",
            "audio\t9\tRTP/AVP\t0|audio 9 RTP/AVP 0",
            "'audio 9 RTP/AVP 0 '|audio 9 RTP/AVP 0",
            "audio 49170/2 RTP/AVP 0|audio 49170 RTP/AVP 0"
    })
    @DisplayName("encodes an m= line back from its tokens, single-spaced and without a port count")
    void normalized(String value, String encoded) throws SdpFormatException {
        var head = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n";
        var tail = "a=x-note:two words \r\n";
        var text = head + "m=" + value + "\r\n" + tail;
        assertEquals(head + "m=" + encoded + "\r\n" + tail, SessionDescription.parse(text).encode());
    }
}
