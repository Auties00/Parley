package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that [SessionDescription#parse(String)] keeps trailing white space in line values, so that
/// [SessionDescription#encode()] reproduces the text: the session name `s= ` (a single space, the form RFC 8866
/// recommends for a session without a name) must not become the empty `s=` line RFC 8866 forbids.
@DisplayName("verbatim lines of a parsed session description")
class SessionDescriptionVerbatimTest {
    private static final String HEAD = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n";

    @Test
    @DisplayName("encodes the single-space session name back as s= with its space, never an empty s= line")
    void spaceSessionName() throws SdpFormatException {
        var text = HEAD + "s= \r\nt=0 0\r\n";
        var parsed = SessionDescription.parse(text);
        assertEquals(" ", parsed.lines().get(2).value(), "the session name");
        assertEquals(text, parsed.encode());
    }

    @Test
    @DisplayName("keeps the trailing blanks of a media-level attribute value")
    void trailingBlanks() throws SdpFormatException {
        var text = HEAD + "s=-\r\nt=0 0\r\nm=audio 9 RTP/AVP 0\r\na=x-note:two words  \r\n";
        assertEquals(text, SessionDescription.parse(text).encode());
    }
}
