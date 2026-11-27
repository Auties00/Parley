package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 8866 section 9 and the attribute grammars it imports write every numeric SDP field (`port`, `sess-version`,
/// `bandwidth`, payload types, clock rates, SSRCs, ports, `ptime`) as `1*DIGIT`, the ASCII digits `0-9`; the parsers
/// read them with `Integer.parseInt` and `Long.parseLong`, which also take a leading `+` or `-` and any Unicode
/// decimal digit, so each parser checks for the ASCII digits first.
@DisplayName("SDP numeric fields accept only ASCII digits")
class SdpNumericFieldDigitsTest {
    @ParameterizedTest
    @ValueSource(strings = {
            "rtpmap:+96 VP8/90000", "rtpmap:٩٦ VP8/90000", "rtpmap:96 VP8/+90000",
            "rtpmap:111 opus/48000/+2", "fmtp:+96 apt=97", "rtcp-fb:+96 nack", "extmap:+1 urn:x",
            "ssrc:+1 cname:x", "ssrc:１ cname:x", "ssrc-group:FID +1 2", "sctp-port:+5000",
            "sctp-port:٥٠٠٠", "max-message-size:+262144", "ptime:+20", "maxptime:２０",
            "rtcp:+9 IN IP4 0.0.0.0", "rid:h send pt=+96"})
    @DisplayName("reads an attribute whose number has a sign or non-ASCII digits as invalid")
    void attributes(String text) {
        assertInstanceOf(SdpAttribute.Invalid.class, SdpAttribute.parse(text), text);
    }

    @ParameterizedTest
    @ValueSource(strings = {"+9", "٩", "-0"})
    @DisplayName("refuses an m= line whose port has a sign or non-ASCII digits")
    void mediaPort(String port) {
        assertThrows(SdpFormatException.class, () -> SessionDescription.parse(
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio " + port + " RTP/AVP 0\r\n"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"+96 96 VP8/90000", "96 96 VP8/+90000", "96 96 opus/48000/+2"})
    @DisplayName("leaves out a codec whose format, clock rate or channel count has a sign")
    void codec(String text) throws SdpFormatException {
        var parts = text.split(" ", 3);
        var section = SessionDescription.parse("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=video 9 RTP/AVP "
                + parts[0] + "\r\na=rtpmap:" + parts[1] + " " + parts[2] + "\r\n").media().getFirst();
        assertTrue(RtpCodec.of(section).isEmpty(), text);
    }

    @ParameterizedTest
    @ValueSource(strings = {"AS:+500", "AS:٥٠٠", "TIAS:５"})
    @DisplayName("reads a b= line whose value has a sign or non-ASCII digits as malformed")
    void bandwidth(String value) {
        assertTrue(Bandwidth.tryParse(value).isEmpty(), value);
    }

    @ParameterizedTest
    @ValueSource(strings = {"- 1 +2 IN IP4 127.0.0.1", "- 1 ٢ IN IP4 127.0.0.1"})
    @DisplayName("reads an o= line whose session version has a sign or non-ASCII digits as malformed")
    void origin(String value) {
        assertTrue(Origin.tryParse(value).isEmpty(), value);
    }
}
