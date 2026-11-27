package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 8866 writes a `b=` value as `1*DIGIT` with no upper bound, so a value above 2^63-1 is a well-formed line that
/// reads as [Long#MAX_VALUE] rather than a malformed one a smaller `b=AS` line beside it would replace.
class BandwidthBeyondLongTest {
    private static final String SDP = """
            v=0
            o=- 1 1 IN IP4 127.0.0.1
            s=-
            t=0 0
            m=video 9 UDP/TLS/RTP/SAVPF 96
            c=IN IP4 0.0.0.0
            b=TIAS:99999999999999999999
            b=AS:100
            a=mid:0
            a=rtpmap:96 VP8/90000
            """;

    @Test
    @DisplayName("a b= line whose value exceeds 2^63-1 is kept and saturates at Long.MAX_VALUE")
    void hugeValueIsWellFormed() throws SdpFormatException {
        var section = SessionDescription.parse(SDP).media().getFirst();
        var types = section.bandwidths().stream().map(Bandwidth::type).toList();
        assertEquals(List.of(Bandwidth.TIAS, Bandwidth.AS), types);
        assertEquals(Long.MAX_VALUE, section.bandwidths().getFirst().bitsPerSecond().orElseThrow());
    }

    @Test
    @DisplayName("parse saturates a value beyond 2^63-1 and still rejects a non-digit value")
    void parseSaturates() {
        assertEquals(new Bandwidth(Bandwidth.AS, Long.MAX_VALUE), Bandwidth.parse("AS:99999999999999999999"));
        assertEquals(new Bandwidth(Bandwidth.AS, Long.MAX_VALUE), Bandwidth.parse("AS:9223372036854775808"));
        assertEquals(new Bandwidth(Bandwidth.AS, Long.MAX_VALUE), Bandwidth.parse("AS:9223372036854775807"));
        assertEquals(Optional.empty(), Bandwidth.tryParse("AS:-1"));
    }
}
