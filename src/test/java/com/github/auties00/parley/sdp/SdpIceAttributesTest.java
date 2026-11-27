package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The RFC 8839 `a=ice-pacing` and `a=remote-candidates` attributes, and the lossless round trip of the video
/// attributes the package keeps as written (`a=framerate`, RFC 6236 `a=imageattr`).
@DisplayName("ICE and video SDP attributes")
class SdpIceAttributesTest {
    @Test
    @DisplayName("ice-pacing parses, writes back and rejects values outside 1 to 10 digits")
    void icePacing() {
        assertEquals(new SdpAttribute.IcePacing(100), SdpAttribute.parse("ice-pacing:100"));
        assertEquals("a=ice-pacing:100", SdpAttribute.parse("ice-pacing:100").toLine().toString());
        assertEquals(new SdpAttribute.IcePacing(9_999_999_999L), SdpAttribute.parse("ice-pacing:9999999999"));
        for (var bad : List.of("ice-pacing:", "ice-pacing:-5", "ice-pacing:+5", "ice-pacing:12345678901",
                "ice-pacing:1.5", "ice-pacing:fast", "ice-pacing")) {
            assertInstanceOf(SdpAttribute.Invalid.class, SdpAttribute.parse(bad), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> new SdpAttribute.IcePacing(-1));
        assertThrows(IllegalArgumentException.class, () -> new SdpAttribute.IcePacing(10_000_000_000L));
    }

    @Test
    @DisplayName("remote-candidates parses component, address and port triples and writes them back")
    void remoteCandidates() {
        var attribute = SdpAttribute.parse("remote-candidates:1 192.0.2.3 45664 2 2001:db8::1 45665");
        var expected = new SdpAttribute.RemoteCandidates(List.of(
                new SdpAttribute.RemoteCandidates.RemoteCandidate(1, "192.0.2.3", 45664),
                new SdpAttribute.RemoteCandidates.RemoteCandidate(2, "2001:db8::1", 45665)));
        assertEquals(expected, attribute);
        assertEquals(Optional.of("1 192.0.2.3 45664 2 2001:db8::1 45665"), attribute.attributeValue());
        assertEquals(expected, SdpAttribute.parse(attribute.toLine()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"remote-candidates:", "remote-candidates:1 192.0.2.3", "remote-candidates:0 a 1",
            "remote-candidates:257 a 1", "remote-candidates:1 a 65536", "remote-candidates:1 a -1",
            "remote-candidates:x a 1", "remote-candidates:1 a 1 2", "remote-candidates:0001 a 1",
            "remote-candidates:1 a 999999"})
    @DisplayName("remote-candidates with a malformed value becomes Invalid")
    void malformedRemoteCandidates(String text) {
        assertInstanceOf(SdpAttribute.Invalid.class, SdpAttribute.parse(text));
    }

    @Test
    @DisplayName("remote candidates validate their components")
    void remoteCandidateValidation() {
        assertThrows(IllegalArgumentException.class, () -> new SdpAttribute.RemoteCandidates(List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new SdpAttribute.RemoteCandidates.RemoteCandidate(1, "a b", 1));
        assertThrows(IllegalArgumentException.class,
                () -> new SdpAttribute.RemoteCandidates.RemoteCandidate(1, "", 1));
    }

    @Test
    @DisplayName("a description with ice-pacing, remote-candidates, framerate and imageattr round-trips byte for byte")
    void roundTrip() throws SdpFormatException {
        var sdp = """
                v=0\r
                o=- 1 2 IN IP4 127.0.0.1\r
                s=-\r
                t=0 0\r
                a=ice-pacing:75\r
                m=video 9 UDP/TLS/RTP/SAVPF 96\r
                c=IN IP4 0.0.0.0\r
                a=mid:0\r
                a=rtpmap:96 VP8/90000\r
                a=framerate:29.97\r
                a=imageattr:96 send [x=[480:16:800],y=[320:16:640],par=[1.2-1.3],q=0.6] [x=[176:8:208],y=[144:8:176],par=[1.2-1.3]] recv *\r
                a=remote-candidates:1 192.0.2.3 45664\r
                """;
        var parsed = SessionDescription.parse(sdp);
        assertEquals(sdp, parsed.encode());
        assertEquals(Optional.of(new SdpAttribute.IcePacing(75)), parsed.attribute(SdpAttribute.IcePacing.class));
        var video = parsed.media().getFirst();
        assertEquals(1, video.attributes(SdpAttribute.RemoteCandidates.class).size());
        var framerate = video.typedAttributes().stream().filter(attribute -> attribute.attributeName()
                .equals("framerate")).findFirst().orElseThrow();
        assertEquals(new SdpAttribute.Other("framerate", Optional.of("29.97")), framerate);
        var imageattr = video.typedAttributes().stream().filter(attribute -> attribute.attributeName()
                .equals("imageattr")).findFirst().orElseThrow();
        assertEquals("a=imageattr:96 send [x=[480:16:800],y=[320:16:640],par=[1.2-1.3],q=0.6] "
                + "[x=[176:8:208],y=[144:8:176],par=[1.2-1.3]] recv *", imageattr.toLine().toString());
        assertEquals(sdp, SessionDescription.parse(parsed.encode()).encode());
    }
}
