package com.github.auties00.parley.peer;

import com.github.auties00.parley.rtp.session.RtcpConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.util.List;
import java.util.OptionalLong;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the RTCP parameters a remote description sets: `a=rtcp-fb:... trr-int` (RFC 4585) and the `b=RS` and
/// `b=RR` RTCP bandwidth (RFC 3556), within the bounds RFC 8834 section 7 has an endpoint keep.
@DisplayName("remote RTCP parameters")
class RtcpParametersTest {
    /// {@return the negotiation `a` completes after an answer edited by `edit`}
    private static Negotiated negotiated(java.util.function.UnaryOperator<String> edit) {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        a.pc().addTrack(LocalTrack.video("cam"), List.of());
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        a.pc().setRemoteDescription(JsepDescription.answer(edit.apply(answer.sdp())));
        return a.backend().last();
    }

    @Test
    @DisplayName("feeds the peer's trr-int and RS/RR into the session's RTCP configuration")
    void applied() {
        var result = negotiated(sdp -> sdp
                .replaceFirst("(c=IN IP[46] [^\r]*\r\n)", "$1b=RS:2000\r\nb=RR:6000\r\n")
                .replaceFirst("a=mid:0\r\n", "a=mid:0\r\na=rtcp-fb:* trr-int 3000\r\n")
                .replaceFirst("a=mid:1\r\n", "a=mid:1\r\na=rtcp-fb:* trr-int 1000\r\n"));
        var media = result.media();
        assertEquals(Duration.ofSeconds(3), media.get(0).trrInterval());
        assertEquals(OptionalLong.of(8000), media.get(0).rtcpBandwidth());
        assertEquals(Duration.ofSeconds(1), media.get(1).trrInterval());
        assertEquals(OptionalLong.empty(), media.get(1).rtcpBandwidth());
        var rtcp = TransportBackend.rtcpConfig(media);
        assertEquals(Duration.ofSeconds(3), rtcp.trrInterval(), "the longest of the bundled sections");
        assertEquals(160_000, rtcp.sessionBandwidthBps(), "RTCP takes 5% of the session");
    }

    @Test
    @DisplayName("keeps WebRTC's defaults when the peer sets neither")
    void defaults() {
        var rtcp = TransportBackend.rtcpConfig(negotiated(sdp -> sdp).media());
        assertEquals(RtcpConfig.webrtc().trrInterval(), rtcp.trrInterval());
        assertEquals(RtcpConfig.webrtc().sessionBandwidthBps(), rtcp.sessionBandwidthBps());
    }

    @ParameterizedTest
    @CsvSource({"0, 0, 0", "100, 200, 0", "0, 6000, 6000", "1000, 0, 1000", "20000, 1, 20001"})
    @DisplayName("ignores an RTCP bandwidth that would stretch the reports and a trr-int over five seconds")
    void bounds(long rs, long rr, long expected) {
        var result = negotiated(sdp -> sdp
                .replaceFirst("(c=IN IP[46] [^\r]*\r\n)", "$1b=RS:" + rs + "\r\nb=RR:" + rr + "\r\n")
                .replaceFirst("a=mid:0\r\n", "a=mid:0\r\na=rtcp-fb:* trr-int 6000\r\n"));
        var media = result.media().getFirst();
        assertEquals(expected == 0 ? OptionalLong.empty() : OptionalLong.of(expected), media.rtcpBandwidth());
        assertEquals(Duration.ZERO, media.trrInterval(), "a trr-int over five seconds is ignored");
    }
}
