package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.sdp.BrowserFixtures;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the agreement of the negotiation's codec matching with the public [Codec#matches(Codec)].
@DisplayName("codec matching")
class CodecMatchingTest {
    /// {@return a codec with format parameters}
    private static Codec codec(String mime, int clock, int channels, Map<String, String> fmtp) {
        return new Codec(mime, clock, channels > 0 ? OptionalInt.of(channels) : OptionalInt.empty(), fmtp);
    }

    @Test
    @DisplayName("matches exactly the codec pairs Codec.matches matches")
    void agrees() {
        var codecs = new ArrayList<Codec>();
        for (var profile : new String[]{null, "42e01f", "42001f", "42000a", "4d001f", "4d801f", "640c1f", "64001f",
                "f4001f", "58c01f", "58801f", "58001f", "zz001f", "42e0"}) {
            for (var mode : new String[]{null, "1"}) {
                var fmtp = new java.util.HashMap<String, String>();
                if (profile != null) {
                    fmtp.put("profile-level-id", profile);
                }
                if (mode != null) {
                    fmtp.put("packetization-mode", mode);
                }
                codecs.add(codec("video/H264", 90000, 0, fmtp));
            }
        }
        codecs.add(codec("video/H265", 90000, 0, Map.of()));
        codecs.add(codec("video/H265", 90000, 0, Map.of("tier-flag", "1")));
        codecs.add(codec("video/H265", 90000, 0, Map.of("profile-id", "2")));
        codecs.add(codec("video/VP9", 90000, 0, Map.of()));
        codecs.add(codec("video/VP9", 90000, 0, Map.of("profile-id", "2")));
        codecs.add(codec("video/AV1", 90000, 0, Map.of("profile", "1")));
        codecs.add(codec("audio/opus", 48000, 2, Map.of("stereo", "1")));
        codecs.add(codec("audio/opus", 48000, 1, Map.of()));
        for (var a : codecs) {
            for (var b : codecs) {
                assertEquals(a.matches(b), CodecCatalog.matches(a, b), a + " against " + b);
            }
        }
    }

    @Test
    @DisplayName("answers an H.264 offer without profile-level-id with a Constrained Baseline codec")
    void absentProfileLevelId() {
        var offer = BrowserFixtures.CHROME_OFFER.replace(";profile-level-id=42001f", "");
        var cb = codec("video/H264", 90000, 0, Map.of("profile-level-id", "42e01f", "packetization-mode", "1"));
        assertTrue(Codec.of("video/H264", 90000).withFormatParameters(Map.of("packetization-mode", "1"))
                .matches(cb), "the public API takes the absent parameter as Constrained Baseline");
        var b = peer(builder -> builder.codecs(List.of(codec("audio/opus", 48000, 2, Map.of()), cb,
                codec("video/rtx", 90000, 0, Map.of()))));
        b.pc().setRemoteDescription(JsepDescription.offer(offer));
        var answer = parse(b.pc().createAnswer());
        var video = answer.media().get(1);
        assertEquals(List.of("H264"), video.attributes(SdpAttribute.Rtpmap.class).stream()
                .map(SdpAttribute.Rtpmap::encodingName).filter(name -> !name.equals("rtx")).toList());
        assertTrue(video.port() != 0);
    }
}
