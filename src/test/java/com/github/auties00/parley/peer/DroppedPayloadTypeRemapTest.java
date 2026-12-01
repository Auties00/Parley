package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 3264 section 8.3.2: once an offer gives a dynamic payload type to a codec in a media stream, the number refers
/// to that codec "from that point forward in any offers or answers for that media stream within the session", also
/// after the current and pending descriptions stop listing the codec (here after `setCodecPreferences`).
@DisplayName("payload types an earlier offer of the stream listed")
class DroppedPayloadTypeRemapTest {
    /// {@return the encoding name of every payload type of the section `mid`}
    private static Map<Integer, String> encodings(JsepDescription description, String mid) {
        var result = new HashMap<Integer, String>();
        parse(description).mediaByMid(mid).orElseThrow().attributes(SdpAttribute.Rtpmap.class)
                .forEach(rtpmap -> result.put(rtpmap.payloadType(), rtpmap.encodingName()));
        return result;
    }

    @Test
    @DisplayName("the answerer's later offer keeps every number an earlier offer of the stream gave a codec")
    void laterOfferKeepsEarlierNumbers() {
        var all = Configuration.builder().build().codecs();
        // A knows no AV1; B knows VP8, RTX and AV1 only, so B numbers AV1 itself
        var codecsA = all.stream().filter(codec -> !codec.mimeType().equalsIgnoreCase("video/AV1")).toList();
        var codecsB = all.stream().filter(codec -> !codec.mimeType().startsWith("video/")
                || codec.mimeType().equalsIgnoreCase("video/VP8") || codec.mimeType().equalsIgnoreCase("video/rtx")
                || codec.mimeType().equalsIgnoreCase("video/AV1")).toList();
        var a = peer(builder -> builder.codecs(codecsA));
        var b = peer(builder -> builder.codecs(codecsB));
        var transceiver = a.pc().addTransceiver(MediaKind.VIDEO);
        var first = a.pc().setLocalDescription();
        b.pc().setRemoteDescription(first);
        a.pc().setRemoteDescription(b.pc().setLocalDescription());
        // A's next offer lists VP8 alone, so the numbers of its other codecs leave the current descriptions
        transceiver.setCodecPreferences(List.of(Codec.vp8()));
        negotiate(a, b);
        var offer = b.pc().setLocalDescription();
        var earlier = encodings(first, "0");
        var changed = new ArrayList<String>();
        encodings(offer, "0").forEach((payloadType, encoding) -> {
            var before = earlier.get(payloadType);
            if (before != null && !before.equalsIgnoreCase(encoding)) {
                changed.add(payloadType + ": " + before + " -> " + encoding);
            }
        });
        assertEquals(List.of(), changed, "B's offer gives numbers A's first offer of the stream used to other codecs");
    }
}
