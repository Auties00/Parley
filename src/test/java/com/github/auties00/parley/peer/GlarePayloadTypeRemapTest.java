package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 3264 section 8.3.2: once an offer of the session gives a dynamic payload type to a codec in a media stream,
/// that number refers to that codec in every later offer and answer of the stream. Two peers whose codec lists
/// differ number their codecs differently; in glare the polite peer rolls its offer back and answers, and its next
/// offer still gives the numbers its rolled-back offer allocated to its own codecs, which the winning offer had
/// given to other codecs on the same media section.
@DisplayName("payload types after glare")
class GlarePayloadTypeRemapTest {
    /// {@return the rtpmap of every payload type of the section `mid`, with the `apt` of an RTX format}
    private static Map<Integer, String> formats(JsepDescription description, String mid) {
        var result = new HashMap<Integer, String>();
        var sdp = Peers.parse(description);
        var section = sdp.mediaByMid(mid).orElseThrow();
        var apt = new HashMap<Integer, String>();
        section.attributes(SdpAttribute.Fmtp.class).forEach(fmtp -> {
            if (fmtp.parameters().startsWith("apt=")) {
                apt.put(fmtp.payloadType(), fmtp.parameters());
            }
        });
        section.attributes(SdpAttribute.Rtpmap.class).forEach(rtpmap ->
                result.put(rtpmap.payloadType(), rtpmap.encodingName() + "/" + rtpmap.clockRate()
                        + apt.getOrDefault(rtpmap.payloadType(), "")));
        return result;
    }

    @Test
    @DisplayName("the polite peer's next offer keeps the payload types the winning offer gave the media section")
    void politeOfferKeepsWinningNumbers() {
        // A protects with RED and ULPFEC and knows no H.264; B knows VP8 and one H.264 profile and no RED, so B
        // numbers H.264 where A numbers RED
        var codecsA = new ArrayList<Codec>();
        var codecsB = new ArrayList<Codec>();
        for (var codec : Configuration.builder().build().codecs()) {
            var name = codec.mimeType().toLowerCase();
            var common = !name.startsWith("video/") || name.equals("video/vp8") || name.equals("video/rtx");
            if (common || name.equals("video/red") || name.equals("video/ulpfec")) {
                codecsA.add(codec);
            }
            if (common || name.equals("video/h264")
                    && "42e01f".equals(codec.formatParameters().get("profile-level-id"))
                    && "1".equals(codec.formatParameters().get("packetization-mode"))) {
                codecsB.add(codec);
            }
        }
        var a = peer(cfg -> cfg.codecs(codecsA));
        var b = peer(cfg -> cfg.codecs(codecsB));
        try {
            a.pc().addTransceiver(MediaKind.VIDEO);
            b.pc().addTransceiver(MediaKind.VIDEO);
            // glare: both offer, B is polite
            var offerA = a.pc().setLocalDescription();
            b.pc().setLocalDescription();
            b.pc().setRemoteDescription(offerA);
            var answerB = b.pc().setLocalDescription();
            a.pc().setRemoteDescription(answerB);
            // B's transceiver still has no section, so B offers again
            var offerB = b.pc().setLocalDescription();
            var before = formats(offerA, "0");
            var after = formats(offerB, "0");
            var changed = new ArrayList<String>();
            after.forEach((pt, codec) -> {
                var earlier = before.get(pt);
                if (earlier != null && !earlier.equals(codec)) {
                    changed.add(pt + ": " + earlier + " -> " + codec);
                }
            });
            assertTrue(changed.isEmpty(), "payload types of mid 0 changed codec: " + changed + "; A offered "
                    + before + ", B offers " + after);
        } finally {
            a.pc().close();
            b.pc().close();
        }
    }
}
