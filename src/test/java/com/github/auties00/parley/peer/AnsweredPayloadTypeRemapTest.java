package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.BrowserFixtures;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.TreeMap;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// A subsequent offer must keep the payload type mapping a section negotiated (RFC 3264 section 8.3.2, RFC 9429
/// section 5.2.2). Found by a randomized Chrome 158 negotiation run: Chrome refuses Parley's offer that swaps the two
/// telephone-event clock rates on a section it negotiated ("Failed to set local answer sdp: Failed to set local audio
/// description recv parameters for m-section with mid='0'").
class AnsweredPayloadTypeRemapTest {
    /// {@return payload type -> `encoding/clock` of the rtpmap lines of a section}
    static Map<Integer, String> rtpmaps(MediaDescription section) {
        var result = new TreeMap<Integer, String>();
        for (var line : section.attributes("rtpmap")) {
            var space = line.indexOf(' ');
            result.put(Integer.parseInt(line.substring(0, space)), line.substring(space + 1).toLowerCase());
        }
        return result;
    }

    @Test
    @DisplayName("a subsequent offer keeps the telephone-event payload types the answer to a Chrome offer used, "
            + "after an offer was created before that remote offer")
    void subsequentOfferKeepsAnsweredPayloadTypes() {
        var b = peer();
        b.pc().addTransceiver(MediaKind.AUDIO);
        // An offer created (and discarded) before the peer's offer arrives, as perfect negotiation does
        b.pc().createOffer();
        b.pc().setRemoteDescription(JsepDescription.offer(BrowserFixtures.CHROME_OFFER));
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        var answered = parse(answer).media().getFirst();
        assertEquals("telephone-event/48000", rtpmaps(answered).get(110), "the answer keeps Chrome's mapping");

        var offered = parse(b.pc().createOffer()).media().getFirst();
        assertEquals(answered.attribute(SdpAttribute.Mid.class).orElseThrow(),
                offered.attribute(SdpAttribute.Mid.class).orElseThrow());
        var before = rtpmaps(answered);
        var after = rtpmaps(offered);
        for (var entry : before.entrySet()) {
            if (after.containsKey(entry.getKey())) {
                assertEquals(entry.getValue(), after.get(entry.getKey()),
                        "payload type " + entry.getKey() + " changed codec in the subsequent offer: answer " + before
                                + ", offer " + after);
            }
        }
    }

    @Test
    @DisplayName("between two Parley peers, the answerer's next offer keeps the video payload types the offerer chose")
    void parleyAnswererKeepsOfferedVideoPayloadTypes() {
        var a = peer();
        var b = peer();
        var sending = a.pc().addTransceiver(MediaKind.VIDEO);
        // The offerer prefers H.264, so its offer numbers the codecs in another order than the answerer's defaults
        var h264First = new java.util.ArrayList<>(a.pc().getCapabilities(MediaKind.VIDEO).codecs());
        h264First.sort(java.util.Comparator.comparing(codec -> !codec.mimeType().equalsIgnoreCase("video/H264")));
        sending.setCodecPreferences(h264First);
        // The answerer created an offer of its own first, as the impolite side of a glare does before it rolls back
        b.pc().addTransceiver(MediaKind.VIDEO);
        b.pc().createOffer();
        Peers.negotiate(a, b);
        var answered = parse(b.pc().currentLocalDescription().orElseThrow()).media().getFirst();
        var offered = parse(b.pc().createOffer()).media().getFirst();
        assertEquals(answered.attribute(SdpAttribute.Mid.class).orElseThrow(),
                offered.attribute(SdpAttribute.Mid.class).orElseThrow());
        var before = rtpmaps(answered);
        var after = rtpmaps(offered);
        for (var entry : before.entrySet()) {
            if (after.containsKey(entry.getKey())) {
                assertEquals(entry.getValue(), after.get(entry.getKey()),
                        "payload type " + entry.getKey() + " changed codec in the subsequent offer: answer " + before
                                + ", offer " + after);
            }
        }
    }
}
