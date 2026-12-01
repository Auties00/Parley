package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/// ICE restarts per media stream (RFC 8839 section 4.4.1.1.1), and RFC 9429 section 5.3.2 has each `a=ice-ufrag` and
/// `a=ice-pwd` of a subsequent answer "stay the same, unless the m= section is restarting": an offer that restarts ICE
/// for one of two unbundled sections is answered with new credentials for that section alone.
@DisplayName("an answer to an offer that restarts ICE for one unbundled section")
class PartialIceRestartAnswerTest {
    /// {@return the `a=ice-ufrag` of each section of a description}
    private static List<String> ufrags(JsepDescription description) {
        return parse(description).media().stream().map(section -> section.attribute(SdpAttribute.IceUfrag.class)
                .map(SdpAttribute.IceUfrag::ufrag).orElse("-")).toList();
    }

    @Test
    @DisplayName("keeps the credentials of the section the offer does not restart")
    void keepsTheOtherSection() {
        var offerer = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        var answerer = peer();
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        offerer.pc().addTransceiver(MediaKind.VIDEO);
        // a peer without BUNDLE: each section runs a transport of its own
        var offer = String.join("\r\n", offerer.pc().createOffer().sdp().lines()
                .filter(line -> !line.startsWith("a=group:BUNDLE")).toList()) + "\r\n";
        answerer.pc().setRemoteDescription(JsepDescription.offer(offer));
        var first = answerer.pc().createAnswer();
        answerer.pc().setLocalDescription(first);
        // the offerer restarts ICE for the audio section alone
        var restarted = new StringBuilder();
        var section = -1;
        for (var line : offer.split("\r\n")) {
            if (line.startsWith("m=")) {
                section++;
            }
            if (section == 0 && line.startsWith("a=ice-ufrag:")) {
                line = "a=ice-ufrag:restartedAudioUfrag";
            } else if (section == 0 && line.startsWith("a=ice-pwd:")) {
                line = "a=ice-pwd:restartedAudioPasswordXYZ0";
            }
            restarted.append(line).append("\r\n");
        }
        answerer.pc().setRemoteDescription(JsepDescription.offer(restarted.toString()));
        var second = answerer.pc().createAnswer();
        answerer.pc().setLocalDescription(second);
        var before = ufrags(first);
        var after = ufrags(second);
        assertNotEquals(before.get(0), after.get(0), "the restarted audio section gets new credentials");
        assertEquals(before.get(1), after.get(1), "the video section, which the offer did not restart, keeps its "
                + "credentials: before " + before + ", after " + after);
    }
}
