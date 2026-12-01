package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.BrowserFixtures;
import com.github.auties00.parley.sdp.MediaDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the payload types of an offer made after answering a browser: every number the answer gave a format,
/// auxiliary formats included, keeps that format for the rest of the session (RFC 3264 section 8.3.2).
@DisplayName("payload type stability after answering")
class PayloadTypeStabilityTest {
    @ParameterizedTest
    @ValueSource(strings = {"chrome", "firefox", "safari"})
    @DisplayName("a re-offer keeps the meaning of every payload type the answer used, RTX, RED and FEC included")
    void reofferKeepsAnswered(String browser) {
        var offer = switch (browser) {
            case "chrome" -> BrowserFixtures.CHROME_OFFER;
            case "firefox" -> BrowserFixtures.FIREFOX_OFFER;
            default -> BrowserFixtures.SAFARI_OFFER;
        };
        var b = peer();
        b.pc().setRemoteDescription(JsepDescription.offer(offer));
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        b.pc().addTransceiver(MediaKind.VIDEO);
        var reoffer = parse(b.pc().createOffer());
        var answered = parse(answer).media();
        var checked = 0;
        for (var index = 0; index < answered.size(); index++) {
            if (answered.get(index).port() == 0 || answered.get(index).media().equals("application")) {
                continue;
            }
            var before = formats(answered.get(index));
            var after = formats(reoffer.media().get(index));
            for (var entry : before.entrySet()) {
                var now = after.get(entry.getKey());
                if (now != null) {
                    assertEquals(entry.getValue(), now, "payload type " + entry.getKey() + " of section " + index);
                    checked++;
                }
            }
        }
        assertTrue(checked > 0);
        var added = reoffer.media().getLast();
        var addedFormats = formats(added);
        for (var section : answered) {
            for (var entry : formats(section).entrySet()) {
                var now = addedFormats.get(entry.getKey());
                if (now != null) {
                    assertEquals(entry.getValue(), now, "the new section reuses payload type " + entry.getKey());
                }
            }
        }
        assertFalse(addedFormats.isEmpty());
    }

    /// {@return each payload type of a section with its `rtpmap` and its `apt=` or RED parameter, when it has one}
    private static Map<Integer, String> formats(MediaDescription section) {
        var result = new HashMap<Integer, String>();
        for (var rtpmap : section.attributes("rtpmap")) {
            var space = rtpmap.indexOf(' ');
            result.put(Integer.parseInt(rtpmap.substring(0, space)), rtpmap.substring(space + 1).toLowerCase());
        }
        for (var fmtp : section.attributes("fmtp")) {
            var space = fmtp.indexOf(' ');
            var type = Integer.parseInt(fmtp.substring(0, space));
            var parameters = fmtp.substring(space + 1);
            var name = result.get(type);
            if (name != null && List.of("rtx/90000", "rtx/48000").contains(name)) {
                result.put(type, name + " " + parameters.replaceAll(".*apt=(\\d+).*", "apt=$1"));
            }
        }
        return result;
    }
}
