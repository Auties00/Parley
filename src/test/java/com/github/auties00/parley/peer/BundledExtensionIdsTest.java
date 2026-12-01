package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

/// A BUNDLE group shares one RTP session, whose header extension map holds one id per extension: a remote offer or
/// answer that gives one extension two ids, within a section or across bundled sections, or one id to two extensions
/// across bundled sections, is refused at `setRemoteDescription` instead of being negotiated into a transport that
/// can never be wired.
@DisplayName("header extension ids of a BUNDLE group")
class BundledExtensionIdsTest {
    private static final Pattern EXTMAP = Pattern.compile("^a=extmap:(\\d+)(?:/\\S+)? (\\S+)", Pattern.MULTILINE);

    /// {@return the description split at each `m=` line; the first part is the session level}
    private static List<String> split(String sdp) {
        var parts = new ArrayList<String>();
        var start = 0;
        for (var index = sdp.indexOf("\r\nm="); index >= 0; index = sdp.indexOf("\r\nm=", start)) {
            parts.add(sdp.substring(start, index + 2));
            start = index + 2;
        }
        parts.add(sdp.substring(start));
        return parts;
    }

    /// {@return the id each URI of a section's `a=extmap` lines has}
    private static Map<String, Integer> extmaps(String section) {
        var result = new LinkedHashMap<String, Integer>();
        var matcher = EXTMAP.matcher(section);
        while (matcher.find()) {
            result.put(matcher.group(2), Integer.parseInt(matcher.group(1)));
        }
        return result;
    }

    /// {@return the lowest valid-range id no section of the description uses; the one-byte ids may all be taken}
    private static int unusedId(String sdp) {
        var used = new HashSet<Integer>();
        var matcher = EXTMAP.matcher(sdp);
        while (matcher.find()) {
            used.add(Integer.parseInt(matcher.group(1)));
        }
        for (var id = 1; id <= 255; id++) {
            if (!used.contains(id)) {
                return id;
            }
        }
        throw new AssertionError("every valid-range id is used");
    }

    /// {@return `section` with the `a=extmap` line of `uri` moved to `id`}
    private static String renumber(String section, String uri, int id) {
        return section.replaceFirst("(?m)^a=extmap:\\d+((?:/\\S+)? " + Pattern.quote(uri) + ")",
                "a=extmap:" + id + "$1");
    }

    /// {@return an offer of a bundled audio and video section from a fresh connection}
    private static String offer() {
        var a = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        var sdp = a.pc().createOffer().sdp();
        assertEquals(3, split(sdp).size(), sdp);
        return sdp;
    }

    /// {@return a URI both media sections of `sdp` list at one id}
    private static String sharedUri(List<String> parts) {
        var audio = extmaps(parts.get(1));
        var video = extmaps(parts.get(2));
        return audio.keySet().stream().filter(uri -> audio.get(uri).equals(video.get(uri))).findFirst()
                .orElseThrow(() -> new AssertionError("no extension both sections share"));
    }

    private static void refused(String sdp) {
        var b = peer();
        assertThrowsExactly(OperationErrorException.class, () -> b.pc().setRemoteDescription(JsepDescription.offer(sdp)));
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
    }

    @Test
    @DisplayName("the unmodified offer is accepted")
    void unmodified() {
        var sdp = offer();
        var b = peer();
        assertDoesNotThrow(() -> b.pc().setRemoteDescription(JsepDescription.offer(sdp)));
    }

    @Test
    @DisplayName("an offer giving one extension another id in one bundled section is refused")
    void renumberedAcrossSections() {
        var sdp = offer();
        var parts = split(sdp);
        var uri = sharedUri(parts);
        parts.set(1, renumber(parts.get(1), uri, unusedId(sdp)));
        refused(String.join("", parts));
    }

    @Test
    @DisplayName("an offer listing one extension at two ids in one section is refused")
    void duplicateInSection() {
        var sdp = offer();
        var parts = split(sdp);
        var uri = sharedUri(parts);
        parts.set(1, parts.get(1) + "a=extmap:" + unusedId(sdp) + " " + uri + "\r\n");
        refused(String.join("", parts));
    }

    @Test
    @DisplayName("an offer listing one id twice for the same extension in one section is refused")
    void repeatedIdInSection() {
        var sdp = offer();
        var parts = split(sdp);
        var uri = sharedUri(parts);
        var id = extmaps(parts.get(1)).get(uri);
        parts.set(1, parts.get(1) + "a=extmap:" + id + "/sendonly " + uri + "\r\n");
        refused(String.join("", parts));
    }

    @Test
    @DisplayName("a configuration offering one extension twice is refused, so no offer lists an id twice")
    void repeatedConfiguredExtension() {
        var mid = new RtpHeaderExtensionCapability(CodecCatalog.MID);
        var extensions = List.of(mid, mid.withDirection(TransceiverDirection.RECVONLY));
        var builder = Configuration.builder().headerExtensions(extensions);
        assertThrowsExactly(IllegalArgumentException.class, builder::build);
    }

    @Test
    @DisplayName("an offer giving one id to two extensions in two bundled sections is refused")
    void idClash() {
        var sdp = offer();
        var parts = split(sdp);
        var audio = extmaps(parts.get(1));
        var video = extmaps(parts.get(2));
        var videoOnly = video.keySet().stream().filter(uri -> !audio.containsKey(uri)).findFirst();
        var audioOnly = audio.keySet().stream().filter(uri -> !video.containsKey(uri)).findFirst();
        String clashed;
        if (videoOnly.isPresent() && audioOnly.isPresent()) {
            clashed = renumber(parts.get(2), videoOnly.get(), audio.get(audioOnly.get()));
        } else {
            // Both sections list the same extensions: swap the ids of two of them in the video section
            var uris = new ArrayList<>(video.keySet());
            var first = uris.get(0);
            var second = uris.get(1);
            clashed = renumber(renumber(parts.get(2), first, 200), second, video.get(first));
            clashed = clashed.replace("a=extmap:200 ", "a=extmap:" + video.get(second) + " ");
        }
        assertFalse(clashed.equals(parts.get(2)));
        parts.set(2, clashed);
        refused(String.join("", parts));
    }

    @Test
    @DisplayName("an answer giving one extension another id in one bundled section is refused")
    void renumberedAnswer() {
        var a = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        var b = peer();
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer().sdp();
        var parts = split(answer);
        var uri = sharedUri(parts);
        parts.set(1, renumber(parts.get(1), uri, unusedId(answer)));
        var munged = String.join("", parts);
        assertThrowsExactly(OperationErrorException.class,
                () -> a.pc().setRemoteDescription(JsepDescription.answer(munged)));
        assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
    }
}
