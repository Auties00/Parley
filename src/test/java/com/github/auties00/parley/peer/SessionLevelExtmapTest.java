package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An `a=extmap` line at the session level applies to every media section that lists none (RFC 8285 section 5): a
/// remote offer or answer that declares its extensions there negotiates them, and one that lists extensions at both
/// levels is refused.
@DisplayName("session-level a=extmap")
class SessionLevelExtmapTest {
    /// {@return `sdp` with the `a=extmap` lines of its media sections moved to the session level, once each}
    private static String hoist(String sdp) {
        var lines = new ArrayList<>(List.of(sdp.split("\r\n")));
        var extmaps = new ArrayList<String>();
        lines.removeIf(line -> {
            if (line.startsWith("a=extmap:")) {
                if (!extmaps.contains(line)) {
                    extmaps.add(line);
                }
                return true;
            }
            return false;
        });
        var firstMedia = 0;
        while (!lines.get(firstMedia).startsWith("m=")) {
            firstMedia++;
        }
        lines.addAll(firstMedia, extmaps);
        return String.join("\r\n", lines) + "\r\n";
    }

    /// {@return the `a=extmap` lines of `sdp`}
    private static List<String> extmapLines(String sdp) {
        return List.of(sdp.split("\r\n")).stream().filter(line -> line.startsWith("a=extmap:")).toList();
    }

    @Test
    @DisplayName("answers the extensions an offer declares only at the session level")
    void offer() {
        var a = peer();
        var b = peer();
        b.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var offer = b.pc().createOffer();
        var hoisted = hoist(offer.sdp());
        assertFalse(extmapLines(offer.sdp()).isEmpty(), "the offer lists extensions: " + offer.sdp());
        a.pc().setRemoteDescription(JsepDescription.offer(hoisted));
        var answer = a.pc().createAnswer().sdp();
        var answered = extmapLines(answer);
        assertTrue(answered.stream().anyMatch(line -> line.endsWith(" " + CodecCatalog.MID)), answer);
        assertTrue(answered.stream().anyMatch(line -> line.endsWith(" " + CodecCatalog.ABS_SEND_TIME)), answer);
    }

    @Test
    @DisplayName("negotiates the extensions an answer declares only at the session level")
    void answer() {
        var a = peer();
        var b = peer();
        var transceiver = a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        assertFalse(extmapLines(answer.sdp()).isEmpty(), "the answer lists extensions: " + answer.sdp());
        a.pc().setRemoteDescription(JsepDescription.answer(hoist(answer.sdp())));
        var negotiated = transceiver.sender().getParameters().headerExtensions();
        assertTrue(negotiated.stream().anyMatch(extension -> extension.uri().equals(CodecCatalog.MID)),
                negotiated::toString);
    }

    @Test
    @DisplayName("refuses a description that lists extensions at the session level and in a media section")
    void bothLevels() {
        var a = peer();
        var b = peer();
        b.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var sdp = b.pc().createOffer().sdp();
        var first = extmapLines(sdp).getFirst();
        // the same line at both levels, so only the rule against mixing the levels refuses it
        var mixed = sdp.replaceFirst("\r\nm=", "\r\n" + first + "\r\nm=");
        assertThrows(OperationErrorException.class, () -> a.pc().setRemoteDescription(JsepDescription.offer(mixed)));
        assertDoesNotThrow(() -> a.pc().setRemoteDescription(JsepDescription.offer(sdp)));
    }
}
