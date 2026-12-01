package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/// Covers `bundle-only` sections that end up outside a BUNDLE group: a zero port marks such a section live only
/// inside a negotiated group (RFC 9143 section 6), so outside one it is rejected, on both sides.
@DisplayName("bundle-only sections outside a BUNDLE group")
class UngroupedBundleOnlyTest {
    /// {@return a max-bundle offerer of audio, video and data}
    private static Peers.Peer offerer(BundlePolicy policy) {
        var a = peer(builder -> builder.bundlePolicy(policy));
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        a.pc().createDataChannel("x");
        return a;
    }

    @ParameterizedTest
    @EnumSource(value = BundlePolicy.class, names = {"MAX_BUNDLE", "BALANCED"})
    @DisplayName("an answerer rejects a bundle-only section that no group lists")
    void answererRejects(BundlePolicy policy) {
        var a = offerer(policy);
        var b = peer();
        var offer = a.pc().createOffer().sdp().replaceAll("a=group:BUNDLE[^\r\n]*\r\n", "");
        var offered = parse(JsepDescription.offer(offer)).media();
        b.pc().setRemoteDescription(JsepDescription.offer(offer));
        var answer = parse(b.pc().createAnswer()).media();
        var live = 0;
        for (var index = 0; index < offered.size(); index++) {
            if (offered.get(index).port() == 0) {
                assertEquals(0, answer.get(index).port(), "section " + index + " was offered bundle-only");
            } else {
                assertNotEquals(0, answer.get(index).port());
                live++;
            }
        }
        b.pc().setLocalDescription(b.pc().createAnswer());
        assertEquals(live, b.backend().last().transports().size());
    }

    @Test
    @DisplayName("a max-bundle offerer keeps one transport when the answer accepts its bundle-only sections unbundled")
    void offererRejects() {
        var a = offerer(BundlePolicy.MAX_BUNDLE);
        var b = peer();
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer().sdp().replaceAll("a=group:BUNDLE[^\r\n]*\r\n", "");
        a.pc().setRemoteDescription(JsepDescription.answer(answer));
        var transports = a.backend().last().transports();
        assertEquals(1, transports.size(), "transports: " + transports);
        var sections = parse(a.pc().currentRemoteDescription().orElseThrow()).media();
        assertNotEquals(0, sections.get(0).port());
        assertEquals(0, sections.get(1).port());
        assertEquals(0, sections.get(2).port());
    }
}
