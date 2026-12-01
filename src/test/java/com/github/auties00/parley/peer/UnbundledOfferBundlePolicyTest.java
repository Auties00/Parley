package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.MediaDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// An answer to an offer from a peer that does not negotiate BUNDLE follows the answerer's bundle policy: RFC 9429
/// section 5.3.1 has a `max-bundle` answerer reject every section but the first, and a `balanced` one every section
/// but the first of its media type, and W3C `RTCBundlePolicy` says the same ("If the remote endpoint is not
/// bundle-aware, negotiate only one media track", "only one audio and video track on separate transports").
/// [BundlePolicy] documents `MAX_BUNDLE` as one transport for every section and `BALANCED` as one transport per media
/// kind. The answer instead accepts every section, each on a transport of its own.
@DisplayName("an answer to an offer without BUNDLE")
class UnbundledOfferBundlePolicyTest {
    /// {@return an offer of two audio and two video sections, as a peer without BUNDLE writes it: no a=group line}
    private static JsepDescription unbundledOffer() {
        var offerer = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        offerer.pc().addTransceiver(MediaKind.VIDEO);
        offerer.pc().addTransceiver(MediaKind.VIDEO);
        var sdp = offerer.pc().createOffer().sdp().lines().filter(line -> !line.startsWith("a=group:BUNDLE"))
                .toList();
        return JsepDescription.offer(String.join("\r\n", sdp) + "\r\n");
    }

    /// {@return the identification tags of the sections an answer accepts}
    private static List<String> accepted(JsepDescription answer) {
        return parse(answer).media().stream().filter(section -> !section.isRejected())
                .map(MediaDescription::mid).map(mid -> mid.orElse("?")).toList();
    }

    /// {@return the `m=` lines of a description}
    private static List<String> mLines(JsepDescription description) {
        return description.sdp().lines().filter(line -> line.startsWith("m=")).toList();
    }

    @Test
    @DisplayName("negotiates only the first section under max-bundle, on one transport")
    void maxBundle() {
        var answerer = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_BUNDLE));
        var offer = unbundledOffer();
        answerer.pc().setRemoteDescription(offer);
        var answer = answerer.pc().createAnswer();
        answerer.pc().setLocalDescription(answer);
        var first = parse(offer).media().getFirst().mid().orElseThrow();
        assertEquals(List.of(first), accepted(answer), "max-bundle accepts only the first section: " + mLines(answer));
        assertEquals(1, answerer.backend().last().transports().size(), "max-bundle runs one transport");
    }

    @Test
    @DisplayName("negotiates only the first section of each media type under balanced, one transport per kind")
    void balanced() {
        var answerer = peer(builder -> builder.bundlePolicy(BundlePolicy.BALANCED));
        var offer = unbundledOffer();
        answerer.pc().setRemoteDescription(offer);
        var answer = answerer.pc().createAnswer();
        answerer.pc().setLocalDescription(answer);
        var sections = parse(offer).media();
        var firstAudio = sections.get(0).mid().orElseThrow();
        var firstVideo = sections.get(2).mid().orElseThrow();
        assertEquals(List.of(firstAudio, firstVideo), accepted(answer),
                "balanced accepts one audio and one video section: " + mLines(answer));
        assertEquals(2, answerer.backend().last().transports().size(), "balanced runs one transport per kind");
    }
}
