package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SessionDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The signaling-level half of `it.RecycledFirstSectionChromeTest`: a section a subsequent offer adds to the
/// negotiated BUNDLE group uses the BUNDLE transport or is offered `bundle-only` (RFC 8843 section 7.3.3), and one
/// added in front of the negotiated tag takes the tag over on the BUNDLE transport, as Chrome requires.
class RecycledFirstSectionBundleTest {
    @ParameterizedTest
    @EnumSource(BundlePolicy.class)
    @DisplayName("a transceiver recycling the rejected first section becomes the tagged section on the BUNDLE transport")
    void recycledFirstSection(BundlePolicy policy) {
        var a = peer(c -> c.bundlePolicy(policy));
        var b = peer();
        var first = a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.AUDIO);
        Peers.negotiate(a, b);
        first.stop();
        Peers.negotiate(a, b);
        a.pc().addTransceiver(MediaKind.AUDIO);
        var offer = parse(a.pc().createOffer());

        var group = offer.bundleGroups().getFirst().mids();
        var recycled = offer.media().getFirst();
        var mid = recycled.attribute(SdpAttribute.Mid.class).orElseThrow().id();
        assertEquals(mid, group.getFirst(), "the recycled section is the tagged one of " + group);
        assertTrue(recycled.port() != 0 && !recycled.hasAttribute("bundle-only"), "the tagged section has an address");
        assertSharesTransport(offer, recycled, offer.mediaByMid("1").orElseThrow());
    }

    @ParameterizedTest
    @EnumSource(BundlePolicy.class)
    @DisplayName("a transceiver appended to the negotiated BUNDLE group joins its transport or is bundle-only")
    void appendedSection(BundlePolicy policy) {
        var a = peer(c -> c.bundlePolicy(policy));
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        Peers.negotiate(a, b);
        a.pc().addTransceiver(MediaKind.AUDIO);
        var offer = parse(a.pc().createOffer());

        assertEquals(java.util.List.of("0", "1"), offer.bundleGroups().getFirst().mids());
        var added = offer.mediaByMid("1").orElseThrow();
        if (added.port() == 0) {
            assertTrue(added.hasAttribute("bundle-only"));
        } else {
            assertFalse(added.hasAttribute("rtcp"), "a section on the BUNDLE transport writes no a=rtcp");
            assertSharesTransport(offer, added, offer.mediaByMid("0").orElseThrow());
        }
    }

    private static void assertSharesTransport(SessionDescription offer, MediaDescription section,
                                              MediaDescription tagged) {
        assertEquals(tagged.attribute("ice-ufrag").orElseThrow(), section.attribute("ice-ufrag").orElseThrow(),
                "the section runs on the BUNDLE transport: " + offer.encode());
        assertEquals(tagged.attribute("tls-id").orElseThrow(), section.attribute("tls-id").orElseThrow());
    }
}
