package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.MediaDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Map;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the candidates of an offer whose BUNDLE group is only proposed: every section that runs a transport of its
/// own until the answer accepts the group lists that transport's candidates, so a peer that refuses BUNDLE finds each
/// section's default destination among them (RFC 8839 section 3.2.1).
@DisplayName("candidates of a proposed BUNDLE group")
class ProposedBundleCandidatesTest {
    @ParameterizedTest
    @EnumSource(value = BundlePolicy.class, names = {"BALANCED", "MAX_COMPAT"})
    @DisplayName("lists each unbundled section's own candidates and end-of-candidates in an initial offer")
    void initialOffer(BundlePolicy policy) {
        var a = peer(builder -> builder.bundlePolicy(policy));
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        a.pc().createDataChannel("x");
        a.pc().setLocalDescription(a.pc().createOffer());
        var transports = a.backend().gathering.stream().map(Map.Entry::getKey).distinct().toList();
        assertEquals(3, transports.size(), "transports: " + transports);
        var port = 5000;
        for (var transport : transports) {
            a.backend().listener.onLocalCandidate(transport,
                    "1 1 udp 2122260223 192.0.2.1 " + port++ + " typ host", Optional.empty(), Optional.empty());
            a.backend().listener.onGatheringState(transport, IceGatheringState.COMPLETE);
        }
        var description = parse(a.pc().localDescription().orElseThrow());
        assertFalse(description.bundleGroups().isEmpty(), "the group is proposed");
        for (var section : description.media()) {
            assertTrue(section.port() != 0, "no section is bundle-only: " + section.mid());
            assertTrue(hasDefaultCandidate(section), "section " + section.mid() + " lists its default destination");
            assertTrue(section.hasAttribute("end-of-candidates"), "section " + section.mid() + " ends its candidates");
        }
    }

    @ParameterizedTest
    @EnumSource(value = BundlePolicy.class, names = {"BALANCED", "MAX_COMPAT"})
    @DisplayName("keeps the candidates on the tagged section once the answer accepts the group")
    void negotiatedGroup(BundlePolicy policy) {
        var a = peer(builder -> builder.bundlePolicy(policy));
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        a.pc().setLocalDescription(a.pc().createOffer());
        var transport = a.backend().gathering.getFirst().getKey();
        a.backend().listener.onLocalCandidate(transport, "1 1 udp 2122260223 192.0.2.1 5000 typ host",
                Optional.empty(), Optional.empty());
        a.backend().listener.onGatheringState(transport, IceGatheringState.COMPLETE);
        var sections = parse(a.pc().localDescription().orElseThrow()).media();
        assertTrue(hasDefaultCandidate(sections.get(0)));
        assertTrue(sections.get(1).attributes("candidate").isEmpty(), "the bundled section shares the tag's");
        assertFalse(sections.get(1).hasAttribute("end-of-candidates"));
    }

    /// {@return whether a section lists the candidate its `m=` line names}
    private static boolean hasDefaultCandidate(MediaDescription section) {
        return section.attributes("candidate").stream()
                .anyMatch(candidate -> candidate.contains(" 192.0.2.1 " + section.port() + " "));
    }
}
