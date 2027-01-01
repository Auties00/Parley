package com.github.auties00.parley.harness.sdp.tap;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.harness.sdp.SdpGrammar;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.OfferOptions;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.sdp.Bandwidth;
import com.github.auties00.parley.sdp.Origin;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the SDP tap itself: that it rewrote exactly the writers it targets, that what each of them returns reaches
/// it, and that a line the RFC grammar rejects, or an attribute name no rule lists, comes out of its check as a
/// rejection, so a tap that silently checks nothing cannot pass. Accounted by [CaseLedger]
/// (`target/harness/sdp-tap-canary.tsv`).
@DisplayName("the SDP tap")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class SdpTapCanaryTest {
    private static final CaseLedger LEDGER = new CaseLedger("sdp-tap-canary");

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// Skips the case when the tap is turned off; fails it when the tap is asked for and could not be installed.
    private static void installed() {
        Assumptions.assumeTrue(SdpTap.enabled(), "the SDP tap is turned off (-Dparley.sdptap=false)");
        var problem = SdpTapAgent.install();
        assertEquals(null, problem, "the SDP tap is not installed");
    }

    /// Fails unless the tap recorded `text` from `source` in this class.
    private static void reached(String source, String text) {
        var writer = SdpTap.writerOf(text);
        assertTrue(writer.isPresent(), () -> source + " returned a text the tap did not record: " + text);
        assertTrue(writer.get().startsWith(source + " in "), () -> "the tap recorded " + text + " from "
                + writer.get() + ", not " + source);
    }

    private static PeerConnection connection(MemoryNetworkStack.Network network, String address) {
        return PeerConnection.create(Configuration.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                        InetAddress.ofLiteral(address), 24, false, false, false))))
                .tcpCandidates(false)
                .build());
    }

    @TestFactory
    @DisplayName("rewrites its writers, receives what they return and rejects what the RFC grammar rejects")
    Stream<DynamicTest> canary() {
        var tests = new ArrayList<DynamicTest>();
        tests.add(LEDGER.test("rewrites exactly the methods it targets", () -> {
            installed();
            assertEquals("", SdpTapAgent.verifyRewritten(SdpTapAgent.rewritten()));
        }));
        tests.add(LEDGER.test("a method missing from the rewritten set is reported", () ->
                assertTrue(!SdpTapAgent.verifyRewritten(java.util.Set.of()).isEmpty())));
        tests.add(LEDGER.test("receives the lines of the record writers", () -> {
            installed();
            // values no other test writes, so the texts are this case's own
            var mid = new SdpAttribute.Mid("tap" + ProcessHandle.current().pid() % 100000).toLine().toString();
            reached("SdpAttribute.toLine", mid);
            var origin = new Origin("-", "4611731400430051336", "77", "IN", "IP4", "127.0.0.1").toLine().toString();
            reached("Origin.toLine", origin);
            var bandwidth = new Bandwidth("AS", 7331).toLine().toString();
            reached("Bandwidth.toLine", bandwidth);
            var candidate = new IceCandidate("7331", 1, IceProtocol.UDP, 7331L, "192.0.2.73", 7331,
                    IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty())
                    .toSdp();
            reached("IceCandidate.toSdp", candidate.startsWith("a=") ? candidate : "a=" + candidate);
        }));
        tests.add(LEDGER.test("receives the descriptions a connection creates", () -> {
            installed();
            var network = new MemoryNetworkStack.Network();
            try (var offerer = connection(network, "10.0.0.1"); var answerer = connection(network, "10.0.0.2")) {
                offerer.addTrack(LocalTrack.audio("mic"), "s");
                var offer = offerer.createOffer();
                reached("PeerConnection.createOffer", offer.sdp());
                var restart = offerer.createOffer(new OfferOptions(true));
                reached("PeerConnection.createOffer", restart.sdp());
                answerer.setRemoteDescription(JsepDescription.offer(offer.sdp()));
                var answer = answerer.createAnswer();
                reached("PeerConnection.createAnswer", answer.sdp());
            }
        }));
        tests.add(LEDGER.test("rejects a line the RFC grammar rejects and an attribute name no rule lists", () -> {
            installed();
            // drain what the earlier cases wrote, so the check below sees only the two lines; what Parley wrote is
            // judged by EmittedSdpGrammarTest, not here
            SdpTap.check(false);
            SdpTap.emitted("a=mid:tap canary", null, "SdpAttribute.toLine");
            SdpTap.emitted("a=ice-option:trickle", null, "SdpAttribute.toLine");
            var result = SdpTap.check(true);
            assertEquals(List.of(), result.errors());
            assertEquals(2, result.checked(), "the tap did not check both lines");
            assertTrue(result.rejected().containsKey("rfc5888:mid-attribute (SdpAttribute.toLine)"),
                    () -> "a mid with a space passed the tap: " + result.rejected());
            assertTrue(result.rejected().containsKey(SdpGrammar.UNLISTED_RULE + " (SdpAttribute.toLine)"),
                    () -> "an attribute named ice-option passed the tap: " + result.rejected());
        }));
        return tests.stream();
    }
}
