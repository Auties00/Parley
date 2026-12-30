package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.peer.BundlePolicy;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.Encoding;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.OfferOptions;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks every line Parley writes against the RFC grammar ([SdpGrammar]): the descriptions a connection creates in
/// a set of configurations, its answers to every captured browser offer, the candidates it gathers, and the line of
/// every typed attribute record and candidate built from the boundary values of [SdpWriterInputs].
///
/// A rejected line fails its case unless a row of `sdp-differences.tsv` of kind `EMITTED` covers it ([SdpDifferences]).
/// The run is accounted by [CaseLedger] (`target/harness/sdp-emitted.tsv`): a writer input whose record refuses the
/// value is rejected at planning, with the refusal.
@DisplayName("the SDP Parley writes")
@Timeout(value = 300, unit = TimeUnit.SECONDS)
class EmittedSdpGrammarTest {
    private static final CaseLedger LEDGER = new CaseLedger("sdp-emitted");
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// Fails unless the grammar accepts every line of `sdp`, or rows cover the rejections.
    static void assertGrammar(String what, String sdp) {
        var differences = new ArrayList<SdpDifferences.Difference>();
        for (var finding : SdpGrammar.load().checkDescription(sdp)) {
            var line = finding.line() == 0 ? "<description>" : finding.text();
            var subject = finding.line() == 0 ? "description" : subject(finding.text());
            differences.add(new SdpDifferences.Difference("EMITTED", subject, line, finding.toString()));
        }
        SdpDifferences.judge(what, differences);
    }

    /// Fails unless the grammar accepts the candidate line, or rows cover the rejections.
    static void assertCandidate(String what, String candidate) {
        var line = candidate.startsWith("a=") ? candidate : "a=" + candidate;
        var differences = new ArrayList<SdpDifferences.Difference>();
        for (var finding : SdpGrammar.load().checkLine(line)) {
            differences.add(new SdpDifferences.Difference("EMITTED", "candidate", line, finding.toString()));
        }
        SdpDifferences.judge(what, differences);
    }

    private static String subject(String line) {
        return line.startsWith("a=") ? SdpReadingDifferential.attributeName(line) : line.substring(0, 1);
    }

    @TestFactory
    @DisplayName("writes every typed attribute and candidate as its RFC's grammar allows")
    Stream<DynamicTest> writers() {
        var tests = new ArrayList<DynamicTest>();
        var ids = new java.util.HashSet<String>();
        for (var input : SdpWriterInputs.all()) {
            if (!ids.add(input.id())) {
                throw new IllegalStateException("two writer inputs share the id " + input.id());
            }
            var id = "writer " + input.id();
            String line;
            try {
                line = input.line().get();
            } catch (IllegalArgumentException refused) {
                LEDGER.reject(id, "the record refuses the value: " + refused.getMessage());
                continue;
            } catch (RuntimeException other) {
                // a record documents IllegalArgumentException for a value it refuses; anything else is a finding
                tests.add(LEDGER.test(id, () -> {
                    throw new AssertionError(id + ": the record threw " + other, other);
                }));
                continue;
            }
            var written = line.startsWith("candidate:") ? "a=" + line : line;
            tests.add(LEDGER.test(id, () -> {
                var differences = new ArrayList<SdpDifferences.Difference>();
                for (var finding : SdpGrammar.load().checkLine(written)) {
                    differences.add(new SdpDifferences.Difference("EMITTED", subject(written), written,
                            finding.toString()));
                }
                SdpDifferences.judge(id, differences);
            }));
        }
        return tests.stream();
    }

    /// A configuration and the steps that make a connection write a description.
    private record Scenario(String name, Consumer<Configuration.Builder> configure, Consumer<PeerConnection> prepare,
                            boolean iceRestart) {
    }

    private static List<Scenario> scenarios() {
        Consumer<Configuration.Builder> none = _ -> {
        };
        Consumer<PeerConnection> audioVideoData = pc -> {
            pc.addTrack(LocalTrack.audio("mic"), "s");
            pc.addTrack(LocalTrack.video("camera"), "s");
            pc.createDataChannel("chat");
        };
        return List.of(
                new Scenario("audio-video-data", none, audioVideoData, false),
                new Scenario("audio-only", none, pc -> pc.addTrack(LocalTrack.audio("mic"), "s"), false),
                new Scenario("data-only", none, pc -> pc.createDataChannel("chat"), false),
                new Scenario("recvonly", none, pc -> {
                    pc.addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.RECVONLY));
                    pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
                }, false),
                new Scenario("simulcast", none, pc -> pc.addTransceiver(LocalTrack.video("camera"),
                        TransceiverInit.builder().direction(TransceiverDirection.SENDONLY)
                                .sendEncodings(List.of(Encoding.ofRid("q"), Encoding.ofRid("h"), Encoding.ofRid("f")))
                                .build()), false),
                new Scenario("max-compat", builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT), audioVideoData,
                        false),
                new Scenario("max-bundle", builder -> builder.bundlePolicy(BundlePolicy.MAX_BUNDLE), audioVideoData,
                        false),
                new Scenario("ice-lite", builder -> builder.iceLite(true), audioVideoData, false),
                new Scenario("ice-restart", none, audioVideoData, true));
    }

    private static NetworkInterfaceAddress address(String ip, int prefix) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), prefix, false, false, false);
    }

    private static PeerConnection connection(MemoryNetworkStack.Network network, String ipv4, String ipv6,
                                             Consumer<Configuration.Builder> configure) {
        var builder = Configuration.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address(ipv4, 24), address(ipv6, 64))))
                .tcpCandidates(false);
        configure.accept(builder);
        return PeerConnection.create(builder.build());
    }

    private static String gathered(PeerConnection pc) throws InterruptedException {
        assertTrue(pc.awaitIceGatheringComplete(TIMEOUT), "gathering did not complete");
        return pc.localDescription().orElseThrow().sdp();
    }

    @TestFactory
    @DisplayName("writes the offers, answers and candidates of a connection as RFC 8866 and its extensions allow")
    Stream<DynamicTest> peers() {
        return scenarios().stream().map(scenario -> LEDGER.test("peer " + scenario.name(), () -> {
            var network = new MemoryNetworkStack.Network();
            var candidates = new CopyOnWriteArrayList<String>();
            try (var offerer = connection(network, "10.0.0.1", "fd00::1", scenario.configure());
                 var answerer = connection(network, "10.0.0.2", "fd00::2", _ -> {
                 })) {
                offerer.addListener(event -> {
                    if (event instanceof PeerConnectionEvent.IceCandidateGathered(var init, var _, var _)) {
                        candidates.add(init.candidate());
                    }
                });
                scenario.prepare().accept(offerer);
                var offer = offerer.createOffer();
                assertGrammar(scenario.name() + " offer before gathering", offer.sdp());
                offerer.setLocalDescription(offer);
                var full = gathered(offerer);
                assertGrammar(scenario.name() + " offer", full);
                answerer.setRemoteDescription(JsepDescription.offer(full));
                var answer = answerer.createAnswer();
                assertGrammar(scenario.name() + " answer before gathering", answer.sdp());
                answerer.setLocalDescription(answer);
                var fullAnswer = gathered(answerer);
                assertGrammar(scenario.name() + " answer", fullAnswer);
                offerer.setRemoteDescription(JsepDescription.answer(fullAnswer));
                if (scenario.iceRestart()) {
                    var restart = offerer.createOffer(new OfferOptions(true));
                    assertGrammar(scenario.name() + " restart offer", restart.sdp());
                    offerer.setLocalDescription(restart);
                    assertGrammar(scenario.name() + " restart offer gathered", gathered(offerer));
                }
                // an empty candidate is the end of a generation's candidates (W3C RTCPeerConnectionIceEvent), no line
                var written = candidates.stream().filter(candidate -> !candidate.isEmpty()).toList();
                assertTrue(!written.isEmpty(), "the connection gathered no candidate");
                for (var candidate : written) {
                    assertCandidate(scenario.name() + " trickled candidate", candidate);
                }
            }
        }));
    }

    @TestFactory
    @DisplayName("writes its answer to every captured browser offer as RFC 8866 and its extensions allow")
    Stream<DynamicTest> answersToCaptures() {
        var tests = new ArrayList<DynamicTest>();
        for (var capture : CapturedSdp.load()) {
            if (!capture.isOffer()) {
                continue;
            }
            var id = "answer to " + capture.file();
            if (capture.sdp() == null) {
                LEDGER.reject(id, "the capture file is missing");
                continue;
            }
            tests.add(LEDGER.test(id, () -> {
                var network = new MemoryNetworkStack.Network();
                try (var answerer = connection(network, "10.0.0.2", "fd00::2", _ -> {
                })) {
                    answerer.setRemoteDescription(JsepDescription.offer(capture.sdp()));
                    var answer = answerer.createAnswer();
                    assertGrammar(id + " before gathering", answer.sdp());
                    answerer.setLocalDescription(answer);
                    assertGrammar(id, gathered(answerer));
                }
            }));
        }
        return tests.stream();
    }
}
