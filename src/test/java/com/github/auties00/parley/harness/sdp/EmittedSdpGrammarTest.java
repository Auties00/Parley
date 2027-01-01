package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.dtls.DtlsCertificate;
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
/// Every attribute name Parley writes must have a rule in `sdp-attributes.tsv` or be one of the names it writes untyped
/// ([SdpGrammar#checkEmittedLine(String)]), so a misspelt name is not passed by the generic RFC 8866 attribute rule.
/// The line a writer input makes is read back by the second reader, which must read the values the input was given
/// ([SdpWriterInputs]): a wrong value that is still valid grammar fails as `EMITTED_VALUE`. A value the record refuses
/// is judged against the line it stands for: when the RFC grammar accepts that line and reads the value from it, the
/// refusal is a `PARLEY_REJECTS_VALID` difference.
///
/// The descriptions a connection writes are also held to the rules beyond the grammar that [EmittedSdpSemantics]
/// takes from the RFCs, each failing as `EMITTED_SEMANTIC`: the origin version across the offers one connection
/// creates, no typed line twice in a level, and fingerprints that are digests, by the JDK, of the certificate the
/// test gave the connection.
///
/// A rejected line fails its case unless a row of `sdp-differences.tsv` of its kind covers it ([SdpDifferences]).
/// The run is accounted by [CaseLedger] (`target/harness/sdp-emitted.tsv`): a writer input whose record refuses a
/// value the grammar rejects too, or one no line can carry, is rejected at planning, with the reason.
@DisplayName("the SDP Parley writes")
@Timeout(value = 300, unit = TimeUnit.SECONDS)
class EmittedSdpGrammarTest {
    private static final CaseLedger LEDGER = new CaseLedger("sdp-emitted");
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// Adds to `into` what the grammar rejects in `sdp` ([SdpGrammar#checkEmittedDescription(String)]) and the lines
    /// it repeats in a level ([EmittedSdpSemantics#repeatedLines(String)]), each named by `what`.
    static void grammar(String what, String sdp, List<SdpDifferences.Difference> into) {
        for (var finding : SdpGrammar.load().checkEmittedDescription(sdp)) {
            var line = finding.line() == 0 ? "<description>" : finding.text();
            var subject = finding.line() == 0 ? "description" : subject(finding.text());
            into.add(new SdpDifferences.Difference("EMITTED", subject, line, what + ": " + finding));
        }
        for (var violation : EmittedSdpSemantics.repeatedLines(sdp)) {
            into.add(violation.difference(what));
        }
    }

    /// Adds to `into` the fingerprints of `sdp` that break RFC 8122 for the certificate the connection that wrote it
    /// was given ([EmittedSdpSemantics#fingerprints(String, List)]).
    static void fingerprints(String what, String sdp, DtlsCertificate certificate,
                             List<SdpDifferences.Difference> into) {
        for (var violation : EmittedSdpSemantics.fingerprints(sdp, List.of(certificate.certificate()))) {
            into.add(violation.difference(what));
        }
    }

    /// Adds to `into` what the grammar rejects in a candidate line.
    static void candidate(String what, String candidate, List<SdpDifferences.Difference> into) {
        var line = candidate.startsWith("a=") ? candidate : "a=" + candidate;
        for (var finding : SdpGrammar.load().checkEmittedLine(line)) {
            into.add(new SdpDifferences.Difference("EMITTED", "candidate", line, what + ": " + finding));
        }
    }

    private static String subject(String line) {
        return line.startsWith("a=") ? SdpReadingDifferential.attributeName(line) : line.substring(0, 1);
    }

    @TestFactory
    @DisplayName("writes every typed attribute and candidate as its RFC's grammar allows, with the values it was given")
    Stream<DynamicTest> writers() {
        var tests = new ArrayList<DynamicTest>();
        var ids = new java.util.HashSet<String>();
        var second = new SecondSdpReader(SdpGrammar.load());
        for (var input : SdpWriterInputs.all()) {
            if (!ids.add(input.id())) {
                throw new IllegalStateException("two writer inputs share the id " + input.id());
            }
            var id = "writer " + input.id();
            String line;
            try {
                line = input.line().get();
            } catch (IllegalArgumentException refused) {
                refusal(tests, second, id, input, refused);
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
                for (var finding : SdpGrammar.load().checkEmittedLine(written)) {
                    differences.add(new SdpDifferences.Difference("EMITTED", subject(written), written,
                            finding.toString()));
                }
                // the line must carry the values it was built from: the second reader reads them back
                if (second.readAttribute(written) instanceof SecondSdpReader.Reading.Accepted(var fields)) {
                    var difference = SdpReadingDifferential.differences(input.expected(), fields);
                    if (!difference.isEmpty()) {
                        differences.add(new SdpDifferences.Difference("EMITTED_VALUE", subject(written), written,
                                "the line reads other values than it was given (" + difference + "): " + written
                                        + ", for " + input.intended()));
                    }
                }
                SdpDifferences.judge(id, differences);
            }));
        }
        return tests.stream();
    }

    /// Judges a value a record refused: rejected at planning when the RFC grammar rejects the line the value stands
    /// for, or reads other values from it (the value has no line of its own); otherwise a case that fails as
    /// `PARLEY_REJECTS_VALID` unless a row of `sdp-differences.tsv` covers the line.
    private static void refusal(List<DynamicTest> tests, SecondSdpReader second, String id,
                                SdpWriterInputs.Input input, IllegalArgumentException refused) {
        var intended = input.intended();
        var reason = "the record refuses the value: " + refused.getMessage();
        var findings = SdpGrammar.load().checkLine(intended);
        if (findings.stream().anyMatch(finding -> finding.kind() == SdpGrammar.Kind.UNDECIDED)) {
            tests.add(LEDGER.test(id, () -> {
                throw new AssertionError(id + ": the grammar cannot decide the line the refused value stands for: "
                        + findings);
            }));
            return;
        }
        if (!findings.isEmpty()) {
            LEDGER.reject(id, reason + "; the RFC grammar rejects its line too (" + findings.getFirst().rule()
                    + "): " + intended);
            return;
        }
        if (!(second.readAttribute(intended) instanceof SecondSdpReader.Reading.Accepted(var fields))) {
            tests.add(LEDGER.test(id, () -> {
                throw new AssertionError(id + ": the grammar accepts the line the refused value stands for, but the "
                        + "second reader does not read it: " + intended);
            }));
            return;
        }
        var difference = SdpReadingDifferential.differences(input.expected(), fields);
        if (!difference.isEmpty()) {
            LEDGER.reject(id, reason + "; no line carries the value: the RFC grammar reads its line as other "
                    + "values (" + difference + "): " + intended);
            return;
        }
        tests.add(LEDGER.test(id, () -> SdpDifferences.judge(id, List.of(new SdpDifferences.Difference(
                "PARLEY_REJECTS_VALID", subject(intended), intended, "PARLEY_REJECTS_VALID: the RFC grammar "
                + "accepts the line and reads the values from it, and the record refuses them (" + refused.getMessage()
                + "): " + intended)))));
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

    /// {@return a connection on `network` that holds `certificate`, which the test keeps, so the fingerprints it
    /// writes are judged against a certificate the test knows rather than one the connection reports}
    private static PeerConnection connection(MemoryNetworkStack.Network network, String ipv4, String ipv6,
                                             DtlsCertificate certificate,
                                             Consumer<Configuration.Builder> configure) {
        var builder = Configuration.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address(ipv4, 24), address(ipv6, 64))))
                .tcpCandidates(false)
                .certificates(List.of(certificate));
        configure.accept(builder);
        return PeerConnection.create(builder.build());
    }

    private static String gathered(PeerConnection pc) throws InterruptedException {
        assertTrue(pc.awaitIceGatheringComplete(TIMEOUT), "gathering did not complete");
        return pc.localDescription().orElseThrow().sdp();
    }

    /// Each scenario checks, and judges together at its end, so one broken rule never hides another: the grammar of
    /// every description and trickled candidate, the lines a description repeats, the fingerprints of every created
    /// description against its connection's certificates, and the origin across the offers the offerer creates (its
    /// first offer, two re-offers once the exchange is done, the second identical to the first, and in the
    /// `ice-restart` scenario a restart offer) ([EmittedSdpSemantics]).
    @TestFactory
    @DisplayName("writes the offers, answers and candidates of a connection as RFC 8866 and its extensions allow")
    Stream<DynamicTest> peers() {
        return scenarios().stream().map(scenario -> LEDGER.test("peer " + scenario.name(), () -> {
            var network = new MemoryNetworkStack.Network();
            var candidates = new CopyOnWriteArrayList<String>();
            var differences = new ArrayList<SdpDifferences.Difference>();
            var name = scenario.name();
            var offererCertificate = DtlsCertificate.generateEcdsa();
            var answererCertificate = DtlsCertificate.generateRsa();
            try (var offerer = connection(network, "10.0.0.1", "fd00::1", offererCertificate, scenario.configure());
                 var answerer = connection(network, "10.0.0.2", "fd00::2", answererCertificate, _ -> {
                 })) {
                offerer.addListener(event -> {
                    if (event instanceof PeerConnectionEvent.IceCandidateGathered(var init, var _, var _)) {
                        candidates.add(init.candidate());
                    }
                });
                var created = new ArrayList<String>();
                scenario.prepare().accept(offerer);
                var offer = offerer.createOffer();
                created.add(offer.sdp());
                grammar(name + " offer before gathering", offer.sdp(), differences);
                fingerprints(name + " offer", offer.sdp(), offererCertificate, differences);
                offerer.setLocalDescription(offer);
                var full = gathered(offerer);
                grammar(name + " offer", full, differences);
                answerer.setRemoteDescription(JsepDescription.offer(full));
                var answer = answerer.createAnswer();
                grammar(name + " answer before gathering", answer.sdp(), differences);
                fingerprints(name + " answer", answer.sdp(), answererCertificate, differences);
                answerer.setLocalDescription(answer);
                var fullAnswer = gathered(answerer);
                grammar(name + " answer", fullAnswer, differences);
                offerer.setRemoteDescription(JsepDescription.answer(fullAnswer));
                for (var round = 1; round <= 2; round++) {
                    var reoffer = offerer.createOffer();
                    created.add(reoffer.sdp());
                    grammar(name + " re-offer " + round, reoffer.sdp(), differences);
                    fingerprints(name + " re-offer " + round, reoffer.sdp(), offererCertificate, differences);
                }
                if (scenario.iceRestart()) {
                    var restart = offerer.createOffer(new OfferOptions(true));
                    created.add(restart.sdp());
                    grammar(name + " restart offer", restart.sdp(), differences);
                    fingerprints(name + " restart offer", restart.sdp(), offererCertificate, differences);
                    offerer.setLocalDescription(restart);
                    grammar(name + " restart offer gathered", gathered(offerer), differences);
                }
                for (var violation : EmittedSdpSemantics.versions(created)) {
                    differences.add(violation.difference(name + " offers"));
                }
                // an empty candidate is the end of a generation's candidates (W3C RTCPeerConnectionIceEvent), no line
                var written = candidates.stream().filter(candidate -> !candidate.isEmpty()).toList();
                assertTrue(!written.isEmpty(), "the connection gathered no candidate");
                for (var candidate : written) {
                    candidate(name + " trickled candidate", candidate, differences);
                }
            }
            SdpDifferences.judge("peer " + name, differences);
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
                var certificate = DtlsCertificate.generateEcdsa();
                try (var answerer = connection(network, "10.0.0.2", "fd00::2", certificate, _ -> {
                })) {
                    var differences = new ArrayList<SdpDifferences.Difference>();
                    answerer.setRemoteDescription(JsepDescription.offer(capture.sdp()));
                    var answer = answerer.createAnswer();
                    grammar("before gathering", answer.sdp(), differences);
                    fingerprints("answer", answer.sdp(), certificate, differences);
                    answerer.setLocalDescription(answer);
                    grammar("gathered", gathered(answerer), differences);
                    SdpDifferences.judge(id, differences);
                }
            }));
        }
        return tests.stream();
    }
}
