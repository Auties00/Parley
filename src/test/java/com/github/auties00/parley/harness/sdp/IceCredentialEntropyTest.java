package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.peer.BundlePolicy;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnection;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.stream.Stream;

/// Checks the randomness of the ICE credentials Parley draws, which a grammar check cannot see: RFC 8839 section 5.4
/// (after RFC 8445 section 5.3) requires at least 24 bits of randomness in a username fragment and 128 in a password.
///
/// The credentials are drawn many times, from the offers of fresh connections (the credentials each media section
/// carries, read from the description by [SecondSdpReader]) and from `IceParameters.generate`, which the ICE agent
/// and the transports use and which never reaches a description. Each drawn value must be what the RFC grammar
/// allows (`ice-ufrag-att`, `ice-pwd-att`), and the randomness is estimated position by position: the sum, over the
/// character positions, of the Shannon entropy of the characters seen there, with the Miller-Madow correction of the
/// plug-in estimate. The sum bounds the entropy of the whole value from above, so an estimate below the RFC's
/// minimum is a value that cannot hold it, whatever the sample. (A value whose positions depend on each other has
/// less randomness than the sum, which this check cannot see.)
///
/// Accounted by [CaseLedger] (`target/harness/sdp-ice-credentials.tsv`).
@DisplayName("the randomness of the ICE credentials Parley draws")
@Timeout(value = 300, unit = TimeUnit.SECONDS)
class IceCredentialEntropyTest {
    private static final CaseLedger LEDGER = new CaseLedger("sdp-ice-credentials");

    /// RFC 8839 section 5.4: the bits of randomness a username fragment and a password must hold at least.
    private static final double UFRAG_BITS = 24;
    private static final double PASSWORD_BITS = 128;

    /// The connections whose offers are drawn: each offers three sections of their own (max-compat), so about 600
    /// credential pairs, against an alphabet of 64 characters per position.
    private static final int CONNECTIONS = 200;
    /// The draws of `IceParameters.generate`.
    private static final int DRAWS = 600;

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// A username fragment and password drawn together.
    record Credentials(String ufrag, String password) {
    }

    @TestFactory
    @DisplayName("draws credentials with the randomness RFC 8839 section 5.4 requires")
    Stream<DynamicTest> credentials() {
        var tests = new ArrayList<DynamicTest>();
        var sources = new java.util.LinkedHashMap<String, java.util.function.Supplier<List<Credentials>>>();
        sources.put("offers", IceCredentialEntropyTest::offered);
        sources.put("IceParameters.generate(false)", () -> generated(false));
        sources.put("IceParameters.generate(true)", () -> generated(true));
        for (var source : sources.entrySet()) {
            var drawn = new Memo(source.getValue());
            tests.add(LEDGER.test(source.getKey() + " ice-ufrag", () -> judge(source.getKey(), "ice-ufrag",
                    drawn.get(), Credentials::ufrag, UFRAG_BITS)));
            tests.add(LEDGER.test(source.getKey() + " ice-pwd", () -> judge(source.getKey(), "ice-pwd",
                    drawn.get(), Credentials::password, PASSWORD_BITS)));
        }
        return tests.stream();
    }

    /// Draws a source's credentials once, for the two cases that judge them.
    private static final class Memo {
        private final java.util.function.Supplier<List<Credentials>> source;
        private List<Credentials> drawn;

        Memo(java.util.function.Supplier<List<Credentials>> source) {
            this.source = source;
        }

        synchronized List<Credentials> get() {
            if (drawn == null) {
                drawn = source.get();
            }
            return drawn;
        }
    }

    private static void judge(String source, String attribute, List<Credentials> drawn,
                              Function<Credentials, String> part, double minimum) {
        if (drawn.size() < 100) {
            throw new AssertionError(source + ": only " + drawn.size() + " credentials were drawn");
        }
        var values = drawn.stream().map(part).toList();
        for (var value : values) {
            var findings = SdpGrammar.load().checkLine("a=" + attribute + ":" + value);
            if (!findings.isEmpty()) {
                throw new AssertionError(source + ": a drawn " + attribute + " is not what the RFC grammar allows: "
                        + findings.getFirst());
            }
        }
        var bits = entropy(values);
        if (bits < minimum) {
            throw new AssertionError(source + ": the drawn " + attribute + " values hold at most "
                    + String.format(java.util.Locale.ROOT, "%.1f", bits) + " bits of randomness over "
                    + values.size() + " draws, below the " + (int) minimum + " bits RFC 8839 section 5.4 requires");
        }
    }

    /// {@return the sum over character positions of the Miller-Madow estimate of the entropy of the characters seen
    /// at that position, in bits}
    static double entropy(List<String> values) {
        var longest = values.stream().mapToInt(String::length).max().orElse(0);
        var total = 0.0;
        for (var position = 0; position < longest; position++) {
            var counts = new HashMap<Character, Integer>();
            var n = 0;
            for (var value : values) {
                if (position < value.length()) {
                    counts.merge(value.charAt(position), 1, Integer::sum);
                    n++;
                }
            }
            var plugIn = 0.0;
            for (var count : counts.values()) {
                var p = (double) count / n;
                plugIn -= p * Math.log(p) / Math.log(2);
            }
            total += plugIn + (counts.size() - 1) / (2.0 * n * Math.log(2));
        }
        return total;
    }

    /// {@return the credentials of the sections of fresh connections' offers, each distinct pair of an offer once}
    private static List<Credentials> offered() {
        var drawn = new ArrayList<Credentials>();
        var network = new MemoryNetworkStack.Network();
        var second = new SecondSdpReader(SdpGrammar.load());
        for (var i = 0; i < CONNECTIONS; i++) {
            var builder = Configuration.builder()
                    .networkStack(new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                            InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false))))
                    .tcpCandidates(false)
                    .bundlePolicy(BundlePolicy.MAX_COMPAT);
            try (var pc = PeerConnection.create(builder.build())) {
                pc.addTrack(LocalTrack.audio("mic"), "s");
                pc.addTrack(LocalTrack.video("camera"), "s");
                pc.createDataChannel("chat");
                var offer = pc.createOffer().sdp();
                var pairs = new LinkedHashSet<Credentials>();
                var section = new HashMap<String, String>();
                for (var line : (offer + "m=").split("\r?\n")) {
                    if (line.startsWith("m=")) {
                        if (section.containsKey("ufrag") && section.containsKey("password")) {
                            pairs.add(new Credentials(section.get("ufrag"), section.get("password")));
                        }
                        section.clear();
                        continue;
                    }
                    if (!line.startsWith("a=ice-ufrag:") && !line.startsWith("a=ice-pwd:")) {
                        continue;
                    }
                    if (!(second.readAttribute(line) instanceof SecondSdpReader.Reading.Accepted(var fields))) {
                        throw new AssertionError("the offer holds a credential line the RFC grammar rejects: " + line);
                    }
                    section.putAll(fields);
                }
                drawn.addAll(pairs);
            }
        }
        return drawn;
    }

    private static List<Credentials> generated(boolean lite) {
        var drawn = new ArrayList<Credentials>();
        for (var i = 0; i < DRAWS; i++) {
            var parameters = lite ? IceParameters.generate(true) : IceParameters.generate(false);
            drawn.add(new Credentials(parameters.usernameFragment(), parameters.password()));
        }
        return drawn;
    }
}
