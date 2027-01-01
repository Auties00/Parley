package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.harness.sdp.abnf.AbnfNode;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

/// Reads `stun:`, `stuns:`, `turn:` and `turns:` URIs with Parley (`IceServer`) and by RFC 7064 and RFC 7065 (their
/// ABNF over RFC 3986's `host` and `port`), and checks that both agree on whether the URI is one and on its host, port,
/// security and transport. Where the URI leaves them out, the RFCs give the port, 3478 or 5349 for the secure schemes
/// (RFC 7064 section 3.2, RFC 7065 section 3.2), and the transport, UDP for `turn:` and TLS over TCP for `turns:`
/// (RFC 7065 section 3.2, after RFC 5928). The URIs are built from hosts, ports and transports at and around what the
/// grammar allows. Accounted by [CaseLedger] (`target/harness/sdp-ice-uri.tsv`); a difference fails unless a row of
/// `sdp-differences.tsv` of subject `URI` and the difference's outcome as its kind covers it.
@DisplayName("Parley's reading of STUN and TURN URIs")
class IceUriReadingTest {
    private static final CaseLedger LEDGER = new CaseLedger("sdp-ice-uri");

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    static List<String> inputs() {
        var hosts = List.of("stun.example.org", "192.0.2.1", "[2001:db8::1]", "my_host", "a%2Db", "example.com.",
                "[v1.x]", "-x", "host name", "[2001:db8::1", "256.1.1.1");
        var ports = List.of("", ":3478", ":1", ":0", ":65535", ":65536", ":", ":03478", ":x");
        var uris = new ArrayList<String>();
        for (var scheme : List.of("stun", "stuns", "turn", "turns", "STUN", "Turn")) {
            for (var host : hosts) {
                for (var port : ports) {
                    uris.add(scheme + ":" + host + port);
                }
            }
        }
        for (var scheme : List.of("turn", "turns")) {
            for (var transport : List.of("udp", "tcp", "UDP", "tls", "", "sctp")) {
                uris.add(scheme + ":turn.example.org?transport=" + transport);
                uris.add(scheme + ":192.0.2.1:3478?transport=" + transport);
            }
        }
        uris.addAll(List.of("stun://stun.example.org", "stun:stun.example.org?transport=udp", "turn:", "stun:",
                "turn:turn.example.org#x", "turn:user@turn.example.org"));
        return List.copyOf(uris);
    }

    @TestFactory
    @DisplayName("reads every URI as RFC 7064 and RFC 7065 do")
    Stream<DynamicTest> uris() {
        return inputs().stream().distinct().map(uri -> LEDGER.test(uri, () -> {
            var rfc = rfcReading(uri);
            var parley = parleyReading(uri);
            if (rfc.equals(parley) || rfc.containsKey("refused") && parley.containsKey("refused")) {
                return;
            }
            // a transport the RFCs leave to future documents (DTLS for turns:, a transport-ext) names nothing a
            // client can use, so refusing it agrees with them
            if ("unsupported".equals(rfc.get("transport")) && parley.containsKey("refused")) {
                return;
            }
            var kind = rfc.containsKey("refused") ? "PARLEY_ACCEPTS_INVALID"
                    : parley.containsKey("refused") ? "PARLEY_REJECTS_VALID" : "VALUE";
            SdpDifferences.judge(uri, List.of(new SdpDifferences.Difference(kind, "URI", uri,
                    kind + ": rfc=" + rfc + " parley=" + parley)));
        }));
    }

    /// {@return the URI as the RFCs read it: host, port, secure and transport, in that order (a failure message prints
    /// the map, so its order is part of the message the known failures match), or `refused` with the reason}
    static Map<String, String> rfcReading(String uri) {
        var grammar = SdpGrammar.load();
        var findings = grammar.checkIceUri(uri);
        if (!findings.isEmpty()) {
            return Map.of("refused", findings.getFirst().rule());
        }
        var scheme = uri.substring(0, uri.indexOf(':')).toLowerCase(Locale.ROOT);
        var turn = scheme.startsWith("turn");
        var tree = grammar.parse(turn ? "rfc7065" : "rfc7064", turn ? "turnURI" : "stunURI", uri).orElseThrow();
        var reading = new LinkedHashMap<String, String>();
        var secure = scheme.endsWith("s");
        var host = tree.textOf("host").orElseThrow();
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (host.isEmpty()) {
            // RFC 3986 lets a reg-name be empty, but RFC 7064 and RFC 7065 section 3.2 call <host> required
            return Map.of("refused", "RFC 7064/7065 section 3.2: the required <host> part");
        }
        reading.put("host", canonicalHost(host));
        // RFC 3986 section 3.2.3: an empty port is no port
        var port = tree.find("port").map(AbnfNode::text).filter(text -> !text.isEmpty());
        reading.put("port", port.map(SecondSdpReader::number).orElse(secure ? "5349" : "3478"));
        reading.put("secure", Boolean.toString(secure));
        if (turn) {
            var transport = tree.find("transport").map(node -> node.text().toLowerCase(Locale.ROOT));
            reading.put("transport", switch (transport.orElse(secure ? "tcp" : "udp")) {
                case "udp" -> secure ? "unsupported" : "UDP";
                case "tcp" -> secure ? "TLS" : "TCP";
                default -> "unsupported";
            });
        }
        return Collections.unmodifiableMap(reading);
    }

    /// {@return the URI as Parley reads it, in the fields of [#rfcReading(String)]}
    static Map<String, String> parleyReading(String uri) {
        try {
            var scheme = uri.substring(0, Math.max(0, uri.indexOf(':'))).toLowerCase(Locale.ROOT);
            var reading = new LinkedHashMap<String, String>();
            if (scheme.startsWith("turn")) {
                var server = IceServer.of(uri, "user", "password").turnServers().getFirst();
                reading.put("host", canonicalHost(server.host()));
                reading.put("port", Integer.toString(server.port()));
                // a TURN server is reached securely exactly when its transport is TLS (RFC 7065 section 3.2)
                reading.put("secure", Boolean.toString(server.transport() == TurnTransport.TLS));
                reading.put("transport", server.transport().name());
            } else {
                var server = IceServer.of(uri).stunServers().getFirst();
                reading.put("host", canonicalHost(server.host()));
                reading.put("port", Integer.toString(server.port()));
                reading.put("secure", Boolean.toString(server.secure()));
            }
            return Collections.unmodifiableMap(reading);
        } catch (IllegalArgumentException | IndexOutOfBoundsException exception) {
            return Map.of("refused", "IceServer: " + exception.getClass().getSimpleName());
        }
    }

    /// {@return an IP literal in its canonical form, any other host normalised as RFC 3986 section 6.2.2 says: in
    /// lower case (the host is case-insensitive, section 3.2.2), with a percent-encoded unreserved character decoded}
    private static String canonicalHost(String host) {
        try {
            return InetAddress.ofLiteral(host).getHostAddress();
        } catch (IllegalArgumentException exception) {
            var decoded = new StringBuilder();
            for (var i = 0; i < host.length(); i++) {
                var c = host.charAt(i);
                if (c == '%' && i + 2 < host.length()) {
                    var value = (char) Integer.parseInt(host.substring(i + 1, i + 3), 16);
                    if (Character.isLetterOrDigit(value) && value < 0x80 || "-._~".indexOf(value) >= 0) {
                        decoded.append(value);
                        i += 2;
                        continue;
                    }
                }
                decoded.append(c);
            }
            return decoded.toString().toLowerCase(Locale.ROOT);
        }
    }
}
