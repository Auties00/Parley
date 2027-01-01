package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.dtls.DtlsCipherSuite;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsNamedGroup;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsSrtpKeys;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// DTLS 1.2 and DTLS-SRTP against OpenSSL's `s_server` and `s_client` and GnuTLS's `gnutls-serv` and
/// `gnutls-cli`, over UDP on the loopback interface, in both roles, at the versions `tools/oracles/oracles.tsv` pins
/// ([Oracle]).
///
/// Each scenario (a role, suite, group, profile, key type and cookie setting) runs the program once and is three
/// cases:
/// - `handshake`: both sides complete, and application data Parley sends reaches the program;
/// - `data-from-peer`: application data the program sends (its standard input, or the echo of `gnutls-serv`)
///   reaches Parley;
/// - `agreement`: the suite, group and profile the program reports are the ones under test, the SRTP keys Parley
///   returns are the program's `EXTRACTOR-dtls_srtp` export cut by RFC 5764 section 4.2, and the certificate the
///   program saw is Parley's; the handshake negotiated the extended master secret (RFC 7627), in both hellos on the
///   wire and as `s_client` and GnuTLS report it; and under an AES-GCM suite no two records of an epoch Parley sent
///   carry the same explicit nonce (RFC 5288 section 3).
///
/// Some programs cannot report a part on some systems; such a case skips with the reason (and fails in a run that
/// requires every oracle), never passes: `s_server` reads a piped standard input with a blocking read on Windows
/// before it serves its socket, so it never prints the connection; MSYS2's `gnutls-serv` 3.8.12 times out every
/// DTLS handshake on Windows (against OpenSSL's `s_client` as well); MSYS2's `gnutls-cli` sends nothing it reads from
/// a piped standard input on Windows. A case a legitimate difference of [MatrixDifferences] covers does not compare.
/// The program logs are kept under `target/matrix-logs`. The runs are accounted by
/// [CaseLedger] (`target/harness/dtls-matrix-openssl.tsv`, `dtls-matrix-gnutls.tsv`).
@Tag("matrix")
@DisplayName("DTLS 1.2 and DTLS-SRTP against OpenSSL and GnuTLS")
class DtlsToolMatrixTest {
    private static final CaseLedger OPENSSL = new CaseLedger("dtls-matrix-openssl");
    private static final CaseLedger GNUTLS = new CaseLedger("dtls-matrix-gnutls");
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final boolean WINDOWS = System.getProperty("os.name", "").toLowerCase(Locale.ROOT)
            .startsWith("windows");
    private static final Path LOGS = Path.of("target", "matrix-logs");
    private static final HexFormat HEX = HexFormat.of();

    @AfterAll
    static void account() {
        try {
            OPENSSL.verify();
        } finally {
            GNUTLS.verify();
        }
    }

    /// The program on the other side.
    enum Tool {
        OPENSSL, GNUTLS
    }

    /// One run of a program.
    ///
    /// @param id         the scenario identifier
    /// @param tool       the program
    /// @param parleyRole Parley's role
    /// @param suite      the only suite either side offers
    /// @param group      the group both sides prefer
    /// @param profile    the only SRTP profile the program offers or accepts
    /// @param toolKey    the program's certificate key type
    /// @param parleyKey  Parley's certificate key type
    /// @param cookie     whether the server demands a cookie exchange
    record Scenario(String id, Tool tool, DtlsRole parleyRole, DtlsMatrixVocabulary.Suite suite,
                    DtlsMatrixVocabulary.Group group, DtlsMatrixVocabulary.Profile profile,
                    MatrixIdentity.KeyType toolKey, MatrixIdentity.KeyType parleyKey, boolean cookie) {
        /// {@return the program Parley talks to}
        Oracle oracle() {
            return switch (tool) {
                case OPENSSL -> Oracle.OPENSSL;
                case GNUTLS -> parleyRole == DtlsRole.CLIENT ? Oracle.GNUTLS_SERV : Oracle.GNUTLS_CLI;
            };
        }
    }

    /// What one run observed.
    ///
    /// @param failure        what Parley's handshake threw, or `null`
    /// @param keys           Parley's SRTP keys, or `null`
    /// @param state          Parley's state after the handshake
    /// @param output         the program's output
    /// @param fromPeer       the application data Parley received
    /// @param toPeer         the line Parley sent
    /// @param fromPeerLine   the line the program sent
    /// @param parleyEncoded  Parley's certificate
    /// @param parleySent     every DTLS datagram Parley sent
    /// @param parleyMessages the handshake messages Parley sent
    /// @param peerMessages   the handshake messages the program sent
    record Outcome(Throwable failure, DtlsSrtpKeys keys, DtlsState state, String output, List<String> fromPeer,
                   String toPeer, String fromPeerLine, byte[] parleyEncoded, List<byte[]> parleySent,
                   DtlsFlights.Messages parleyMessages, DtlsFlights.Messages peerMessages) {
    }

    /// {@return the scenarios of a program}
    static List<Scenario> scenarios(Tool tool) {
        var scenarios = new ArrayList<Scenario>();
        var x25519 = DtlsMatrixVocabulary.GROUPS.getFirst();
        var defaultProfile = DtlsMatrixVocabulary.PROFILES.getFirst();
        for (var role : DtlsRole.values()) {
            var roleName = role == DtlsRole.CLIENT ? "parley-client" : "parley-server";
            var prefix = tool.name().toLowerCase(Locale.ROOT) + "/" + roleName + "/";
            for (var suite : DtlsMatrixVocabulary.SUITES) {
                var key = suite.ecdsa() ? MatrixIdentity.KeyType.P256 : MatrixIdentity.KeyType.RSA;
                for (var profile : DtlsMatrixVocabulary.PROFILES) {
                    scenarios.add(new Scenario(prefix + "suite-profile/" + suite.name() + "/" + profile.name(), tool,
                            role, suite, x25519, profile, key, key, true));
                }
            }
            for (var group : DtlsMatrixVocabulary.GROUPS) {
                for (var suite : List.of(DtlsMatrixVocabulary.SUITES.get(0), DtlsMatrixVocabulary.SUITES.get(3))) {
                    var key = suite.ecdsa() ? MatrixIdentity.KeyType.P256 : MatrixIdentity.KeyType.RSA;
                    scenarios.add(new Scenario(prefix + "group/" + group.name() + "/" + suite.name(), tool, role,
                            suite, group, defaultProfile, key, key, true));
                }
            }
            for (var key : MatrixIdentity.KeyType.values()) {
                // the suite authenticates the server: its certificate is the one of the key under test only when the
                // side holding that key is the server
                var p256 = MatrixIdentity.KeyType.P256;
                var peerServer = role == DtlsRole.CLIENT ? key : p256;
                var parleyServer = role == DtlsRole.SERVER ? key : p256;
                scenarios.add(new Scenario(prefix + "key-type/peer-" + key.id, tool, role,
                        DtlsMatrixVocabulary.SUITES.get(peerServer.ecdsaSuites() ? 0 : 3), x25519, defaultProfile, key,
                        p256, true));
                scenarios.add(new Scenario(prefix + "key-type/parley-" + key.id, tool, role,
                        DtlsMatrixVocabulary.SUITES.get(parleyServer.ecdsaSuites() ? 0 : 3), x25519, defaultProfile,
                        p256, key, true));
            }
            if (role == DtlsRole.SERVER || tool == Tool.GNUTLS) {
                scenarios.add(new Scenario(prefix + "no-cookie", tool, role, DtlsMatrixVocabulary.SUITES.getFirst(),
                        x25519, defaultProfile, MatrixIdentity.KeyType.P256, MatrixIdentity.KeyType.P256, false));
            }
        }
        return scenarios;
    }

    @TestFactory
    @DisplayName("OpenSSL s_server and s_client")
    Stream<DynamicTest> openssl() {
        return cases(Tool.OPENSSL, OPENSSL);
    }

    @TestFactory
    @DisplayName("GnuTLS gnutls-serv and gnutls-cli")
    Stream<DynamicTest> gnutls() {
        return cases(Tool.GNUTLS, GNUTLS);
    }

    /// {@return the three cases of each scenario of a program}
    private static Stream<DynamicTest> cases(Tool tool, CaseLedger ledger) {
        var tests = new ArrayList<DynamicTest>();
        for (var scenario : scenarios(tool)) {
            if (scenario.parleyKey() == MatrixIdentity.KeyType.ED25519) {
                ledger.reject(scenario.id(), "Parley documents that its own certificate is an EC or RSA key "
                        + "(DtlsCertificate#of); it accepts an Ed25519 certificate only from the peer");
                continue;
            }
            var memo = new AtomicReference<Object>();
            MatrixDifferences.plan(ledger, scenario.id() + "/handshake",
                    () -> handshake(scenario, outcome(scenario, memo))).ifPresent(tests::add);
            MatrixDifferences.plan(ledger, scenario.id() + "/data-from-peer",
                    () -> dataFromPeer(scenario, outcome(scenario, memo))).ifPresent(tests::add);
            MatrixDifferences.plan(ledger, scenario.id() + "/agreement",
                    () -> agreement(scenario, outcome(scenario, memo))).ifPresent(tests::add);
        }
        return tests.stream();
    }

    /// {@return the outcome of a scenario, run the first time a case asks for it}
    private static Outcome outcome(Scenario scenario, AtomicReference<Object> memo) throws Exception {
        var oracle = scenario.oracle();
        oracle.require();
        if (oracle == Oracle.GNUTLS_SERV) {
            Oracle.require(!WINDOWS, "MSYS2's gnutls-serv 3.8.12 times out every DTLS handshake on Windows, against "
                    + "OpenSSL's s_client as well, so it cannot judge Parley here");
        }
        var known = memo.get();
        if (known == null) {
            try {
                known = run(scenario, oracle.require());
            } catch (Throwable throwable) {
                known = throwable;
            }
            memo.set(known);
        }
        if (known instanceof Throwable throwable) {
            throw new AssertionError("the run of " + scenario.id() + " failed", throwable);
        }
        return (Outcome) known;
    }

    /// Checks that both sides completed and Parley's data reached the program.
    private static void handshake(Scenario scenario, Outcome outcome) {
        assertNull(outcome.failure(), () -> "Parley's handshake failed: " + outcome.failure() + "\n--- "
                + scenario.oracle().name + " ---\n" + outcome.output());
        assertEquals(DtlsState.CONNECTED, outcome.state(), "Parley's state");
        if (scenario.oracle() == Oracle.GNUTLS_SERV) {
            assertTrue(outcome.fromPeer().stream().anyMatch(text -> text.contains(outcome.toPeer())),
                    () -> "gnutls-serv did not echo Parley's data: " + outcome.fromPeer());
        } else {
            assertTrue(outcome.output().contains(outcome.toPeer()), () -> scenario.oracle().name
                    + " did not print Parley's data\n" + outcome.output());
        }
    }

    /// Checks that data the program sent reached Parley.
    private static void dataFromPeer(Scenario scenario, Outcome outcome) {
        if (scenario.oracle() == Oracle.GNUTLS_CLI) {
            Oracle.require(!WINDOWS, "MSYS2's gnutls-cli sends nothing it reads from a piped standard input on "
                    + "Windows");
        }
        assertNull(outcome.failure(), "Parley's handshake failed: " + outcome.failure());
        assertTrue(outcome.fromPeer().stream().anyMatch(text -> text.contains(outcome.fromPeerLine())),
                () -> "Parley did not receive " + outcome.fromPeerLine() + ", only " + outcome.fromPeer());
    }

    /// Checks the suite, group, profile, keys and certificate the program reports.
    private static void agreement(Scenario scenario, Outcome outcome) {
        var output = outcome.output();
        if (scenario.oracle() == Oracle.OPENSSL && scenario.parleyRole() == DtlsRole.CLIENT) {
            Oracle.require(!WINDOWS, "OpenSSL's s_server reads a piped standard input with a blocking read on "
                    + "Windows before it serves its socket, so it completes the handshake inside a write and never "
                    + "prints the connection, its exported keys included");
        }
        assertNull(outcome.failure(), "Parley's handshake failed: " + outcome.failure());
        var exported = switch (scenario.tool()) {
            case OPENSSL -> {
                var cipher = scenario.parleyRole() == DtlsRole.CLIENT ? "CIPHER is " : "Cipher is ";
                assertTrue(output.contains(cipher + scenario.suite().openssl() + "\n")
                                || output.contains(cipher + scenario.suite().openssl() + "\r\n"),
                        () -> "OpenSSL did not report " + scenario.suite().openssl() + "\n" + output);
                assertTrue(output.contains("SRTP Extension negotiated, profile=" + scenario.profile().openssl()),
                        () -> "OpenSSL did not report " + scenario.profile().openssl() + "\n" + output);
                if (scenario.parleyRole() == DtlsRole.SERVER) {
                    // s_client prints its session, with the extended master secret (RFC 7627); s_server does not,
                    // so that role rests on the hellos on the wire, checked below for every program
                    assertTrue(output.contains("Extended master secret: yes"),
                            () -> "OpenSSL did not report the extended master secret\n" + output);
                    var temp = switch (scenario.group().name()) {
                        case "X25519" -> "Peer Temp Key: X25519,";
                        case "SECP256R1" -> "Peer Temp Key: ECDH, prime256v1,";
                        case "SECP384R1" -> "Peer Temp Key: ECDH, secp384r1,";
                        default -> "Peer Temp Key: ECDH, secp521r1,";
                    };
                    assertTrue(output.contains(temp), () -> "OpenSSL did not report " + temp + "\n" + output);
                }
                var certificate = firstPem(output);
                assertTrue(certificate.isPresent(), () -> "OpenSSL printed no certificate of Parley\n" + output);
                assertArrayEquals(outcome.parleyEncoded(), certificate.get(), "the certificate OpenSSL saw");
                yield hexAfter(output, "Keying material: ");
            }
            case GNUTLS -> {
                var description = Pattern.compile("- Description: \\(DTLS1\\.2-X\\.509\\)-\\(ECDHE-"
                        + Pattern.quote(scenario.group().name()) + "\\)-\\([^)]*\\)-\\("
                        + Pattern.quote(scenario.suite().gnutls().split(":")[0].substring(1)) + "\\)");
                assertTrue(description.matcher(output).find(), () -> "GnuTLS did not report DTLS 1.2, ECDHE-"
                        + scenario.group().name() + " and " + scenario.suite().gnutls() + "\n" + output);
                assertTrue(output.contains("SRTP profile: " + scenario.profile().gnutls()),
                        () -> "GnuTLS did not report " + scenario.profile().gnutls() + "\n" + output);
                // print_info of GnuTLS's src/common.c lists the session's options after "- Options:"
                assertTrue(Pattern.compile("- Options:[^\n]* extended master secret,").matcher(output).find(),
                        () -> "GnuTLS did not report the extended master secret (RFC 7627)\n" + output);
                yield hexAfter(output, "Key material: ");
            }
        };
        assertTrue(exported.isPresent(), () -> scenario.oracle().name + " printed no exported key\n" + output);
        var parleyClient = scenario.parleyRole() == DtlsRole.CLIENT;
        DtlsMatrixChecks.extendedMasterSecret(parleyClient ? outcome.parleyMessages() : outcome.peerMessages(),
                parleyClient ? outcome.peerMessages() : outcome.parleyMessages());
        if (scenario.suite().name().contains("_GCM_")) {
            DtlsMatrixChecks.explicitNonces(outcome.parleySent());
        }
        DtlsMatrixChecks.keys(outcome.keys(), scenario.parleyRole(), scenario.profile(), exported.get());
    }

    /// {@return the hexadecimal value after `marker`, or empty}
    private static Optional<byte[]> hexAfter(String output, String marker) {
        var matcher = Pattern.compile(Pattern.quote(marker) + "([0-9A-Fa-f]+)").matcher(output);
        return matcher.find() ? Optional.of(HEX.parseHex(matcher.group(1).toLowerCase(Locale.ROOT)))
                : Optional.empty();
    }

    /// {@return the first PEM certificate of the output}
    private static Optional<byte[]> firstPem(String output) {
        var matcher = Pattern.compile("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+)-----END CERTIFICATE-----")
                .matcher(output);
        return matcher.find() ? Optional.of(Base64.getMimeDecoder().decode(matcher.group(1))) : Optional.empty();
    }

    /// Runs a scenario.
    private static Outcome run(Scenario scenario, Path executable) throws Exception {
        Files.createDirectories(LOGS);
        var directory = Files.createTempDirectory("parley-matrix");
        try {
            return run(scenario, executable, directory);
        } finally {
            ToolProcess.deleteTree(directory);
        }
    }

    /// Runs a scenario with its files in `directory`.
    private static Outcome run(Scenario scenario, Path executable, Path directory) throws Exception {
        var toolIdentity = MatrixIdentity.of(scenario.toolKey(), 1);
        var parleyIdentity = MatrixIdentity.of(scenario.parleyKey(), 0);
        var pem = toolIdentity.writePem(directory, "peer");
        var groups = new LinkedHashSet<DtlsMatrixVocabulary.Group>();
        groups.add(scenario.group());
        for (var key : List.of(scenario.toolKey(), scenario.parleyKey())) {
            var curve = switch (key) {
                case P256 -> "SECP256R1";
                case P384 -> "SECP384R1";
                case P521 -> "SECP521R1";
                default -> null;
            };
            DtlsMatrixVocabulary.GROUPS.stream().filter(group -> group.name().equals(curve)).forEach(groups::add);
        }
        var config = DtlsConfig.of(parleyIdentity.parley())
                .withVersions(Set.of(DtlsVersion.DTLS_1_2))
                .withCipherSuites(List.of(DtlsCipherSuite.valueOf(scenario.suite().name())))
                .withNamedGroups(groups.stream().map(group -> DtlsNamedGroup.valueOf(group.name())).toList())
                .withCookieExchange(scenario.cookie());
        var toPeer = "to-peer " + scenario.id();
        var fromPeerLine = "to-parley " + scenario.id().hashCode();
        var log = LOGS.resolve(scenario.id().replaceAll("[^A-Za-z0-9._-]+", "_") + ".log");
        var received = new CopyOnWriteArrayList<String>();
        var server = scenario.parleyRole() == DtlsRole.SERVER;
        try (var udp = UdpPath.open()) {
            var port = server ? udp.port() : freePort();
            var arguments = arguments(scenario, pem, groups, port);
            var dtls = DtlsTransport.over(udp, config);
            dtls.applicationData().setReceiver((packet, arrival) -> received.add(new String(
                    MatrixPackets.bytes(packet), StandardCharsets.UTF_8)));
            try {
                ToolProcess tool;
                Throwable failure = null;
                DtlsSrtpKeys keys = null;
                if (server) {
                    var keysOf = new AtomicReference<Object>();
                    var handshake = Thread.ofVirtual().start(() -> {
                        try {
                            keysOf.set(dtls.handshake(DtlsRole.SERVER, List.of(toolIdentity.fingerprint()), TIMEOUT));
                        } catch (Throwable throwable) {
                            keysOf.set(throwable);
                        }
                    });
                    tool = ToolProcess.start(executable, arguments, log);
                    tool.feed(fromPeerLine, Duration.ofMillis(100));
                    handshake.join(TIMEOUT.plusSeconds(5));
                    var result = keysOf.get();
                    if (result instanceof Throwable throwable) {
                        failure = throwable;
                    } else {
                        keys = (DtlsSrtpKeys) result;
                    }
                } else {
                    tool = ToolProcess.start(executable, arguments, log);
                    var ready = scenario.tool() == Tool.OPENSSL ? "ACCEPT" : "listening";
                    if (!tool.await(output -> output.contains(ready), TIMEOUT)) {
                        tool.close();
                        fail(executable.getFileName() + " did not start listening\n" + tool.output());
                    }
                    if (scenario.tool() == Tool.OPENSSL && WINDOWS) {
                        tool.feed(fromPeerLine, Duration.ofMillis(100));
                    }
                    udp.connect(port);
                    try {
                        keys = dtls.handshake(DtlsRole.CLIENT, List.of(toolIdentity.fingerprint()), TIMEOUT);
                    } catch (Throwable throwable) {
                        failure = throwable;
                    }
                }
                try {
                    if (failure == null) {
                        dtls.applicationData().send(ByteBuffer.wrap((toPeer + "\n").getBytes(StandardCharsets.UTF_8)));
                        if (!server && scenario.tool() == Tool.OPENSSL && !WINDOWS) {
                            tool.feed(fromPeerLine, Duration.ofMillis(100));
                        }
                        var echo = scenario.oracle() == Oracle.GNUTLS_SERV;
                        tool.await(output -> echo || output.contains(toPeer), Duration.ofSeconds(5));
                        var expected = echo ? toPeer : fromPeerLine;
                        var deadline = System.nanoTime() + 5_000_000_000L;
                        while (received.stream().noneMatch(text -> text.contains(expected))
                                && System.nanoTime() < deadline) {
                            Thread.sleep(20);
                        }
                        // the program prints the connection, and the exported keys with it, after the handshake
                        tool.await(output -> output.contains("Keying material: ") || output.contains("Key material: "),
                                Duration.ofSeconds(2));
                    }
                } finally {
                    tool.close();
                }
                var output = tool.output();
                return new Outcome(failure, keys, dtls.state(), output, List.copyOf(received), toPeer,
                        scenario.oracle() == Oracle.GNUTLS_SERV ? toPeer : fromPeerLine, parleyIdentity.encoded(),
                        udp.sentDtls(), udp.sentMessages(), udp.receivedMessages());
            } finally {
                dtls.close();
            }
        }
    }

    /// {@return the program's arguments}
    private static List<String> arguments(Scenario scenario, Path[] pem, Set<DtlsMatrixVocabulary.Group> groups,
                                          int port) {
        var length = String.valueOf(scenario.profile().materialLength());
        var server = scenario.parleyRole() == DtlsRole.CLIENT;
        return switch (scenario.tool()) {
            case OPENSSL -> {
                var arguments = new ArrayList<>(List.of(server ? "s_server" : "s_client", "-dtls1_2"));
                arguments.addAll(server ? List.of("-accept", "127.0.0.1:" + port, "-verify", "1", "-naccept", "1")
                        : List.of("-connect", "127.0.0.1:" + port));
                arguments.addAll(List.of("-cert", pem[0].toString(), "-key", pem[1].toString(), "-cipher",
                        scenario.suite().openssl(), "-groups", String.join(":", groups.stream()
                                .map(DtlsMatrixVocabulary.Group::openssl).toList()), "-use_srtp",
                        scenario.profile().openssl(), "-keymatexport", DtlsMatrixVocabulary.SRTP_LABEL,
                        "-keymatexportlen", length));
                yield arguments;
            }
            case GNUTLS -> {
                var priority = "NORMAL:-VERS-ALL:+VERS-DTLS1.2:-CIPHER-ALL:"
                        + scenario.suite().gnutls().split(":")[0] + ":-KX-ALL:"
                        + (scenario.suite().ecdsa() ? "+ECDHE-ECDSA" : "+ECDHE-RSA") + ":-GROUP-ALL:"
                        + String.join(":", groups.stream().map(group -> "+" + group.gnutls()).toList());
                var arguments = new ArrayList<String>();
                if (server) {
                    arguments.addAll(List.of("--udp", "--port", String.valueOf(port), "--echo",
                            "--require-client-cert"));
                    if (!scenario.cookie()) {
                        arguments.add("--nocookie");
                    }
                } else {
                    arguments.addAll(List.of("--udp", "--port", String.valueOf(port), "127.0.0.1", "--insecure"));
                }
                arguments.addAll(List.of("--x509certfile", pem[0].toString(), "--x509keyfile", pem[1].toString(),
                        "--srtp-profiles", scenario.profile().gnutls(), "--keymatexport",
                        DtlsMatrixVocabulary.SRTP_LABEL, "--keymatexportsize", length, "--priority", priority));
                yield arguments;
            }
        };
    }

    /// {@return a UDP port free on the loopback interface a moment ago}
    private static int freePort() throws java.net.SocketException {
        try (var socket = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))) {
            return socket.getLocalPort();
        }
    }
}
