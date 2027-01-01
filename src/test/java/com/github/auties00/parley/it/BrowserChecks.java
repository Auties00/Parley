package com.github.auties00.parley.it;

import com.github.auties00.parley.dtls.DtlsCipherSuite;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.RemoteTrack;
import com.github.auties00.parley.stats.CertificateStats;
import com.github.auties00.parley.stats.DataChannelStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.StatsReport;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The checks of the browser scenarios that take their definition of right from the browser: what it reports through
/// `getStats()` and what its Encoded Transforms see, never Parley's own reading of itself.
///
/// - [#assertNegotiated]: the browser names the DTLS version, cipher suite and SRTP protection profile Parley
///   negotiated, by the names of the IANA registries the W3C statistics require, and holds the certificates whose
///   SHA-256, computed here by the JDK, each side's `a=fingerprint` names.
/// - [#assertQuiescedCounters]: once both sides stopped sending, each RTP stream's sent counters equal the receiver's
///   received ones (RFC 3550 section 6.4.1: expected = received + lost), and each data channel's message and byte
///   counts agree; every mismatch is named, so one cannot hide another.
/// - [#assertFixtureFrames] and [#assertSameFrames]: the encoded frames the browser's Encoded Transform saw are the
///   bytes, RTP timestamp steps and key frame flags of the frames the sender was given, in order; a frame may be
///   missing only where lost packets, or packets the wire tap ([WireTapStack]) saw arrive late, explain it, and may
///   repeat only where a retransmission of its timestamp went out on the wire.
/// - [#assertSentOnce], [#assertCost] and [#assertDiscards]: on the wire, each frame went out once, in no more
///   packets than its length needs, with headers no longer than the negotiated extensions allow, and Parley
///   discarded no audio that arrived in time.
/// - [#assertSequences]: no RTP datagram of Parley's went out twice, which a receiver's SRTP replay check would
///   hide from every counter.
/// - [#assertRestrictedAgainstDtls13] and [#assertFingerprintRefused]: a case that restricts Parley's DTLS version met
///   a browser offering more, as its ClientHello on the wire shows; and Parley refuses a certificate its peer's
///   description does not name, which the browser reads as a failed DTLS transport.
///
/// A field a browser does not report goes through [BrowserDifferences], so it is never passed silently. Each
/// scenario [plans][#plan] the judgements it makes, and the ledger records the outcome of each, so a judgement that
/// failed or was never reached leaves a row too.
final class BrowserChecks {
    /// The DTLS version names of the W3C `RTCTransportStats.tlsVersion`: the two version bytes in upper-case hex,
    /// {254, 253} for DTLS 1.2 (RFC 6347 section 4.1) and {254, 252} for DTLS 1.3 (RFC 9147 section 5.3).
    static final Map<String, String> TLS_VERSIONS = Map.of("DTLS 1.2", "FEFD", "DTLS 1.3", "FEFC");

    /// The "Profile" column of the IANA DTLS-SRTP protection profile registry, which `RTCTransportStats.srtpCipher`
    /// names (RFC 5764 section 4.1.2 for the two AES-CM profiles, RFC 7714 section 14.2 for the two AEAD ones), each
    /// with the SDES crypto suite name of the same transform (RFC 4568 section 6.2, RFC 7714 section 14.1), which a
    /// browser may report instead.
    static final Map<SrtpProfile, List<String>> SRTP_PROFILE_NAMES = Map.of(
            SrtpProfile.AES128_CM_HMAC_SHA1_80, List.of("SRTP_AES128_CM_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_80"),
            SrtpProfile.AES128_CM_HMAC_SHA1_32, List.of("SRTP_AES128_CM_HMAC_SHA1_32", "AES_CM_128_HMAC_SHA1_32"),
            SrtpProfile.AEAD_AES_128_GCM, List.of("SRTP_AEAD_AES_128_GCM", "AEAD_AES_128_GCM"),
            SrtpProfile.AEAD_AES_256_GCM, List.of("SRTP_AEAD_AES_256_GCM", "AEAD_AES_256_GCM"));

    /// The "Description" column of the IANA TLS cipher suite registry, which `RTCTransportStats.dtlsCipher` names,
    /// for the values {0x13,0x01}, {0x13,0x02}, {0x13,0x03} (RFC 8446 appendix B.4), {0xC0,0x2B}, {0xC0,0x2C},
    /// {0xC0,0x2F}, {0xC0,0x30} (RFC 5289 section 3.2) and {0xCC,0xA8}, {0xCC,0xA9} (RFC 7905 section 2).
    static final Map<DtlsCipherSuite, String> CIPHER_SUITE_NAMES = Map.of(
            DtlsCipherSuite.TLS_AES_128_GCM_SHA256, "TLS_AES_128_GCM_SHA256",
            DtlsCipherSuite.TLS_AES_256_GCM_SHA384, "TLS_AES_256_GCM_SHA384",
            DtlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256, "TLS_CHACHA20_POLY1305_SHA256",
            DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            DtlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            DtlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            DtlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256");

    /// The value the page reports for a field the browser does not report.
    static final String ABSENT = "<absent>";

    /// How long a browser that reports a connected transport gets to report its certificates as well.
    static final Duration CERTIFICATE_WAIT = Duration.ofSeconds(10);

    /// How long the counters of both sides must stay still to count as quiesced.
    static final Duration QUIET = Duration.ofMillis(1500);

    /// How long both sides get to quiesce.
    static final Duration QUIESCE_TIMEOUT = Duration.ofSeconds(20);

    /// The directory of the ledgers, one `<browser>.tsv` per browser: every judgement each scenario planned when it
    /// started, then the outcome of each, so `.github/scripts/browser-ledger.py` can check that every planned
    /// judgement has exactly one outcome.
    static final java.nio.file.Path LEDGER = java.nio.file.Path.of("target", "browser-checks");

    /// The directory the ledgers go to, [#LEDGER] but in the ledger's own tests.
    static volatile java.nio.file.Path ledgerDirectory = LEDGER;

    /// The outcomes a planned judgement can have; every one but the first is final.
    static final List<String> OUTCOMES = List.of("planned", "agreed", "let through", "failed", "skipped",
            "not reached");

    /// The scenario running on this thread, `null` outside [#begin] and [#end], as in the checks' own tests.
    private static final ThreadLocal<Scenario> SCENARIO = new ThreadLocal<>();

    private BrowserChecks() {
    }

    /// The judgements one scenario planned and the outcome each got so far.
    private static final class Scenario {
        private final Browser browser;
        private final String name;
        private final Map<String, String> outcomes = new java.util.LinkedHashMap<>();
        private int approved;
        private int unapproved;

        private Scenario(Browser browser, String name) {
            this.browser = browser;
            this.name = name;
        }
    }

    /// Starts the ledger of the scenario `name` on this thread; every judgement it makes must be [planned][#plan].
    static void begin(Browser browser, String name) {
        SCENARIO.set(new Scenario(browser, name + " @" + Long.toHexString(System.nanoTime())));
    }

    /// Plans `judgements`, each of which the running scenario must make once; a scenario outside [#begin] plans
    /// nothing.
    static void plan(String... judgements) {
        var scenario = SCENARIO.get();
        if (scenario == null) {
            return;
        }
        for (var judgement : judgements) {
            if (scenario.outcomes.putIfAbsent(judgement, "planned") != null) {
                throw new IllegalStateException("the judgement " + judgement + " is planned twice");
            }
            write(scenario, judgement, "planned", "-", "-");
        }
    }

    /// Ends the scenario's ledger: a planned judgement the scenario never made is `skipped` when the scenario was
    /// `aborted`, and otherwise `not reached`.
    ///
    /// @throws AssertionError when the scenario passed without making a planned judgement, so a check that
    ///                        silently did not run fails the scenario
    static void end(boolean aborted, boolean failed) {
        var scenario = SCENARIO.get();
        SCENARIO.remove();
        if (scenario == null) {
            return;
        }
        var missing = new ArrayList<String>();
        for (var entry : scenario.outcomes.entrySet()) {
            if (entry.getValue().equals("planned")) {
                var outcome = aborted ? "skipped" : "not reached";
                write(scenario, entry.getKey(), outcome, "-", aborted ? "the scenario was skipped"
                        : "the scenario stopped before this judgement");
                missing.add(entry.getKey());
            }
        }
        if (!aborted && !failed && !missing.isEmpty()) {
            throw new AssertionError("the scenario passed without making the judgements it planned: " + missing);
        }
    }

    /// A judgement's body, returning what it found, for the ledger.
    @FunctionalInterface
    interface Judgement {
        String run() throws InterruptedException;
    }

    /// Makes the judgement `name` through `body` and writes its outcome: `agreed`, `let through` when an approved
    /// difference row let part of it through, `failed` when it threw or met a difference the owner has not approved
    /// in a required run, `skipped` when it aborted the scenario or met such a difference in a developer run.
    static void judge(String name, String judge, Judgement body) throws InterruptedException {
        var scenario = SCENARIO.get();
        if (scenario == null) {
            body.run();
            return;
        }
        var outcome = scenario.outcomes.get(name);
        if (outcome == null) {
            throw new IllegalStateException("the judgement " + name + " is not planned; planned: "
                    + scenario.outcomes.keySet());
        }
        if (!outcome.equals("planned")) {
            throw new IllegalStateException("the judgement " + name + " is made twice");
        }
        var approved = scenario.approved;
        var unapproved = scenario.unapproved;
        String detail;
        try {
            detail = body.run();
        } catch (org.opentest4j.TestAbortedException aborted) {
            finish(scenario, name, "skipped", judge, aborted.getMessage());
            throw aborted;
        } catch (Throwable failure) {
            finish(scenario, name, "failed", judge, String.valueOf(failure.getMessage()));
            throw failure;
        }
        if (scenario.unapproved > unapproved) {
            finish(scenario, name, InteropRequirement.required() ? "failed" : "skipped", judge,
                    "met a difference the owner has not approved; " + detail);
        } else {
            finish(scenario, name, scenario.approved > approved ? "let through" : "agreed", judge, detail);
        }
    }

    /// Records that the running scenario met a difference, approved or not, for the outcome of its judgement.
    static void difference(String id, boolean approved, String observed) {
        var scenario = SCENARIO.get();
        if (scenario == null) {
            return;
        }
        if (approved) {
            scenario.approved++;
        } else {
            scenario.unapproved++;
        }
        write(scenario, "-", "difference", "browser-differences.tsv", (approved ? "approved " : "unapproved ") + id
                + ": " + observed);
    }

    /// Records in the running scenario's ledger one comparison the judgement `judgement` made, `agreed` or not, so a
    /// judgement that compares many counters shows each, and one known mismatch cannot stand for the others.
    static void compared(String judgement, boolean agreed, String what) {
        var scenario = SCENARIO.get();
        if (scenario == null) {
            return;
        }
        write(scenario, judgement, "compared", "-", (agreed ? "agreed: " : "failed: ") + what);
    }

    private static void finish(Scenario scenario, String name, String outcome, String judge, String detail) {
        scenario.outcomes.put(name, outcome);
        write(scenario, name, outcome, judge, detail);
    }

    /// Appends one row to the ledger of the scenario's browser.
    private static synchronized void write(Scenario scenario, String judgement, String record, String judge,
                                           String detail) {
        try {
            var directory = ledgerDirectory;
            java.nio.file.Files.createDirectories(directory);
            var file = directory.resolve(scenario.browser.name() + ".tsv");
            if (java.nio.file.Files.notExists(file)) {
                java.nio.file.Files.writeString(file, "# scenario\tjudgement\trecord\tjudge\tdetail\n");
            }
            var line = String.join("\t", clean(scenario.name), clean(judgement), record, clean(judge),
                    clean(detail));
            java.nio.file.Files.writeString(file, line + "\n", java.nio.file.StandardOpenOption.APPEND);
        } catch (java.io.IOException exception) {
            throw new java.io.UncheckedIOException(exception);
        }
    }

    private static String clean(String text) {
        var flat = text.replaceAll("[\\t\\r\\n]+", " ");
        return flat.length() > 2000 ? flat.substring(0, 2000) + "..." : flat;
    }

    /// What a scenario forced Parley to negotiate, each empty when it left the choice to the two sides.
    ///
    /// @param version the version name, a key of [#TLS_VERSIONS]
    /// @param suite   the cipher suite
    /// @param profile the SRTP protection profile
    /// @param media   whether the connection carries RTP, so the browser has an SRTP profile to report
    record Expected(Optional<String> version, Optional<DtlsCipherSuite> suite, Optional<SrtpProfile> profile,
                    boolean media) {
        /// Nothing forced.
        static Expected any(boolean media) {
            return new Expected(Optional.empty(), Optional.empty(), Optional.empty(), media);
        }
    }

    /// Checks that the browser reports the DTLS version, cipher suite, SRTP profile, roles and certificates Parley
    /// negotiated, and what `expected` forced.
    static void assertNegotiated(Browser browser, BrowserPage page, ParleyPeer parley, Expected expected)
            throws InterruptedException {
        judge("negotiated", "getStats transport and certificate; IANA names; JDK SHA-256 of the DER",
                () -> negotiated(browser, page, parley, expected));
    }

    /// {@return what [#assertNegotiated] found, for the ledger}
    private static String negotiated(Browser browser, BrowserPage page, ParleyPeer parley, Expected expected)
            throws InterruptedException {
        // A browser's statistics can trail the connection it already carries data over
        var text = page.poll("return await ctx.transportInfo();", reply -> {
            var fields = BrowserPage.parseReport(reply);
            return "connected".equals(fields.get("dtlsState"))
                    && (!expected.media() || !ABSENT.equals(fields.getOrDefault("srtpCipher", ABSENT)));
        }, BrowserInterop.TIMEOUT, "a connected DTLS transport" + (expected.media() ? " with an SRTP profile" : ""));
        var browserSide = BrowserPage.parseReport(text);
        // The certificate statistics can appear later still; a browser that never reports them goes through the
        // differences list below
        var certificates = System.nanoTime() + CERTIFICATE_WAIT.toNanos();
        while (ABSENT.equals(browserSide.getOrDefault("remote.base64Certificate", ABSENT))
                && System.nanoTime() < certificates) {
            Thread.sleep(250);
            browserSide = BrowserPage.parseReport(page.run("return await ctx.transportInfo();"));
        }
        var stats = parley.pc.getStats();
        var transport = parley.transport();
        var where = "; the browser reports " + browserSide + "; Parley reports " + transport;

        assertEquals("1", browserSide.get("transports"), "BUNDLE should leave one transport" + where);

        var parleyVersion = transport.tlsVersion().orElseThrow(() -> new AssertionError("Parley names no version"
                + where));
        assertTrue(TLS_VERSIONS.containsValue(parleyVersion), "Parley's tlsVersion is no DTLS version" + where);
        expected.version().ifPresent(version -> assertEquals(TLS_VERSIONS.get(version), parleyVersion,
                "the forced version" + where));
        agree(browser, browserSide, "tlsVersion", parleyVersion, where);

        var parleySuite = transport.dtlsCipher().orElseThrow(() -> new AssertionError("Parley names no cipher suite"
                + where));
        assertTrue(CIPHER_SUITE_NAMES.containsValue(parleySuite), "Parley's dtlsCipher is no IANA name" + where);
        expected.suite().ifPresent(suite -> assertEquals(CIPHER_SUITE_NAMES.get(suite), parleySuite,
                "the forced cipher suite" + where));
        agree(browser, browserSide, "dtlsCipher", parleySuite, where);

        if (expected.media()) {
            var parleyProfile = transport.srtpCipher().orElseThrow(() -> new AssertionError(
                    "Parley names no SRTP profile" + where));
            var profile = SRTP_PROFILE_NAMES.entrySet().stream()
                    .filter(entry -> entry.getValue().getFirst().equals(parleyProfile)).map(Map.Entry::getKey)
                    .findFirst().orElseThrow(() -> new AssertionError("Parley's srtpCipher is no IANA profile name"
                            + where));
            expected.profile().ifPresent(forced -> assertEquals(forced, profile, "the forced SRTP profile" + where));
            var reported = browserSide.getOrDefault("srtpCipher", ABSENT);
            if (reported.equals(ABSENT)) {
                BrowserDifferences.accept(browser, "stats.transport.srtpCipher", "no srtpCipher" + where);
            } else if (!reported.equals(parleyProfile)) {
                assertEquals(SRTP_PROFILE_NAMES.get(profile).get(1), reported,
                        "the browser's SRTP profile, by its IANA or its SDES name" + where);
                BrowserDifferences.accept(browser, "stats.transport.srtpCipher.sdes-name",
                        "srtpCipher " + reported + " for " + parleyProfile);
            }
        }

        var parleyRole = transport.dtlsRole().orElseThrow(() -> new AssertionError("Parley names no DTLS role"
                + where)).name().toLowerCase(Locale.ROOT);
        agree(browser, browserSide, "dtlsRole", parleyRole.equals("client") ? "server" : "client", where);
        var parleyIceRole = transport.iceRole().name().toLowerCase(Locale.ROOT);
        assertTrue(Set.of("controlling", "controlled").contains(parleyIceRole), "Parley's ICE role" + where);
        agree(browser, browserSide, "iceRole", parleyIceRole.equals("controlling") ? "controlled" : "controlling",
                where);

        // Each certificate is fingerprinted here, with the JDK, and compared with the a=fingerprint of the side that
        // presented it, since a check of either side's own fingerprint would accept a side that lies about it
        var local = parley.pc.localDescription().map(JsepDescription::sdp).orElseThrow();
        var remote = parley.pc.remoteDescription().map(JsepDescription::sdp).orElseThrow();
        var parleyCertificate = certificate(browser, browserSide, "remote", where);
        var browserCertificate = certificate(browser, browserSide, "local", where);
        parleyCertificate.ifPresent(der -> assertTrue(fingerprints(local).contains(sha256Fingerprint(der)),
                "the certificate Parley presented to the browser has SHA-256 " + sha256Fingerprint(der)
                        + ", which Parley's a=fingerprint lines " + fingerprints(local) + " do not name" + where));
        browserCertificate.ifPresent(der -> {
            assertTrue(fingerprints(remote).contains(sha256Fingerprint(der)), "the browser's own certificate is not "
                    + "the one its a=fingerprint names" + where);
            var parleyView = transport.remoteCertificateId().flatMap(id -> stats.get(id, CertificateStats.class))
                    .orElseThrow(() -> new AssertionError("Parley names no remote certificate" + where));
            assertEquals(HexFormat.of().formatHex(der),
                    HexFormat.of().formatHex(Base64.getDecoder().decode(parleyView.base64Certificate())),
                    "the certificate Parley says the browser presented" + where);
        });
        return parleyVersion + " " + parleySuite + transport.srtpCipher().map(" "::concat).orElse("");
    }

    /// Checks that the browser's `field` equals `expected`, or lets an absent one through its difference row.
    private static void agree(Browser browser, Map<String, String> browserSide, String field, String expected,
                              String where) {
        var reported = browserSide.getOrDefault(field, ABSENT);
        if (reported.equals(ABSENT)) {
            BrowserDifferences.accept(browser, "stats.transport." + field, "no " + field + where);
            return;
        }
        assertEquals(expected, reported, "the browser's " + field + where);
    }

    /// {@return the DER of the browser's `side` certificate, empty when it reports none and its row allows that}
    private static Optional<byte[]> certificate(Browser browser, Map<String, String> browserSide, String side,
                                                String where) {
        var base64 = browserSide.getOrDefault(side + ".base64Certificate", ABSENT);
        if (base64.equals(ABSENT)) {
            BrowserDifferences.accept(browser, "stats.certificate.base64Certificate", "no " + side + " certificate"
                    + where);
            return Optional.empty();
        }
        var der = Base64.getDecoder().decode(base64);
        var reported = browserSide.getOrDefault(side + ".fingerprint", ABSENT);
        if (reported.equals(ABSENT)) {
            BrowserDifferences.accept(browser, "stats.certificate.fingerprint", "no " + side + " fingerprint"
                    + where);
        } else {
            assertEquals("sha-256", browserSide.get(side + ".fingerprintAlgorithm"), side + " certificate" + where);
            assertEquals(sha256Fingerprint(der), reported.toUpperCase(Locale.ROOT),
                    "the browser's fingerprint of its " + side + " certificate" + where);
        }
        return Optional.of(der);
    }

    /// {@return the SHA-256 fingerprints of the `a=fingerprint:sha-256` lines of `sdp`, upper case}
    static Set<String> fingerprints(String sdp) {
        return sdp.lines().filter(line -> line.toLowerCase(Locale.ROOT).startsWith("a=fingerprint:sha-256 "))
                .map(line -> line.substring("a=fingerprint:sha-256 ".length()).strip().toUpperCase(Locale.ROOT))
                .collect(Collectors.toSet());
    }

    /// {@return the RFC 8122 section 5 fingerprint of `der`: its SHA-256 in upper-case hex pairs joined by colons}
    static String sha256Fingerprint(byte[] der) {
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(sha256(der));
    }

    /// {@return the SHA-256 of `data`}
    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException exception) {
            throw new AssertionError("the JDK has no SHA-256", exception);
        }
    }

    /// {@return the frame hash the page records: the first 8 bytes of the SHA-256 of `data`, in lower-case hex}
    static String frameHash(byte[] data) {
        return HexFormat.of().formatHex(sha256(data), 0, 8);
    }

    /// {@return the frame hash of the remaining bytes of `data`, which it leaves unchanged}
    static String frameHash(ByteBuffer data) {
        var bytes = new byte[data.remaining()];
        data.duplicate().get(bytes);
        return frameHash(bytes);
    }

    /// Waits until neither the browser's RTP and data channel counters nor Parley's change for [#QUIET], then checks
    /// that every stream's and channel's sent counters equal the other side's received ones.
    ///
    /// The rule is the W3C statistics' definitions on both sides: `packetsSent` and `packetsReceived` count every RTP
    /// packet of the SSRC, `packetsLost` is RFC 3550's expected minus received, so on a path that loses nothing
    /// `packetsSent = packetsReceived + packetsLost`; `bytesSent` and `bytesReceived` count the payload, and
    /// `headerBytesSent` and `headerBytesReceived` the RTP headers with their extensions, of the same packets. Every
    /// pair is compared, and the failure names every mismatch, one per line.
    static void assertQuiescedCounters(Browser browser, BrowserPage page, ParleyPeer parley)
            throws InterruptedException {
        assertQuiescedCounters(browser, page, parley, Map.of(), null);
    }

    /// Waits until Parley's sent counters stop for [#QUIET] and returns the browser's counters then: the final
    /// counts of what the browser received from Parley, taken before the browser itself stops sending, since a
    /// browser may stop reporting a stream once its own sender on that transceiver stops.
    static Map<String, String> browserCountersOnceParleyQuiet(BrowserPage page, ParleyPeer parley)
            throws InterruptedException {
        var deadline = System.nanoTime() + QUIESCE_TIMEOUT.toNanos();
        var previous = Map.<String, Long>of();
        var stillSince = System.nanoTime();
        while (true) {
            var next = new TreeMap<String, Long>();
            parleyCounters(parley.pc.getStats()).forEach((name, value) -> {
                if (name.startsWith("out.")) {
                    next.put(name, value);
                }
            });
            var now = System.nanoTime();
            if (!next.equals(previous)) {
                stillSince = now;
                previous = next;
            } else if (now - stillSince >= QUIET.toNanos()) {
                return BrowserPage.parseReport(page.run("return await ctx.counters();"));
            }
            if (now > deadline) {
                throw new AssertionError("Parley's sent counters never stopped within " + QUIESCE_TIMEOUT + ": "
                        + next);
            }
            Thread.sleep(250);
        }
    }

    /// Does [#assertQuiescedCounters(Browser, BrowserPage, ParleyPeer)] with `seed`, counters the browser reported
    /// earlier, standing for the streams it no longer reports, and `tap`, the wire tap on Parley's side, which
    /// counts the browser's retransmission packets (see [#inboundMismatches]), or `null` for none.
    static void assertQuiescedCounters(Browser browser, BrowserPage page, ParleyPeer parley,
                                       Map<String, String> seed, WireTapStack tap) throws InterruptedException {
        judge("counters", "getStats inbound-rtp, outbound-rtp and data-channel; RFC 3550 6.4.1; the wire tap",
                () -> quiescedCounters(browser, page, parley, seed, tap));
    }

    /// {@return what [#assertQuiescedCounters(Browser, BrowserPage, ParleyPeer, Map, WireTapStack)] compared, for
    /// the ledger}
    private static String quiescedCounters(Browser browser, BrowserPage page, ParleyPeer parley,
                                           Map<String, String> seed, WireTapStack tap) throws InterruptedException {
        var deadline = System.nanoTime() + QUIESCE_TIMEOUT.toNanos();
        Map<String, String> browserSide = Map.of();
        Map<String, Long> parleySide = Map.of();
        Map<String, String> lastReported = Map.of();
        var stillSince = System.nanoTime();
        // A stream the browser stops reporting keeps the last values it reported, and goes through its difference
        // row below
        var everSeen = new HashMap<String, String>(seed);
        while (true) {
            var reported = BrowserPage.parseReport(page.run("return await ctx.counters();"));
            everSeen.putAll(reported);
            var nextBrowser = Map.copyOf(everSeen);
            var nextParley = parleyCounters(parley.pc.getStats());
            var now = System.nanoTime();
            if (!moving(browserSide, nextBrowser) && nextParley.equals(parleySide)) {
                if (now - stillSince >= QUIET.toNanos()) {
                    break;
                }
            } else {
                stillSince = now;
            }
            browserSide = nextBrowser;
            parleySide = nextParley;
            lastReported = reported;
            if (now > deadline) {
                throw new AssertionError("the counters never stopped moving within " + QUIESCE_TIMEOUT
                        + "; the browser's " + new TreeMap<>(browserSide) + "; Parley's " + parleySide);
            }
            Thread.sleep(250);
        }
        var stats = parley.pc.getStats();
        // A stream is gone when the browser reports none of its fields any more; fields of a stream that is still
        // reported come and go on their own
        var vanished = new java.util.TreeSet<String>();
        var reporting = new java.util.HashSet<String>();
        for (var name : lastReported.keySet()) {
            reporting.add(name.substring(0, name.lastIndexOf('.')));
        }
        for (var name : browserSide.keySet()) {
            var stream = name.substring(0, name.lastIndexOf('.'));
            if (!reporting.contains(stream)) {
                vanished.add(stream);
            }
        }
        if (!vanished.isEmpty()) {
            BrowserDifferences.accept(browser, "stats.rtp-stream.removed", "stopped reporting " + vanished
                    + " once the media stopped; their last values are compared");
        }
        // Every pair of counters is compared and every mismatch named, so a known mismatch of one stream cannot
        // hide another of the same or of a later stream or channel
        var mismatches = new ArrayList<String>();
        var agreements = new ArrayList<String>();
        var compared = new ArrayList<String>();
        for (var outbound : stats.all(OutboundRtpStreamStats.class)) {
            if (outbound.packetsSent() == 0) {
                continue;
            }
            var key = "in." + outbound.ssrc();
            if (!browserSide.containsKey(key + ".packetsReceived")) {
                mismatches.add("the browser has no inbound stream for Parley's SSRC " + outbound.ssrc());
                continue;
            }
            var received = browserNumber(browser, browserSide, key, "packetsReceived")
                    + browserNumber(browser, browserSide, key, "packetsLost");
            var bytes = browserNumber(browser, browserSide, key, "bytesReceived");
            var retransmitted = optionalNumber(browser, browserSide, key, "retransmittedPacketsReceived", false);
            var retransmittedBytes = optionalNumber(browser, browserSide, key, "retransmittedBytesReceived", false);
            var apart = false;
            if ((outbound.packetsSent() != received || outbound.bytesSent() != bytes) && retransmitted.isPresent()
                    && retransmittedBytes.isPresent()
                    && outbound.packetsSent() == received + retransmitted.getAsLong()
                    && outbound.bytesSent() == bytes + retransmittedBytes.getAsLong()) {
                // The counters agree once the retransmissions are added back, which the statistics define as
                // part of packetsReceived and bytesReceived
                BrowserDifferences.accept(browser, "stats.inbound-rtp.retransmissions-apart", "SSRC "
                        + outbound.ssrc() + ": packetsReceived and bytesReceived leave out the "
                        + retransmitted.getAsLong() + " retransmitted packets it counts apart");
                received += retransmitted.getAsLong();
                bytes += retransmittedBytes.getAsLong();
                apart = true;
            }
            compare(mismatches, agreements, outbound.packetsSent(), received,
                    "Parley's packetsSent against the browser's packetsReceived + packetsLost, SSRC " + outbound.ssrc());
            compare(mismatches, agreements, outbound.bytesSent(), bytes,
                    "Parley's bytesSent against the browser's bytesReceived, SSRC " + outbound.ssrc());
            if (outbound.framesSent().isPresent()) {
                var frames = optionalNumber(browser, browserSide, key, "framesReceived");
                if (frames.isPresent()) {
                    compare(mismatches, agreements, outbound.framesSent().getAsLong(), frames.getAsLong(),
                            "Parley's framesSent against the browser's framesReceived, SSRC " + outbound.ssrc());
                }
            }
            // A browser that counts retransmissions apart reports no header bytes of them, so its header bytes
            // can only be no more than Parley's
            var header = optionalNumber(browser, browserSide, key, "headerBytesReceived");
            if (header.isPresent() && apart) {
                if (header.getAsLong() > outbound.headerBytesSent()) {
                    mismatches.add("the browser's headerBytesReceived " + header.getAsLong() + " above Parley's "
                            + "headerBytesSent " + outbound.headerBytesSent() + ", SSRC " + outbound.ssrc());
                } else {
                    agreements.add("the browser's headerBytesReceived " + header.getAsLong() + " within Parley's "
                            + "headerBytesSent " + outbound.headerBytesSent() + ", SSRC " + outbound.ssrc());
                }
            } else if (header.isPresent()) {
                compare(mismatches, agreements, outbound.headerBytesSent(), header.getAsLong(),
                        "Parley's headerBytesSent against the browser's headerBytesReceived, SSRC " + outbound.ssrc());
            }
            compared.add("Parley's SSRC " + outbound.ssrc());
        }
        var browserSsrcs = browserSide.keySet().stream().filter(name -> name.startsWith("out.")
                        && name.endsWith(".packetsSent")).map(name -> name.substring(4, name.length() - 12))
                .collect(Collectors.toCollection(java.util.TreeSet::new));
        for (var ssrc : browserSsrcs) {
            var key = "out." + ssrc;
            var sent = browserNumber(browser, browserSide, key, "packetsSent");
            if (sent == 0) {
                continue;
            }
            var inbound = stats.all(InboundRtpStreamStats.class).stream()
                    .filter(candidate -> Long.toString(candidate.ssrc()).equals(ssrc)).findFirst();
            if (inbound.isEmpty()) {
                mismatches.add("Parley has no inbound stream for the browser's SSRC " + ssrc);
                continue;
            }
            var tag = parley.transport().srtpCipher().map(BrowserChecks::tagLength).orElse(OptionalInt.empty());
            var probes = tap == null || tag.isEmpty() ? Optional.<Probes>empty()
                    : rtxSsrc(browserSide, key, parley).map(rtx -> Probes.of(tap.packets(), Long.parseLong(ssrc), rtx,
                    tag.getAsInt()));
            var bytesSent = browserNumber(browser, browserSide, key, "bytesSent");
            var headerBytesSent = optionalNumber(browser, browserSide, key, "headerBytesSent");
            var found = inboundMismatches(ssrc, sent, bytesSent, headerBytesSent, inbound.get().packetsReceived(),
                    inbound.get().packetsLost(), inbound.get().bytesReceived(),
                    inbound.get().headerBytesReceived(), probes);
            if (found.isEmpty()) {
                agreements.add("the browser's packetsSent " + sent + ", bytesSent " + bytesSent
                        + headerBytesSent.stream().mapToObj(header -> " and headerBytesSent " + header).findFirst()
                        .orElse("") + " equal Parley's packetsReceived + packetsLost, bytesReceived and "
                        + "headerBytesReceived, SSRC " + ssrc);
            }
            mismatches.addAll(found);
            compared.add("the browser's SSRC " + ssrc);
        }
        for (var channel : stats.all(DataChannelStats.class)) {
            if (channel.dataChannelIdentifier().isEmpty()) {
                continue;
            }
            var key = "dc." + channel.dataChannelIdentifier().getAsInt();
            if (!browserSide.containsKey(key + ".messagesSent")) {
                mismatches.add("the browser has no data channel " + channel.dataChannelIdentifier().getAsInt());
                continue;
            }
            compare(mismatches, agreements, channel.messagesSent(), browserNumber(browser, browserSide, key, "messagesReceived"),
                    "messages Parley sent on channel " + channel.label());
            compare(mismatches, agreements, channel.bytesSent(), browserNumber(browser, browserSide, key, "bytesReceived"),
                    "bytes Parley sent on channel " + channel.label());
            compare(mismatches, agreements, browserNumber(browser, browserSide, key, "messagesSent"), channel.messagesReceived(),
                    "messages the browser sent on channel " + channel.label());
            compare(mismatches, agreements, browserNumber(browser, browserSide, key, "bytesSent"), channel.bytesReceived(),
                    "bytes the browser sent on channel " + channel.label());
            compared.add("channel " + channel.label());
        }
        var where = "the browser's counters " + new TreeMap<>(browserSide) + "; Parley's " + parleySide;
        if (compared.isEmpty()) {
            mismatches.add("no stream or channel to compare");
        }
        // Each comparison leaves a row of its own in the ledger, so the ones a known mismatch sits beside show
        // whether they agreed
        for (var agreement : agreements) {
            compared("counters", true, agreement);
        }
        for (var mismatch : mismatches) {
            compared("counters", false, mismatch);
        }
        if (!mismatches.isEmpty()) {
            throw new AssertionError("the quiesced counters differ in " + mismatches.size() + " places:\n"
                    + String.join("\n", mismatches) + "\n" + where);
        }
        return "quiesced counters of " + compared;
    }

    /// Adds a line to `mismatches` when `expected` and `actual` differ, and to `agreements` when they do not.
    private static void compare(List<String> mismatches, List<String> agreements, long expected, long actual,
                                String what) {
        if (expected != actual) {
            mismatches.add(what + ": expected " + expected + " but was " + actual + ", " + (expected - actual)
                    + " apart");
        } else {
            agreements.add(what + ": both " + expected);
        }
    }

    /// Adds a mismatch to `mismatches` when `expected` and `actual` differ.
    private static void differ(List<String> mismatches, long expected, long actual, String what) {
        if (expected != actual) {
            mismatches.add(what + ": expected " + expected + " but was " + actual);
        }
    }

    /// The fewest bytes an RTP packet's header takes, the fixed header of RFC 3550 section 5.1.
    static final int RTP_FIXED_HEADER = 12;

    /// The retransmission packets of one of the browser's streams that the wire tap saw arrive at Parley.
    ///
    /// @param rtxSsrc        the SSRC of the stream's RFC 4588 retransmissions
    /// @param padded         the retransmission packets with the padding bit set
    /// @param earlyPayloads  the payload length of each other retransmission packet that arrived before the
    ///                       stream's first packet: its length less its RTP header and SRTP authentication tag
    /// @param laterPayloads  the payload length of each other retransmission packet that arrived after it
    record Probes(long rtxSsrc, long padded, List<Integer> earlyPayloads, List<Integer> laterPayloads) {
        /// Copies the lists.
        Probes {
            earlyPayloads = List.copyOf(earlyPayloads);
            laterPayloads = List.copyOf(laterPayloads);
        }

        /// {@return the retransmission packets that arrived before the stream's first packet without the padding bit}
        long early() {
            return earlyPayloads.size();
        }

        /// {@return the retransmission packets of the stream `ssrc`, on `rtxSsrc`, among `packets`, whose SRTP
        /// authentication tags take `tagLength` bytes}
        static Probes of(List<WireTapStack.Packet> packets, long ssrc, long rtxSsrc, int tagLength) {
            var padded = 0L;
            var early = new ArrayList<Integer>();
            var later = new ArrayList<Integer>();
            var media = false;
            for (var packet : packets) {
                if (packet.direction() != WireTapStack.Direction.RECEIVED) {
                    continue;
                }
                if (packet.ssrc() == ssrc) {
                    media = true;
                } else if (packet.ssrc() == rtxSsrc) {
                    var payload = packet.length() - packet.headerLength() - tagLength;
                    if (packet.padding()) {
                        padded++;
                    } else if (!media) {
                        early.add(payload);
                    } else {
                        later.add(payload);
                    }
                }
            }
            return new Probes(rtxSsrc, padded, early, later);
        }
    }

    /// {@return the bytes of the SRTP authentication tag of an RTP packet under the profile `profile` names (by its
    /// IANA name), empty for a name it does not know: 10 for the 80-bit tag and 4 for the 32-bit one (RFC 5764
    /// section 4.1.2), 16 for the AEAD profiles (RFC 7714 section 8)}
    static OptionalInt tagLength(String profile) {
        return switch (profile) {
            case "SRTP_AES128_CM_HMAC_SHA1_80" -> OptionalInt.of(10);
            case "SRTP_AES128_CM_HMAC_SHA1_32" -> OptionalInt.of(4);
            case "SRTP_AEAD_AES_128_GCM", "SRTP_AEAD_AES_256_GCM" -> OptionalInt.of(16);
            default -> OptionalInt.empty();
        };
    }

    /// {@return the SSRC of the retransmissions of the browser's stream `key` (`out.<ssrc>`): its `rtxSsrc`
    /// statistic, or the `a=ssrc-group:FID` of the browser's own description (RFC 4588 section 8.7, RFC 5576
    /// section 4.2), empty when it names neither}
    private static Optional<Long> rtxSsrc(Map<String, String> browserSide, String key, ParleyPeer parley) {
        var reported = browserSide.get(key + ".rtxSsrc");
        if (reported != null) {
            return Optional.of(Long.parseLong(reported));
        }
        var ssrc = key.substring(key.indexOf('.') + 1);
        // The browser's description is the one Parley received, offer or answer
        return parley.pc.remoteDescription().map(JsepDescription::sdp).flatMap(sdp -> sdp.lines()
                .map(line -> line.strip().split(" "))
                .filter(fields -> fields.length == 3 && fields[0].equals("a=ssrc-group:FID")
                        && fields[1].equals(ssrc))
                .map(fields -> Long.parseLong(fields[2])).findFirst());
    }

    /// {@return the mismatches between the counters of the browser's RTP stream `ssrc` and Parley's inbound one}
    ///
    /// Packets the browser counted as sent that Parley counted neither received nor lost are named in one line when
    /// the wire accounts for them exactly: they are the retransmission packets `probes` counts with the padding bit,
    /// those without it that came before the stream's first packet, and `k` of the later ones, where the payload
    /// bytes the browser counted beyond Parley's are those of the early and the `k` later packets (with or without
    /// the 2-byte original sequence number RFC 4588 section 4 puts first, as the browser counts them), and the
    /// header bytes it counted beyond Parley's cover at least the fixed RTP header of each. Every other difference
    /// is a line of its own counter.
    static List<String> inboundMismatches(String ssrc, long packetsSent, long bytesSent, OptionalLong headerBytesSent,
                                          long packetsReceived, long packetsLost, long bytesReceived,
                                          long headerBytesReceived, Optional<Probes> probes) {
        var extraPackets = packetsSent - (packetsReceived + packetsLost);
        var extraBytes = bytesSent - bytesReceived;
        var extraHeader = headerBytesSent.isPresent() ? headerBytesSent.getAsLong() - headerBytesReceived : 0;
        if (extraPackets > 0 && headerBytesSent.isPresent() && extraHeader >= RTP_FIXED_HEADER * extraPackets
                && probes.isPresent()) {
            var found = probes.get();
            var later = extraPackets - found.padded() - found.early();
            if (later >= 0 && later <= found.laterPayloads().size()) {
                for (var sequenceNumber : new int[]{0, 2}) {
                    var target = extraBytes;
                    for (var payload : found.earlyPayloads()) {
                        target -= payload - sequenceNumber;
                    }
                    var sizes = found.laterPayloads().stream().mapToInt(payload -> payload - sequenceNumber)
                            .toArray();
                    if (target >= 0 && sums(sizes, (int) later, target)) {
                        return List.of("SSRC " + ssrc + ": the browser sent " + extraPackets + " packets more than "
                                + "Parley counted received or lost (packetsSent " + packetsSent + ", packetsReceived "
                                + packetsReceived + ", packetsLost " + packetsLost + "), as many as the wire shows of "
                                + "its retransmission SSRC " + found.rtxSsrc() + " with the padding bit ("
                                + found.padded() + "), before the stream's first packet (" + found.early() + ") and "
                                + "after it (" + later + " of " + found.laterPayloads().size() + "), whose payloads "
                                + (sequenceNumber == 0 ? "with" : "without") + " their original sequence numbers add "
                                + "up to the " + extraBytes + " payload bytes more (bytesSent " + bytesSent
                                + ", bytesReceived " + bytesReceived + "), with " + extraHeader + " header and "
                                + "padding bytes more (headerBytesSent " + headerBytesSent.getAsLong()
                                + ", headerBytesReceived " + headerBytesReceived + "), at least the "
                                + RTP_FIXED_HEADER + "-byte fixed RTP header of RFC 3550 section 5.1 for each");
                    }
                }
            }
        }
        var mismatches = new ArrayList<String>();
        differ(mismatches, packetsSent, packetsReceived + packetsLost,
                "the browser's packetsSent against Parley's packetsReceived + packetsLost, SSRC " + ssrc
                        + probes.map(found -> " (the wire shows " + found.padded() + " retransmission packets with "
                        + "the padding bit, " + found.early() + " without it before the stream's first packet and "
                        + found.laterPayloads().size() + " after it)").orElse(""));
        differ(mismatches, bytesSent, bytesReceived, "the browser's bytesSent against Parley's bytesReceived, SSRC "
                + ssrc);
        if (headerBytesSent.isPresent()) {
            differ(mismatches, headerBytesSent.getAsLong(), headerBytesReceived,
                    "the browser's headerBytesSent against Parley's headerBytesReceived, SSRC " + ssrc);
        }
        return mismatches;
    }

    /// {@return whether `count` of `sizes` add up to `target`}
    static boolean sums(int[] sizes, int count, long target) {
        if (count == 0 || target == 0) {
            return count == 0 && target == 0;
        }
        if (target > Integer.MAX_VALUE - 1) {
            return false;
        }
        var reachable = new boolean[count + 1][(int) target + 1];
        reachable[0][0] = true;
        for (var index = 0; index < sizes.length; index++) {
            var size = sizes[index];
            if (size < 0 || size > target) {
                continue;
            }
            for (var used = Math.min(count, index + 1); used >= 1; used--) {
                var row = reachable[used];
                var previous = reachable[used - 1];
                for (var sum = (int) target; sum >= size; sum--) {
                    if (previous[sum - size]) {
                        row[sum] = true;
                    }
                }
            }
        }
        return reachable[count][(int) target];
    }

    /// {@return whether a counter of `next` differs from `previous`; the page's timestamps and other fields that move
    /// on their own are left out}
    private static boolean moving(Map<String, String> previous, Map<String, String> next) {
        var counters = Set.of("packetsSent", "packetsReceived", "packetsLost", "bytesSent", "bytesReceived",
                "headerBytesSent", "headerBytesReceived", "messagesSent", "messagesReceived");
        for (var entry : next.entrySet()) {
            var name = entry.getKey().substring(entry.getKey().lastIndexOf('.') + 1);
            if (counters.contains(name) && !entry.getValue().equals(previous.get(entry.getKey()))) {
                return true;
            }
        }
        return false;
    }

    /// {@return the counters of Parley's RTP streams and data channels, keyed like the page's}
    private static Map<String, Long> parleyCounters(StatsReport stats) {
        var counters = new TreeMap<String, Long>();
        for (var outbound : stats.all(OutboundRtpStreamStats.class)) {
            counters.put("out." + outbound.ssrc() + ".packetsSent", outbound.packetsSent());
            counters.put("out." + outbound.ssrc() + ".bytesSent", outbound.bytesSent());
        }
        for (var inbound : stats.all(InboundRtpStreamStats.class)) {
            counters.put("in." + inbound.ssrc() + ".packetsReceived", inbound.packetsReceived());
            counters.put("in." + inbound.ssrc() + ".bytesReceived", inbound.bytesReceived());
        }
        for (var channel : stats.all(DataChannelStats.class)) {
            counters.put("dc." + channel.label() + ".messagesSent", channel.messagesSent());
            counters.put("dc." + channel.label() + ".messagesReceived", channel.messagesReceived());
        }
        return counters;
    }

    /// {@return the browser's number `field` of the stream or channel `key`; a field it does not report goes through
    /// its difference row and counts as `0`}
    private static long browserNumber(Browser browser, Map<String, String> browserSide, String key, String field) {
        return optionalNumber(browser, browserSide, key, field).orElse(0);
    }

    /// {@return the browser's number `field` of `key`, empty when the browser does not report it and its difference
    /// row allows that}
    private static OptionalLong optionalNumber(Browser browser, Map<String, String> browserSide, String key,
                                               String field) {
        return optionalNumber(browser, browserSide, key, field, true);
    }

    /// {@return the browser's number `field` of `key`, empty when the browser does not report it; only a `required`
    /// field goes through its difference row then}
    private static OptionalLong optionalNumber(Browser browser, Map<String, String> browserSide, String key,
                                               String field, boolean required) {
        var value = browserSide.get(key + "." + field);
        if (value == null && !required) {
            return OptionalLong.empty();
        }
        if (value == null) {
            var type = key.substring(0, key.indexOf('.'));
            BrowserDifferences.accept(browser, "stats." + type + "." + field, "no " + field + " for " + key);
            return OptionalLong.empty();
        }
        return OptionalLong.of(Math.round(Double.parseDouble(value)));
    }

    /// {@return the entries of `log` from three before `index` to three after it, for a failure message}
    private static String around(List<FrameEntry> log, int index) {
        return "; " + log.size() + " frames recorded, frames " + Math.max(0, index - 3) + " on: "
                + log.subList(Math.max(0, index - 3), Math.min(log.size(), index + 4));
    }

    /// One encoded frame an Encoded Transform recorded.
    ///
    /// @param hash      the first 8 bytes of the SHA-256 of its data, hex
    /// @param timestamp its RTP timestamp, empty when the browser gives none
    /// @param type      `key`, `delta` or `empty` for video, `audio` for audio
    /// @param length    its length in bytes
    record FrameEntry(String hash, OptionalLong timestamp, String type, int length) {
        /// {@return the entries of a page frame log, one per line}
        static List<FrameEntry> parse(String text) {
            var entries = new ArrayList<FrameEntry>();
            for (var line : text.split("\n")) {
                if (line.isBlank()) {
                    continue;
                }
                var parts = line.strip().split(" ");
                if (parts.length != 4) {
                    throw new AssertionError("malformed frame log line: " + line);
                }
                var timestamp = parts[1].equals(ABSENT) ? OptionalLong.empty()
                        : OptionalLong.of(Long.parseLong(parts[1]) & 0xFFFFFFFFL);
                entries.add(new FrameEntry(parts[0], timestamp, parts[2], Integer.parseInt(parts[3])));
            }
            return List.copyOf(entries);
        }
    }

    /// What the wire tap saw of one stream Parley sent, for the repeats a browser records: the RTP timestamps that
    /// went out in RFC 4588 retransmission packets, which keep the timestamp of the packet they repeat (RFC 4588
    /// section 4), with how many such packets carried each.
    ///
    /// @param retransmitted         the retransmission packets of each RTP timestamp
    /// @param browserRetransmitted  the browser's `retransmittedPacketsReceived` of the stream, empty when it reports
    ///                              none
    record Resent(Map<Long, Integer> retransmitted, OptionalLong browserRetransmitted) {
        /// Nothing resent: no repeat is explained.
        static final Resent NONE = new Resent(Map.of(), OptionalLong.empty());
    }

    /// Checks that the frames a browser received, as its Encoded Transform recorded them, are the frames of
    /// `fixture` Parley was given, in order.
    ///
    /// Each recorded frame must have the bytes of one fixture frame and follow the one before it in the clip, which
    /// the writer loops, with an RTP timestamp `fixture.step()` later (mod 2^32) and the video key frame flag of
    /// that frame. After `k` missing frames the next one must be the `k + 1`-th after the last and its timestamp
    /// `(k + 1) * fixture.step()` later, and the frames missing over the whole log can be no more than the `lost`
    /// packets, since each needs one; the sequence may start and end anywhere in the clip. A frame recorded again
    /// with the bytes and RTP timestamp it had before is a repeat, which only a retransmission explains: the browser
    /// reassembles a frame whose packets arrive again (RFC 4588 lets a sender retransmit what the receiver holds), so
    /// each repeat of a timestamp needs one retransmission packet of that timestamp in `resent`, and all of them
    /// together no more than the browser counted.
    ///
    /// @param what    the stream, for the messages
    /// @param lost    the packets the browser reports lost on the stream
    /// @param minimum how many frames the browser must have recorded
    /// @param resent  the retransmissions that may explain a repeat
    static void assertFixtureFrames(Browser browser, String what, Fixture fixture, List<FrameEntry> received,
                                    long lost, int minimum, Resent resent) throws InterruptedException {
        judge("frames " + what, "receiver Encoded Transform; the clip's bytes; RFC 4588 timestamps on the wire",
                () -> fixtureFrames(browser, what, fixture, received, lost, minimum, resent));
    }

    /// {@return what [#assertFixtureFrames] found, for the ledger}
    private static String fixtureFrames(Browser browser, String what, Fixture fixture, List<FrameEntry> received,
                                        long lost, int minimum, Resent resent) {
        assertTrue(received.size() >= minimum, what + ": the browser recorded " + received.size() + " frames, fewer "
                + "than " + minimum);
        var positions = new HashMap<String, List<Integer>>();
        for (var index = 0; index < fixture.frames().size(); index++) {
            positions.computeIfAbsent(frameHash(fixture.frames().get(index).data()), _ -> new ArrayList<>())
                    .add(index);
        }
        var size = fixture.frames().size();
        List<Integer> current = null;
        FrameEntry previous = null;
        var missing = 0L;
        var gaps = 0;
        var repeats = 0;
        var repeatsOf = new HashMap<Long, Integer>();
        var seen = new java.util.HashSet<String>();
        var timestamps = true;
        for (var index = 0; index < received.size(); index++) {
            var entry = received.get(index);
            var at = positions.get(entry.hash());
            if (at == null) {
                throw new AssertionError(what + ": frame " + index + " (" + entry + ") holds bytes Parley was never "
                        + "given" + around(received, index));
            }
            if (!seen.add(entry.hash() + " " + entry.timestamp())) {
                if (entry.timestamp().isEmpty()) {
                    throw new AssertionError(what + ": frame " + index + " (" + entry + ") repeats an earlier frame, "
                            + "and without its RTP timestamp no retransmission can explain it" + around(received,
                            index));
                }
                var timestamp = entry.timestamp().getAsLong();
                var count = repeatsOf.merge(timestamp, 1, Integer::sum);
                var explained = resent.retransmitted().getOrDefault(timestamp, 0);
                if (count > explained) {
                    throw new AssertionError(what + ": frame " + index + " (" + entry + ") repeats an earlier frame "
                            + "for the " + count + ". time, and the wire holds " + explained + " retransmission "
                            + "packets of RTP timestamp " + timestamp + ": Parley sent the frame again as new packets"
                            + around(received, index));
                }
                repeats++;
                continue;
            }
            if (entry.timestamp().isEmpty() && timestamps) {
                BrowserDifferences.accept(browser, "transform.rtpTimestamp", what + ": frames without an RTP "
                        + "timestamp");
                timestamps = false;
            }
            if (current == null) {
                current = at;
            } else {
                var successors = current.stream().map(position -> (position + 1) % size).filter(at::contains)
                        .toList();
                if (!successors.isEmpty()) {
                    if (timestamps) {
                        assertEquals((previous.timestamp().getAsLong() + fixture.step()) & 0xFFFFFFFFL,
                                entry.timestamp().getAsLong(), what + ": RTP timestamp of frame " + index
                                        + " after " + previous);
                    }
                    current = successors;
                } else {
                    long skipped;
                    if (timestamps) {
                        var delta = (entry.timestamp().getAsLong() - previous.timestamp().getAsLong()) & 0xFFFFFFFFL;
                        if (delta % fixture.step() != 0 || delta / fixture.step() < 2) {
                            throw new AssertionError(what + ": frame " + index + " (" + entry + ") does not follow "
                                    + "frame " + (index - 1) + " (" + previous + ") in the clip, and its RTP "
                                    + "timestamp is " + delta + " later, no whole number of frames of "
                                    + fixture.step() + " past the next" + around(received, index));
                        }
                        skipped = delta / fixture.step() - 1;
                    } else {
                        skipped = Long.MAX_VALUE;
                        for (var position : current) {
                            for (var candidate : at) {
                                skipped = Math.min(skipped, Math.floorMod(candidate - position - 1, size));
                            }
                        }
                    }
                    var shift = skipped;
                    var landed = current.stream().map(position -> (int) ((position + shift + 1) % size))
                            .filter(at::contains).distinct().toList();
                    if (landed.isEmpty()) {
                        throw new AssertionError(what + ": frame " + index + " (" + entry + ") is not the frame "
                                + (skipped + 1) + " frames after frame " + (index - 1) + " (" + previous + ") in the "
                                + "clip, as its RTP timestamp says it is" + around(received, index));
                    }
                    gaps++;
                    missing += skipped;
                    if (missing > lost) {
                        throw new AssertionError(what + ": " + missing + " frames are missing by frame " + index
                                + " (" + entry + "), the last " + skipped + " after frame " + (index - 1) + " ("
                                + previous + "), and the browser lost only " + lost + " packets, one at least for "
                                + "each" + around(received, index));
                    }
                    current = landed;
                }
            }
            if (fixture.kind() == MediaKind.VIDEO && current.size() == 1) {
                var keyFrame = fixture.frames().get(current.getFirst()).keyFrame();
                assertEquals(keyFrame ? "key" : "delta", entry.type(), what + ": the type of frame " + index);
            }
            previous = entry;
        }
        if (resent.browserRetransmitted().isPresent()) {
            assertTrue(repeats <= resent.browserRetransmitted().getAsLong(), what + ": " + repeats + " repeated "
                    + "frames, and the browser counted only " + resent.browserRetransmitted().getAsLong()
                    + " retransmitted packets, one at least for each");
        }
        var retransmissions = resent.retransmitted().values().stream().mapToLong(Integer::longValue).sum();
        System.out.println("[interop] " + what + ": " + received.size() + " frames match the clip, " + missing
                + " missing in " + gaps + " gaps under " + lost + " lost packets, " + repeats + " repeats of the "
                + retransmissions + " retransmission packets on the wire");
        return received.size() + " frames agreed, " + missing + " missing in " + gaps + " gaps under " + lost
                + " lost, " + repeats + " repeats under " + retransmissions + " retransmission packets on the wire"
                + resent.browserRetransmitted().stream().mapToObj(count -> ", " + count + " the browser counted")
                .findFirst().orElse("");
    }

    /// Checks that the frames Parley received are a run of the frames the browser sent, as its Encoded Transform
    /// recorded them, with the same bytes, RTP timestamp steps and video key frame flags, up to the last one the
    /// browser sent.
    ///
    /// Either list may start later than the other: Parley's recorder subscribes once the track exists, and a
    /// browser's transform may start after its first frames went out. So the run starts at the first frame of
    /// either list the other holds, and only the frames Parley received before the browser's record began are left
    /// unchecked, counted in the ledger. Within the run, a sent frame may be missing only when `excused` holds for
    /// the RTP timestamp it had on the wire, which the caller takes from outside Parley's playout: its packet
    /// arrived too late or never arrived, as the wire tap saw it (see [#passedTimestamps]). The frames are matched by their
    /// RTP timestamps, so frames with equal bytes (silent audio) cannot hide a missing one; without timestamps no
    /// frame may be missing.
    ///
    /// @param what    the stream, for the messages
    /// @param minimum how many frames Parley must have received
    /// @param excused whether the frame of an RTP timestamp, as Parley received it, may be missing
    static void assertSameFrames(Browser browser, String what, List<FrameEntry> sent, List<FrameEntry> received,
                                 int minimum, java.util.function.LongPredicate excused) throws InterruptedException {
        judge("frames " + what, "sender Encoded Transform; arrivals on the wire",
                () -> sameFrames(browser, what, sent, received, minimum, excused));
    }

    /// {@return what [#assertSameFrames] found, for the ledger}
    private static String sameFrames(Browser browser, String what, List<FrameEntry> sent, List<FrameEntry> received,
                                     int minimum, java.util.function.LongPredicate excused) {
        assertTrue(received.size() >= minimum, what + ": Parley received " + received.size() + " frames, fewer than "
                + minimum);
        assertTrue(!sent.isEmpty(), what + ": the browser recorded no frame it sent");
        var timestamps = sent.stream().allMatch(entry -> entry.timestamp().isPresent());
        if (!timestamps) {
            BrowserDifferences.accept(browser, "transform.rtpTimestamp", what + ": sent frames without an RTP "
                    + "timestamp");
        }
        // Frames with equal bytes (silent audio) make the first match ambiguous, so every alignment is walked and
        // the first one that holds is kept; with none, the failure of the one that matched the most of Parley's
        // frames is reported, the alignment a wrong start cannot explain
        var candidates = new ArrayList<int[]>();
        for (var index = 0; index < sent.size(); index++) {
            if (sent.get(index).hash().equals(received.getFirst().hash())) {
                candidates.add(new int[]{index, 0});
            }
        }
        for (var index = 1; index < received.size(); index++) {
            if (received.get(index).hash().equals(sent.getFirst().hash())) {
                candidates.add(new int[]{0, index});
            }
        }
        assertTrue(!candidates.isEmpty(), what + ": neither list holds the other's first frame; the browser sent "
                + sent.size() + " frames, starting " + sent.subList(0, Math.min(5, sent.size())) + ", Parley received "
                + received.size() + ", starting " + received.subList(0, Math.min(5, received.size())));
        String failure = null;
        var furthest = -1;
        for (var candidate : candidates) {
            var checked = received.subList(candidate[1], received.size());
            var reached = new int[1];
            var outcome = walk(what, sent, candidate[0], checked, excused, timestamps, reached);
            if (outcome.startsWith("ok ")) {
                assertTrue(checked.size() >= minimum, what + ": only " + checked.size() + " of Parley's frames fall "
                        + "within the browser's record, fewer than " + minimum);
                System.out.println("[interop] " + what + ": Parley received the browser's frames " + candidate[0]
                        + " to " + (sent.size() - 1) + " unchanged, " + outcome.substring(3) + " missing, "
                        + candidate[1] + " before the browser's record");
                return checked.size() + " frames agreed, " + outcome.substring(3) + " missing, each late or absent "
                        + "on the wire, " + candidate[1] + " received before the browser's record began";
            }
            if (reached[0] > furthest) {
                furthest = reached[0];
                failure = outcome;
            }
        }
        throw new AssertionError(failure);
    }

    /// How far, in RTP time, [#passedTimestamps] looks for the deliveries that place a frame's playout instant, so a
    /// playout that changes its delay moves the instants with it.
    static final Duration SCHEDULE_WINDOW = Duration.ofSeconds(1);

    /// {@return the RTP timestamps of the packets of `ssrc` Parley received whose earliest copy, as the wire tap saw
    /// it arrive, came after the instant Parley's own playout schedule gave its frame, so no playout needed to wait
    /// for it}
    ///
    /// The schedule is read from `deliveries`: a playout delivers each frame at a fixed offset from its RTP time, so
    /// a frame's instant is its RTP time plus the smallest offset (delivery time less RTP time, RFC 3550 section
    /// 6.4.1's transit on the playout side) of the deliveries within [#SCHEDULE_WINDOW] of it. The smallest offset
    /// leaves out the time the recorder took to read a frame, which only delays it; a packet that arrived before
    /// that instant was in hand when its frame was due. A packet with no delivery within the window is never late.
    ///
    /// @param deliveries each frame Parley's track delivered, in the order it delivered them: its RTP timestamp and
    ///                   the [System#nanoTime()] it was delivered at, the clock the wire tap reads
    /// @param clockRate  the RTP clock rate of the stream
    static Set<Long> passedTimestamps(List<WireTapStack.Packet> packets, long ssrc, List<long[]> deliveries,
                                      int clockRate) {
        var passed = new java.util.HashSet<Long>();
        if (deliveries.isEmpty()) {
            return passed;
        }
        // RTP times relative to the first delivered frame, unwrapped modulo 2^32 (RFC 3550 section 5.1)
        var reference = deliveries.getFirst()[0];
        var times = new long[deliveries.size()];
        var offsets = new long[deliveries.size()];
        for (var index = 0; index < deliveries.size(); index++) {
            times[index] = (int) (deliveries.get(index)[0] - reference);
            offsets[index] = deliveries.get(index)[1] - times[index] * 1_000_000_000L / clockRate;
        }
        var arrivals = new java.util.LinkedHashMap<Long, Long>();
        for (var packet : packets) {
            if (packet.direction() == WireTapStack.Direction.RECEIVED && packet.ssrc() == ssrc) {
                arrivals.merge(packet.timestamp(), packet.nanos(), Math::min);
            }
        }
        var window = SCHEDULE_WINDOW.toNanos() * clockRate / 1_000_000_000L;
        for (var arrival : arrivals.entrySet()) {
            long time = (int) (arrival.getKey() - reference);
            var offset = Long.MAX_VALUE;
            for (var index = 0; index < times.length; index++) {
                if (Math.abs(times[index] - time) <= window) {
                    offset = Math.min(offset, offsets[index]);
                }
            }
            if (offset != Long.MAX_VALUE && arrival.getValue() > offset + time * 1_000_000_000L / clockRate) {
                passed.add(arrival.getKey());
            }
        }
        return passed;
    }

    /// {@return the packets of `ssrc` Parley received whose sequence number had arrived before, as the wire tap saw
    /// them: copies a playout discards without losing anything}
    static long duplicatePackets(List<WireTapStack.Packet> packets, long ssrc) {
        var seen = new java.util.HashSet<Integer>();
        var duplicates = 0L;
        for (var packet : packets) {
            if (packet.direction() == WireTapStack.Direction.RECEIVED && packet.ssrc() == ssrc
                    && !seen.add(packet.sequence())) {
                duplicates++;
            }
        }
        return duplicates;
    }

    /// {@return the RTP timestamps of every packet of `ssrc` Parley received, as the wire tap saw them}
    static Set<Long> arrivedTimestamps(List<WireTapStack.Packet> packets, long ssrc) {
        var arrived = new java.util.HashSet<Long>();
        for (var packet : packets) {
            if (packet.direction() == WireTapStack.Direction.RECEIVED && packet.ssrc() == ssrc) {
                arrived.add(packet.timestamp());
            }
        }
        return arrived;
    }

    /// Checks that Parley discarded no more of the packets of `what` than the wire shows arriving too late or twice,
    /// so its playout drops no audio that arrived in time.
    ///
    /// @param discarded the packets Parley's statistics count as discarded
    /// @param late      the packets that arrived after their frame's playout instant, from [#passedTimestamps]
    /// @param copies    the packets that arrived again, from [#duplicatePackets]
    static void assertDiscards(String what, long discarded, long late, long copies) throws InterruptedException {
        judge("discards " + what, "arrivals on the wire against the playout's schedule", () -> {
            assertTrue(discarded <= late + copies, what + ": Parley discarded " + discarded + " packets, and the "
                    + "wire shows only " + late + " arriving after their frame's playout instant and " + copies
                    + " arriving twice");
            return discarded + " discarded of " + late + " too late and " + copies + " copies on the wire";
        });
    }

    /// The fewest payload bytes an RTP packet of a WebRTC endpoint carries when its frame needs more: a 1200-byte
    /// RTP packet, which keeps the datagram within the 1280-byte minimum MTU of IPv6 (RFC 8200 section 5) after the
    /// IPv6 and UDP headers, less the 12-byte fixed header (RFC 3550 section 5.1), a header extension block of up to
    /// 160 bytes, the 6-byte VP8 payload descriptor (RFC 7741 section 4.2) and the 16-byte SRTP authentication tag
    /// of the AEAD profiles (RFC 7714 section 8), rounded down.
    static final int MINIMUM_PACKET_PAYLOAD = 1000;

    /// The most padding bytes one RTP packet carries: its last byte counts them (RFC 3550 section 5.1).
    static final int MAXIMUM_PADDING = 255;

    /// {@return the longest RTP header a packet with `extensions` negotiated header extensions has: the fixed 12
    /// bytes, no CSRC (a sender that mixes nothing lists none, RFC 3550 section 5.1), and an extension block of 4
    /// bytes plus each extension at its longest, 17 bytes in the one-byte form (RFC 8285 section 4.2) or 257 in the
    /// two-byte form a peer that offered `a=extmap-allow-mixed` accepts (section 4.3), padded to 4 bytes}
    static int maximumHeader(int extensions, boolean twoByte) {
        if (extensions == 0) {
            return RTP_FIXED_HEADER;
        }
        var elements = extensions * (twoByte ? 257 : 17);
        return RTP_FIXED_HEADER + 4 + (elements + 3) / 4 * 4;
    }

    /// The payload types an answer's media section gives one stream.
    ///
    /// @param media          the payload type of the codec
    /// @param retransmission the RFC 4588 `rtx` payload types
    /// @param extensions     the `a=extmap` lines
    /// @param twoByte        whether the description allows the two-byte header extension form
    record Section(int media, Set<Integer> retransmission, int extensions, boolean twoByte) {
        /// {@return what the media section `section` of the description `sdp` negotiates for `codec` (`VP8/90000`,
        /// `opus/48000`)}
        static Section of(String sdp, String section, String codec) {
            var media = -1;
            var retransmission = new java.util.TreeSet<Integer>();
            var extensions = 0;
            for (var line : section.lines().toList()) {
                var rtpmap = java.util.regex.Pattern.compile("a=rtpmap:(\\d+) (\\S+)").matcher(line);
                if (rtpmap.lookingAt()) {
                    if (rtpmap.group(2).equalsIgnoreCase(codec) || rtpmap.group(2).equalsIgnoreCase(codec + "/2")) {
                        media = media < 0 ? Integer.parseInt(rtpmap.group(1)) : media;
                    } else if (rtpmap.group(2).toLowerCase(Locale.ROOT).startsWith("rtx/")) {
                        retransmission.add(Integer.parseInt(rtpmap.group(1)));
                    }
                }
                if (line.startsWith("a=extmap:")) {
                    extensions++;
                }
            }
            if (media < 0) {
                throw new AssertionError("the answer names no " + codec + " in\n" + section);
            }
            var twoByte = sdp.lines().anyMatch(line -> line.strip().equals("a=extmap-allow-mixed"));
            return new Section(media, Set.copyOf(retransmission), extensions, twoByte);
        }
    }

    /// Checks on the wire that Parley sent no RTP datagram twice: the packets of each SSRC Parley sent, in the order
    /// they left, step their sequence numbers by one (RFC 3550 section 5.1, for an RFC 4588 retransmission stream
    /// too, section 4), so none repeats, which the receiver's SRTP replay check would drop before any counter saw it
    /// (RFC 3711 section 3.3.2).
    static void assertSequences(String what, List<WireTapStack.Packet> packets) throws InterruptedException {
        judge("sequences " + what, "the wire tap; RFC 3550 5.1 sequence numbers", () -> {
            assertTrue(sequenceMismatches(packets).isEmpty(), what + ": " + String.join("; ",
                    sequenceMismatches(packets)));
            var ssrcs = packets.stream().filter(packet -> packet.direction() == WireTapStack.Direction.SENT)
                    .map(WireTapStack.Packet::ssrc).distinct().count();
            return packets.stream().filter(packet -> packet.direction() == WireTapStack.Direction.SENT).count()
                    + " packets of " + ssrcs + " SSRCs, each sequence number one after the last";
        });
    }

    /// {@return a line for each packet Parley sent whose sequence number is not one after the last of its SSRC,
    /// empty when there is none and Parley sent a packet}
    static List<String> sequenceMismatches(List<WireTapStack.Packet> packets) {
        var last = new HashMap<Long, WireTapStack.Packet>();
        var mismatches = new ArrayList<String>();
        for (var packet : packets) {
            if (packet.direction() != WireTapStack.Direction.SENT) {
                continue;
            }
            var before = last.put(packet.ssrc(), packet);
            if (before != null && ((before.sequence() + 1) & 0xFFFF) != packet.sequence()) {
                mismatches.add("SSRC " + packet.ssrc() + ": " + packet + " after " + before
                        + (before.sequence() == packet.sequence() ? ", the same datagram sent again" : ""));
            }
        }
        if (last.isEmpty()) {
            mismatches.add("Parley sent no RTP packet");
        }
        return mismatches;
    }

    /// Checks on the wire that a case in which Parley is restricted to DTLS 1.2 met a peer that offers DTLS 1.3:
    /// when the browser is the DTLS client, a ClientHello it sent lists 1.3 in `supported_versions`, so Parley's
    /// server had to refuse it (RFC 8446 section 4.2.1); when Parley is the client, none of its ClientHellos offers
    /// 1.3. Without the browser's offer the case would pass whatever Parley's restriction does.
    static void assertRestrictedAgainstDtls13(WireTapStack tap) throws InterruptedException {
        judge("versions on the wire", "the wire tap; RFC 8446 4.2.1 and RFC 9147 5.3 ClientHello", () -> {
            var browser = tap.offeredVersions(WireTapStack.Direction.RECEIVED);
            var parley = tap.offeredVersions(WireTapStack.Direction.SENT);
            assertTrue(browser.isEmpty() != parley.isEmpty(), "ClientHellos on the wire: the browser's " + hex(browser)
                    + ", Parley's " + hex(parley) + "; exactly one side must be the DTLS client");
            if (!browser.isEmpty()) {
                assertTrue(browser.stream().anyMatch(offer -> offer.contains(WireTapStack.DTLS_1_3)),
                        "the browser's ClientHellos offered " + hex(browser) + ", none DTLS 1.3 (FEFC), so the "
                                + "case does not test Parley's restriction; their bodies: " + bodies(tap));
                return "the browser, the DTLS client, offered " + hex(browser);
            }
            for (var offer : parley) {
                assertTrue(!offer.contains(WireTapStack.DTLS_1_3), "Parley, restricted to DTLS 1.2, offered "
                        + hex(List.of(offer)));
            }
            return "Parley, the DTLS client, offered " + hex(parley);
        });
    }

    /// {@return the first 400 bytes of each ClientHello body the browser sent, in hex, for a failure message}
    private static String bodies(WireTapStack tap) {
        return WireTapStack.clientHellos(tap.records(), WireTapStack.Direction.RECEIVED).stream()
                .map(body -> HexFormat.of().formatHex(body, 0, Math.min(400, body.length)))
                .collect(Collectors.joining(" | "));
    }

    /// {@return the version lists `offers` in hex}
    private static String hex(List<Set<Integer>> offers) {
        return offers.stream().map(offer -> offer.stream().map(version -> String.format("%04X", version))
                .collect(Collectors.joining(",", "[", "]"))).collect(Collectors.joining(" "));
    }

    /// The fatal alerts that refuse a certificate: `bad_certificate` (42) and `certificate_unknown` (46), RFC 5246
    /// section 7.2.2 and RFC 8446 section 6.2.
    static final Set<Integer> CERTIFICATE_ALERTS = Set.of(42, 46);

    /// {@return the states of the `field` line of a page's `key=a,b` lines}
    static Set<String> states(String reply, String field) {
        var value = BrowserPage.parseReport(reply).getOrDefault(field, "");
        return value.isEmpty() ? Set.of() : new java.util.HashSet<>(List.of(value.split(",")));
    }

    /// {@return every state the page's `dtls`, `connection` and `seen` lines name}
    static Set<String> states(String reply) {
        var all = new java.util.HashSet<String>();
        for (var field : List.of("dtls", "connection", "seen")) {
            all.addAll(states(reply, field));
        }
        return all;
    }

    /// {@return `sdp` with every `a=fingerprint` naming another digest: the last byte of each flipped, so the hash
    /// and its length stay well formed (RFC 8122 section 5)}
    static String wrongFingerprint(String sdp) {
        var matcher = java.util.regex.Pattern.compile("(a=fingerprint:\\S+ [0-9A-Fa-f:]*)([0-9A-Fa-f]{2})(\\s)")
                .matcher(sdp);
        var changed = new StringBuilder();
        var count = 0;
        while (matcher.find()) {
            var flipped = String.format("%02X", Integer.parseInt(matcher.group(2), 16) ^ 0xFF);
            matcher.appendReplacement(changed, java.util.regex.Matcher.quoteReplacement(matcher.group(1) + flipped
                    + matcher.group(3)));
            count++;
        }
        matcher.appendTail(changed);
        assertTrue(count > 0, "no a=fingerprint in\n" + sdp);
        return changed.toString();
    }

    /// Checks that Parley refused a browser whose description named another certificate fingerprint than the
    /// certificate it presented (RFC 8122 section 5: the endpoint must not establish the connection): the browser's
    /// DTLS transport reaches `failed`, which the W3C `RTCDtlsTransportState` defines as the result of an error such
    /// as an error alert, never `connected`; Parley sent a fatal certificate alert in the clear (DTLS 1.2, before its
    /// ChangeCipherSpec); and no RTP and no application data record crossed the wire.
    static void assertFingerprintRefused(BrowserPage page, WireTapStack tap) throws InterruptedException {
        judge("refused fingerprint", "RTCDtlsTransport.state; RFC 8122 5; the wire tap's alerts", () -> {
            String states;
            try {
                states = page.poll("""
                        const transports = new Set(ctx.pc.getSenders().concat(ctx.pc.getReceivers())
                            .map(s => s.transport).filter(t => t));
                        return 'dtls=' + [...transports].map(t => t.state).join(',') + '\\nconnection='
                            + ctx.pc.connectionState + '\\nseen=' + (ctx.seen || []).join(',');
                        """, reply -> states(reply).contains("connected") || states(reply, "dtls").contains("failed"),
                        BrowserInterop.TIMEOUT, "a failed DTLS transport");
            } catch (AssertionError stuck) {
                throw new AssertionError(stuck.getMessage() + "; " + wire(tap), stuck);
            }
            assertTrue(!states(states).contains("connected"), "the browser connected to Parley, whose description "
                    + "of the browser named another fingerprint: " + states + "; " + wire(tap));
            var alerts = tap.alerts(WireTapStack.Direction.SENT);
            assertTrue(alerts.stream().anyMatch(alert -> alert[0] == 2 && CERTIFICATE_ALERTS.contains(alert[1])),
                    "Parley sent no fatal bad_certificate or certificate_unknown alert in the clear; the browser "
                            + "reports " + states + "; " + wire(tap));
            var data = tap.records().stream().filter(record -> record.contentType() == 23).count();
            assertEquals(0, data, "application data records on the wire");
            assertEquals(List.of(), tap.packets(), "RTP packets on the wire");
            return "the browser reports " + states.replace('\n', ' ') + "; Parley's alerts "
                    + alerts.stream().map(java.util.Arrays::toString).toList();
        });
    }

    /// {@return the DTLS records on the wire, in order, each its direction, content type and epoch, with the alerts
    /// each side sent in the clear, for a failure message}
    private static String wire(WireTapStack tap) {
        var records = tap.records().stream().map(record -> (record.direction() == WireTapStack.Direction.SENT
                ? "Parley " : "browser ") + record.contentType() + "/" + record.epoch()).toList();
        var shown = records.size() > 60 ? records.subList(0, 60) + " and " + (records.size() - 60) + " more"
                : records.toString();
        return "DTLS records (sender content type/epoch) " + shown + "; Parley's alerts "
                + tap.alerts(WireTapStack.Direction.SENT).stream().map(java.util.Arrays::toString).toList()
                + ", the browser's " + tap.alerts(WireTapStack.Direction.RECEIVED).stream()
                .map(java.util.Arrays::toString).toList();
    }

    /// Checks on the wire that Parley sent each frame of the stream `ssrc` once: its packets, in the order they left,
    /// step their sequence numbers by one (RFC 3550 section 5.1), and the RTP timestamp of a frame, once the stream
    /// moved on to the next or, for video, once the packet with the marker bit ended the frame (RFC 7741 section
    /// 4.1 and RFC 6184 section 5.1 set it on a frame's last packet), never comes back on the stream itself, where
    /// only an RFC 4588 retransmission, on its own SSRC, may repeat it. Packets with the padding bit are left out of
    /// the timestamp rule.
    ///
    /// @param what            the stream, for the messages
    /// @param markerEndsFrame whether the marker bit ends a frame, as it does for video; for audio it starts a
    ///                        talkspurt (RFC 3551 section 4.1)
    static void assertSentOnce(String what, List<WireTapStack.Packet> packets, long ssrc, Section section,
                               boolean markerEndsFrame) throws InterruptedException {
        judge("sent once " + what, "the wire tap; RFC 3550 5.1 sequence numbers and timestamps", () -> {
            var stream = packets.stream().filter(packet -> packet.direction() == WireTapStack.Direction.SENT
                    && packet.ssrc() == ssrc).toList();
            assertTrue(!stream.isEmpty(), what + ": no packet of SSRC " + ssrc + " on the wire");
            var done = new java.util.HashSet<Long>();
            WireTapStack.Packet last = null;
            WireTapStack.Packet frame = null;
            for (var index = 0; index < stream.size(); index++) {
                var packet = stream.get(index);
                if (last != null) {
                    assertEquals((last.sequence() + 1) & 0xFFFF, packet.sequence(), what + ": packet " + index
                            + " on the wire (" + packet + ") after " + last);
                }
                // A padding-only packet, which a sender may add with the last frame's timestamp to probe the
                // path, carries the padding bit (RFC 3550 section 5.1) and no frame
                if (packet.payloadType() == section.media() && !packet.padding()) {
                    if (frame != null && frame.timestamp() != packet.timestamp()) {
                        done.add(frame.timestamp());
                    }
                    frame = packet;
                    assertTrue(!done.contains(packet.timestamp()), what + ": packet " + index + " on the wire ("
                            + packet + ") belongs to a frame whose packets the stream already sent and ended or moved "
                            + "on from: the frame went out again as new packets");
                    if (markerEndsFrame && packet.marker()) {
                        done.add(packet.timestamp());
                    }
                }
                last = packet;
            }
            return stream.size() + " packets of SSRC " + ssrc + " in sequence, each frame sent once";
        });
    }

    /// Checks what the stream of `what` cost on the wire: each frame the browser recorded took no more packets than
    /// its length needs at [#MINIMUM_PACKET_PAYLOAD] bytes a packet, every packet's RTP header is no longer than
    /// [#maximumHeader] allows, and the browser's own counters agree: no more packets than those frames need plus the
    /// retransmissions it counted, and no more header bytes than those packets take with a full
    /// [padding][#MAXIMUM_PADDING] on each retransmission.
    ///
    /// @param received the frames the browser recorded, repeats included
    /// @param inbound  the browser's counters of the stream, `packetsReceived` and the others, without their prefix
    static void assertCost(String what, List<FrameEntry> received, List<WireTapStack.Packet> packets, long ssrc,
                           Section section, Map<String, String> inbound) throws InterruptedException {
        judge("cost " + what, "the wire tap; the browser's inbound-rtp; RFC 3550, 8285, 7741 sizes", () -> {
            var lengths = new HashMap<Long, Integer>();
            for (var entry : received) {
                entry.timestamp().ifPresent(timestamp -> lengths.put(timestamp, entry.length()));
            }
            var perFrame = new HashMap<Long, Integer>();
            var header = maximumHeader(section.extensions(), section.twoByte());
            var longest = 0;
            for (var packet : packets) {
                if (packet.direction() != WireTapStack.Direction.SENT || packet.ssrc() != ssrc) {
                    continue;
                }
                assertTrue(packet.headerLength() <= header, what + ": a header of " + packet.headerLength()
                        + " bytes (" + packet + "), more than the " + header + " that " + section.extensions()
                        + " header extensions take at most");
                longest = Math.max(longest, packet.headerLength());
                if (packet.payloadType() == section.media() && !packet.padding()) {
                    perFrame.merge(packet.timestamp(), 1, Integer::sum);
                }
            }
            var needed = 0L;
            for (var entry : lengths.entrySet()) {
                var most = (entry.getValue() + MINIMUM_PACKET_PAYLOAD - 1) / MINIMUM_PACKET_PAYLOAD;
                var used = perFrame.getOrDefault(entry.getKey(), 0);
                assertTrue(used <= Math.max(1, most), what + ": the frame of RTP timestamp " + entry.getKey()
                        + " and " + entry.getValue() + " bytes went out in " + used + " packets, more than the "
                        + Math.max(1, most) + " it needs at " + MINIMUM_PACKET_PAYLOAD + " bytes a packet");
                needed += Math.max(1, most);
            }
            var browserPackets = number(inbound, "packetsReceived");
            var retransmitted = inbound.containsKey("retransmittedPacketsReceived")
                    ? number(inbound, "retransmittedPacketsReceived") : 0;
            assertTrue(browserPackets <= needed + retransmitted, what + ": the browser received " + browserPackets
                    + " packets, more than the " + needed + " its " + lengths.size() + " frames need and the "
                    + retransmitted + " retransmissions it counted");
            if (inbound.containsKey("headerBytesReceived")) {
                var headerBytes = number(inbound, "headerBytesReceived");
                var most = browserPackets * header + retransmitted * MAXIMUM_PADDING;
                assertTrue(headerBytes <= most, what + ": the browser counted " + headerBytes + " header and "
                        + "padding bytes, more than the " + most + " its " + browserPackets + " packets take with "
                        + header + "-byte headers and full padding on the " + retransmitted + " retransmissions");
            }
            return lengths.size() + " frames in " + perFrame.values().stream().mapToInt(Integer::intValue).sum()
                    + " packets of at most " + needed + ", headers up to " + longest + " of " + header
                    + " bytes; the browser counted " + browserPackets + " packets with " + retransmitted
                    + " retransmissions";
        });
    }

    /// {@return the number `field` of `fields`, a number the browser reports}
    private static long number(Map<String, String> fields, String field) {
        var value = fields.get(field);
        if (value == null) {
            throw new AssertionError("no " + field + " in " + fields);
        }
        return Math.round(Double.parseDouble(value));
    }

    /// {@return `"ok <missing>"` when `checked` is the run of `sent` from `start` to its end, by bytes, length,
    /// key frame flag and RTP timestamp step, each sent frame missing from it `excused` by its RTP timestamp as
    /// Parley received it; otherwise the failure}
    ///
    /// @param reached set to how many of `checked` matched before the walk stopped, all of them past the last
    private static String walk(String what, List<FrameEntry> sent, int start, List<FrameEntry> checked,
                               java.util.function.LongPredicate excused, boolean timestamps, int[] reached) {
        var origin = sent.get(start).timestamp();
        var base = checked.getFirst().timestamp();
        var at = start;
        var missing = 0;
        for (var index = 0; index < checked.size(); index++) {
            reached[0] = index;
            var actual = checked.get(index);
            if (timestamps) {
                // The browser's transform may see the timestamp before the stream's random offset is added, so the
                // steps from the first frame are compared
                var step = (actual.timestamp().getAsLong() - base.getAsLong()) & 0xFFFFFFFFL;
                while (at < sent.size() && ((sent.get(at).timestamp().getAsLong() - origin.getAsLong()) & 0xFFFFFFFFL)
                        < step) {
                    var wire = skipped(sent, at, origin, base);
                    if (!excused.test(wire)) {
                        return what + ": the frame the browser sent as " + sent.get(at) + ", RTP timestamp " + wire
                                + " on the wire, is missing before frame " + index + " (" + actual + "), and its "
                                + "packet arrived in time" + around(checked, index);
                    }
                    at++;
                    missing++;
                }
            }
            if (at >= sent.size()) {
                return what + ": Parley received " + (checked.size() - index) + " frames more than the browser sent"
                        + " after " + sent.get(start) + around(checked, index);
            }
            var expected = sent.get(at);
            if (!expected.hash().equals(actual.hash())) {
                return what + ": the bytes of frame " + index + " (sent " + expected + ", received " + actual + "), "
                        + missing + " frames missing before it" + around(checked, index);
            }
            if (expected.length() != actual.length()) {
                return what + ": the length of frame " + index + " (sent " + expected + ", received " + actual + ")";
            }
            if (!expected.type().equals("audio") && !expected.type().equals(actual.type())) {
                return what + ": the key frame flag of frame " + index + " (sent " + expected + ", received "
                        + actual + ")";
            }
            if (timestamps && ((expected.timestamp().getAsLong() - origin.getAsLong()) & 0xFFFFFFFFL)
                    != ((actual.timestamp().getAsLong() - base.getAsLong()) & 0xFFFFFFFFL)) {
                return what + ": the RTP timestamp step of frame " + index + " (sent " + expected + ", received "
                        + actual + ")";
            }
            at++;
        }
        reached[0] = checked.size();
        for (; at < sent.size(); at++) {
            if (!timestamps) {
                return what + ": the browser sent " + sent.size() + " frames; Parley received " + checked.size()
                        + " of those from " + start + " on, and the last " + (sent.size() - at) + " never arrived";
            }
            var wire = skipped(sent, at, origin, base);
            if (!excused.test(wire)) {
                return what + ": the frame the browser sent as " + sent.get(at) + ", RTP timestamp " + wire + " on "
                        + "the wire, never reached Parley's track after its last frame, and its packet arrived in time";
            }
            missing++;
        }
        return "ok " + missing;
    }

    /// {@return the RTP timestamp, as Parley received it, of the sent frame `at`: its step from the run's first sent
    /// frame `origin`, after the first received one `base`}
    private static long skipped(List<FrameEntry> sent, int at, OptionalLong origin, OptionalLong base) {
        return (base.getAsLong() + sent.get(at).timestamp().getAsLong() - origin.getAsLong()) & 0xFFFFFFFFL;
    }

    /// A virtual thread recording every frame of a remote track, as the page records them, until closed.
    static final class FrameRecorder implements AutoCloseable {
        private final List<FrameEntry> frames = new CopyOnWriteArrayList<>();
        private final List<long[]> deliveries = new CopyOnWriteArrayList<>();
        private final AtomicBoolean running = new AtomicBoolean(true);
        private final Thread thread;
        private volatile long lastFrame = System.nanoTime();
        private final MediaKind kind;

        /// Starts recording `track`.
        FrameRecorder(RemoteTrack track) {
            kind = track.kind();
            var stream = track.frames();
            thread = Thread.ofVirtual().name("it-frame-recorder-" + track.kind()).start(() -> {
                try (stream) {
                    while (running.get()) {
                        var frame = stream.next(Duration.ofMillis(200));
                        frame.ifPresent(this::add);
                    }
                } catch (InterruptedException exception) {
                    // closed
                }
            });
        }

        /// {@return each frame delivered so far, in order: its RTP timestamp and the [System#nanoTime()] the
        /// recorder received it at}
        List<long[]> deliveries() {
            return List.copyOf(deliveries);
        }

        private void add(EncodedFrame frame) {
            deliveries.add(new long[]{frame.rtpTimestamp(), System.nanoTime()});
            var type = switch (frame.kind()) {
                case AUDIO -> "audio";
                case VIDEO -> frame.keyFrame() ? "key" : "delta";
            };
            frames.add(new FrameEntry(frameHash(frame.data()), OptionalLong.of(frame.rtpTimestamp()), type,
                    frame.data().remaining()));
            lastFrame = System.nanoTime();
        }

        /// {@return the frames recorded so far}
        List<FrameEntry> frames() {
            return List.copyOf(frames);
        }

        /// Waits until no frame arrived for [#QUIET].
        void awaitQuiet() throws InterruptedException {
            var deadline = System.nanoTime() + QUIESCE_TIMEOUT.toNanos();
            while (System.nanoTime() - lastFrame < QUIET.toNanos()) {
                if (System.nanoTime() > deadline) {
                    throw new AssertionError(kind + " frames never stopped arriving within " + QUIESCE_TIMEOUT
                            + "; " + frames.size() + " recorded");
                }
                Thread.sleep(100);
            }
        }

        @Override
        public void close() {
            running.set(false);
            thread.interrupt();
            try {
                thread.join();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        }
    }

}
