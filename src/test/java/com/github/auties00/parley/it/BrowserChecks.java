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
///   counts agree.
/// - [#assertFixtureFrames] and [#assertSameFrames]: the encoded frames the browser's Encoded Transform saw are the
///   bytes, RTP timestamp steps and key frame flags of the frames the sender was given, in order.
///
/// A field a browser does not report goes through [BrowserDifferences], so it is never passed silently.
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

    /// Whether the checks stay off the ledger, as the tests of the checks themselves do; a flag of the JVM, not of a
    /// thread, since JUnit runs a test body on a thread of its own, and the suite runs its classes one at a time.
    static volatile boolean offTheLedger;

    /// The directory of the ledgers [#judged] writes, one `<browser>.tsv` per browser.
    static final java.nio.file.Path LEDGER = java.nio.file.Path.of("target", "browser-checks");

    private BrowserChecks() {
    }

    /// Appends to the browser's ledger that `check` was judged by `judge` with `outcome`, so a run shows which
    /// comparisons really ran in each browser and which a difference row let through.
    static synchronized void judged(Browser browser, String check, String judge, String outcome) {
        if (offTheLedger) {
            return;
        }
        try {
            java.nio.file.Files.createDirectories(LEDGER);
            var file = LEDGER.resolve(browser.name() + ".tsv");
            if (java.nio.file.Files.notExists(file)) {
                java.nio.file.Files.writeString(file, "# check\tjudge\toutcome\n");
            }
            var line = String.join("\t", check, judge, outcome.replaceAll("[\\t\\r\\n]+", " "));
            java.nio.file.Files.writeString(file, line + "\n",
                    java.nio.file.StandardOpenOption.APPEND);
        } catch (java.io.IOException exception) {
            throw new java.io.UncheckedIOException(exception);
        }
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
        judged(browser, "negotiated " + parleyVersion + " " + parleySuite + transport.srtpCipher().map(" "::concat)
                        .orElse(""), "getStats transport and certificate; IANA names; JDK SHA-256 of the DER",
                "agreed");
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
    /// `headerBytesSent` and `headerBytesReceived` the RTP headers with their extensions, of the same packets.
    static void assertQuiescedCounters(Browser browser, BrowserPage page, ParleyPeer parley)
            throws InterruptedException {
        assertQuiescedCounters(browser, page, parley, Map.of());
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
    /// earlier, standing for the streams it no longer reports.
    static void assertQuiescedCounters(Browser browser, BrowserPage page, ParleyPeer parley,
                                       Map<String, String> seed) throws InterruptedException {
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
        var where = "; the browser's counters " + new TreeMap<>(browserSide) + "; Parley's " + parleySide;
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
        var compared = 0;
        for (var outbound : stats.all(OutboundRtpStreamStats.class)) {
            if (outbound.packetsSent() == 0) {
                continue;
            }
            var key = "in." + outbound.ssrc();
            assertTrue(browserSide.containsKey(key + ".packetsReceived"), "the browser has no inbound stream for "
                    + "Parley's SSRC " + outbound.ssrc() + where);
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
            assertEquals(outbound.packetsSent(), received,
                    "Parley's packetsSent against the browser's packetsReceived + packetsLost, SSRC "
                            + outbound.ssrc() + where);
            assertEquals(outbound.bytesSent(), bytes,
                    "Parley's bytesSent against the browser's bytesReceived, SSRC " + outbound.ssrc() + where);
            if (outbound.framesSent().isPresent()) {
                optionalNumber(browser, browserSide, key, "framesReceived").ifPresent(frames -> assertEquals(
                        outbound.framesSent().getAsLong(), frames, "Parley's framesSent against the browser's "
                                + "framesReceived, SSRC " + outbound.ssrc() + where));
            }
            // A browser that counts retransmissions apart reports no header bytes of them, so its header bytes
            // can only be no more than Parley's
            var header = optionalNumber(browser, browserSide, key, "headerBytesReceived");
            if (header.isPresent() && apart) {
                assertTrue(header.getAsLong() <= outbound.headerBytesSent(), "the browser's headerBytesReceived "
                        + "above Parley's headerBytesSent, SSRC " + outbound.ssrc() + where);
            } else if (header.isPresent()) {
                assertEquals(outbound.headerBytesSent(), header.getAsLong(), "Parley's headerBytesSent against the "
                        + "browser's headerBytesReceived, SSRC " + outbound.ssrc() + where);
            }
            compared++;
        }
        var browserSsrcs = browserSide.keySet().stream().filter(name -> name.startsWith("out.")
                        && name.endsWith(".packetsSent")).map(name -> name.substring(4, name.length() - 12))
                .collect(Collectors.toSet());
        for (var ssrc : browserSsrcs) {
            var key = "out." + ssrc;
            var sent = browserNumber(browser, browserSide, key, "packetsSent");
            if (sent == 0) {
                continue;
            }
            var inbound = stats.all(InboundRtpStreamStats.class).stream()
                    .filter(candidate -> Long.toString(candidate.ssrc()).equals(ssrc)).findFirst()
                    .orElseThrow(() -> new AssertionError("Parley has no inbound stream for the browser's SSRC "
                            + ssrc + where));
            assertEquals(sent, inbound.packetsReceived() + inbound.packetsLost(), "the browser's packetsSent "
                    + "against Parley's packetsReceived + packetsLost, SSRC " + ssrc + where);
            assertEquals(browserNumber(browser, browserSide, key, "bytesSent"), inbound.bytesReceived(),
                    "the browser's bytesSent against Parley's bytesReceived, SSRC " + ssrc + where);
            optionalNumber(browser, browserSide, key, "headerBytesSent").ifPresent(header -> assertEquals(header,
                    inbound.headerBytesReceived(), "the browser's headerBytesSent against Parley's "
                            + "headerBytesReceived, SSRC " + ssrc + where));
            compared++;
        }
        for (var channel : stats.all(DataChannelStats.class)) {
            if (channel.dataChannelIdentifier().isEmpty()) {
                continue;
            }
            var key = "dc." + channel.dataChannelIdentifier().getAsInt();
            assertTrue(browserSide.containsKey(key + ".messagesSent"), "the browser has no data channel "
                    + channel.dataChannelIdentifier().getAsInt() + where);
            assertEquals(channel.messagesSent(), browserNumber(browser, browserSide, key, "messagesReceived"),
                    "messages Parley sent on channel " + channel.label() + where);
            assertEquals(channel.bytesSent(), browserNumber(browser, browserSide, key, "bytesReceived"),
                    "bytes Parley sent on channel " + channel.label() + where);
            assertEquals(browserNumber(browser, browserSide, key, "messagesSent"), channel.messagesReceived(),
                    "messages the browser sent on channel " + channel.label() + where);
            assertEquals(browserNumber(browser, browserSide, key, "bytesSent"), channel.bytesReceived(),
                    "bytes the browser sent on channel " + channel.label() + where);
            compared++;
        }
        assertTrue(compared > 0, "no stream or channel to compare" + where);
        judged(browser, "quiesced counters of " + compared + " streams and channels",
                "getStats inbound-rtp, outbound-rtp and data-channel; RFC 3550 6.4.1", "agreed");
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

    /// Checks that the frames a browser received, as its Encoded Transform recorded them, are the frames of
    /// `fixture` Parley was given, in order.
    ///
    /// Each recorded frame must have the bytes of one fixture frame and follow the one before it in the clip, which
    /// the writer loops, with an RTP timestamp `fixture.step()` later (mod 2^32) and the video key frame flag of
    /// that frame. A recorded frame may be missing only where `lost` packets explain it; the sequence may start and
    /// end anywhere in the clip. A frame recorded again with the bytes and RTP timestamp it had before is skipped:
    /// a browser reassembles a frame whose packets arrive again, as RTX probes resend them (RFC 4588 lets a sender
    /// retransmit what the receiver holds), before its decoder drops the repeat, which the frame counters of
    /// [#assertQuiescedCounters] check.
    ///
    /// @param what    the stream, for the messages
    /// @param lost    the packets the browser reports lost on the stream
    /// @param minimum how many frames the browser must have recorded
    static void assertFixtureFrames(Browser browser, String what, Fixture fixture, List<FrameEntry> received,
                                    long lost, int minimum) {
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
        var gaps = 0;
        var repeats = 0;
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
                    gaps++;
                    if (lost == 0) {
                        throw new AssertionError(what + ": frame " + index + " (" + entry + ") does not follow frame "
                                + (index - 1) + " (" + previous + ") in the clip, and the browser lost no packet"
                                + around(received, index));
                    }
                    current = at;
                }
            }
            if (fixture.kind() == MediaKind.VIDEO && current.size() == 1) {
                var keyFrame = fixture.frames().get(current.getFirst()).keyFrame();
                assertEquals(keyFrame ? "key" : "delta", entry.type(), what + ": the type of frame " + index);
            }
            previous = entry;
        }
        System.out.println("[interop] " + what + ": " + received.size() + " frames match the clip, " + gaps
                + " gaps under " + lost + " lost packets, " + repeats + " repeats");
        judged(browser, what + ": " + received.size() + " frames", "receiver Encoded Transform; the clip's bytes",
                "agreed, " + gaps + " gaps under " + lost + " lost, " + repeats + " repeats");
    }

    /// Checks that the frames Parley received are a run of the frames the browser sent, as its Encoded Transform
    /// recorded them, with the same bytes, RTP timestamp steps and video key frame flags, up to the last one the
    /// browser sent.
    ///
    /// Either list may start later than the other: Parley's recorder subscribes once the track exists, and a
    /// browser's transform may start after its first frames went out. So the run starts at the first frame of
    /// either list the other holds, and only the frames Parley received before the browser's record began are left
    /// unchecked, counted in the ledger. Within the run, at most `discarded` sent frames may be missing: the audio
    /// frames Parley's jitter buffer discarded as late, which its `packetsDiscarded` counts (one Opus frame per
    /// packet) and which [RemoteTrack#frames()] documents as skipped.
    ///
    /// @param what      the stream, for the messages
    /// @param minimum   how many frames Parley must have received
    /// @param discarded how many sent frames may be missing
    static void assertSameFrames(Browser browser, String what, List<FrameEntry> sent, List<FrameEntry> received,
                                 int minimum, long discarded) {
        assertTrue(received.size() >= minimum, what + ": Parley received " + received.size() + " frames, fewer than "
                + minimum);
        assertTrue(!sent.isEmpty(), what + ": the browser recorded no frame it sent");
        var timestamps = sent.stream().allMatch(entry -> entry.timestamp().isPresent());
        if (!timestamps) {
            BrowserDifferences.accept(browser, "transform.rtpTimestamp", what + ": sent frames without an RTP "
                    + "timestamp");
        }
        // Frames with equal bytes (silent audio) make the first match ambiguous, so every alignment is walked and
        // the first one that holds is kept; with none, the first one's failure is reported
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
        for (var candidate : candidates) {
            var checked = received.subList(candidate[1], received.size());
            var outcome = walk(what, sent, candidate[0], checked, discarded, timestamps);
            if (outcome.startsWith("ok ")) {
                assertTrue(checked.size() >= minimum, what + ": only " + checked.size() + " of Parley's frames fall "
                        + "within the browser's record, fewer than " + minimum);
                System.out.println("[interop] " + what + ": Parley received the browser's frames " + candidate[0]
                        + " to " + (sent.size() - 1) + " unchanged, " + outcome.substring(3) + " missing, "
                        + candidate[1] + " before the browser's record");
                judged(browser, what + ": " + checked.size() + " frames", "sender Encoded Transform",
                        "agreed, " + outcome.substring(3) + " missing of " + discarded + " discarded, " + candidate[1]
                                + " received before the browser's record began");
                return;
            }
            if (failure == null) {
                failure = outcome;
            }
        }
        throw new AssertionError(failure);
    }

    /// {@return `"ok <missing>"` when `checked` is the run of `sent` from `start` to its end, by bytes, length,
    /// key frame flag and RTP timestamp step, with at most `allowed` sent frames missing; otherwise the failure}
    private static String walk(String what, List<FrameEntry> sent, int start, List<FrameEntry> checked, long allowed,
                               boolean timestamps) {
        var origin = sent.get(start).timestamp();
        var base = checked.getFirst().timestamp();
        var at = start;
        var missing = 0;
        for (var index = 0; index < checked.size(); index++) {
            var actual = checked.get(index);
            while (at < sent.size() && !sent.get(at).hash().equals(actual.hash()) && missing < allowed) {
                at++;
                missing++;
            }
            if (at >= sent.size()) {
                return what + ": Parley received " + (checked.size() - index) + " frames more than the browser sent"
                        + " after " + sent.get(start) + around(checked, index);
            }
            var expected = sent.get(at);
            if (!expected.hash().equals(actual.hash())) {
                return what + ": the bytes of frame " + index + " (sent " + expected + ", received " + actual
                        + "), with " + missing + " of the " + allowed + " frames that may be missing already missing"
                        + around(checked, index);
            }
            if (expected.length() != actual.length()) {
                return what + ": the length of frame " + index + " (sent " + expected + ", received " + actual + ")";
            }
            if (!expected.type().equals("audio") && !expected.type().equals(actual.type())) {
                return what + ": the key frame flag of frame " + index + " (sent " + expected + ", received "
                        + actual + ")";
            }
            // The browser's transform may see the timestamp before the stream's random offset is added, so the
            // steps from the first frame are compared
            if (timestamps && ((expected.timestamp().getAsLong() - origin.getAsLong()) & 0xFFFFFFFFL)
                    != ((actual.timestamp().getAsLong() - base.getAsLong()) & 0xFFFFFFFFL)) {
                return what + ": the RTP timestamp step of frame " + index + " (sent " + expected + ", received "
                        + actual + ")";
            }
            at++;
        }
        var tail = sent.size() - at;
        if (missing + tail > allowed) {
            return what + ": the browser sent " + sent.size() + " frames; Parley received " + checked.size()
                    + " of those from " + start + " on, so " + (missing + tail) + " are missing (the last " + tail
                    + " never arrived), more than the " + allowed + " that may be";
        }
        return "ok " + (missing + tail);
    }

    /// A virtual thread recording every frame of a remote track, as the page records them, until closed.
    static final class FrameRecorder implements AutoCloseable {
        private final List<FrameEntry> frames = new CopyOnWriteArrayList<>();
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

        private void add(EncodedFrame frame) {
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
