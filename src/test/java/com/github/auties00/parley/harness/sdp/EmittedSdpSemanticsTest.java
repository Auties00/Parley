package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the judges of [EmittedSdpGrammarTest] on descriptions written here, each with one known fault, so a judge
/// that stops seeing its fault cannot pass: the name check of [SdpGrammar#checkEmittedLine(String)] and the rules of
/// [EmittedSdpSemantics]. The certificate is one Parley generates, but its digest is the JDK's. Accounted by
/// [CaseLedger] (`target/harness/sdp-emitted-semantics.tsv`).
@DisplayName("the judges of the SDP Parley writes")
class EmittedSdpSemanticsTest {
    private static final CaseLedger LEDGER = new CaseLedger("sdp-emitted-semantics");

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    private static final String SESSION = "v=0\r\no=- 4611731400430051336 %s IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n";

    private static String description(String version, String... lines) {
        var builder = new StringBuilder(SESSION.formatted(version));
        for (var line : lines) {
            builder.append(line).append("\r\n");
        }
        return builder.toString();
    }

    private static String fingerprint(String hash, byte[] digest) {
        return "a=fingerprint:" + hash + " " + HexFormat.ofDelimiter(":").withUpperCase().formatHex(digest);
    }

    private static byte[] sha256(byte[] bytes) throws Exception {
        return java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    @TestFactory
    @DisplayName("each judge finds the fault planted in a description and passes the same description without it")
    Stream<DynamicTest> judges() throws CertificateEncodingException {
        var tests = new ArrayList<DynamicTest>();
        tests.add(LEDGER.test("an attribute name no rule lists is rejected", () -> {
            var grammar = SdpGrammar.load();
            assertTrue(grammar.checkEmittedLine("a=ice-option:trickle").stream()
                    .anyMatch(finding -> finding.rule().equals(SdpGrammar.UNLISTED_RULE)));
            assertEquals(List.of(), grammar.checkEmittedLine("a=ice-options:trickle"));
            assertEquals(List.of(), grammar.checkEmittedLine("a=msid-semantic: WMS s"));
            assertTrue(grammar.checkEmittedDescription(description("1", "a=ice-option:trickle")).stream()
                    .anyMatch(finding -> finding.rule().equals(SdpGrammar.UNLISTED_RULE) && finding.line() == 5));
            for (var name : SdpGrammar.UNTYPED_EMITTED.keySet()) {
                assertTrue(!grammar.attributeRules().containsKey(name), name + " is listed untyped and has a rule");
            }
        }));
        tests.add(LEDGER.test("a typed line repeated in a level is reported once", () -> {
            var repeated = description("1", "m=audio 9 UDP/TLS/RTP/SAVPF 111", "a=ssrc:1 cname:c", "a=ssrc:1 cname:c",
                    "a=ssrc:1 cname:c");
            var violations = EmittedSdpSemantics.repeatedLines(repeated);
            assertEquals(1, violations.size(), violations::toString);
            assertEquals("ssrc", violations.getFirst().subject());
            var apart = description("1", "a=ice-lite", "m=audio 9 UDP/TLS/RTP/SAVPF 111", "a=mid:0", "a=ice-lite",
                    "m=audio 9 UDP/TLS/RTP/SAVPF 111", "a=mid:0", "a=x-unknown", "a=x-unknown");
            assertEquals(List.of(), EmittedSdpSemantics.repeatedLines(apart));
        }));
        tests.add(LEDGER.test("the origin version follows every change by one and no other", () -> {
            var first = description("2", "a=mid:0");
            var changed = description("3", "a=mid:1");
            var same = description("3", "a=mid:1");
            assertEquals(List.of(), EmittedSdpSemantics.versions(List.of(first, changed, same)));
            assertEquals(1, EmittedSdpSemantics.versions(List.of(first, description("2", "a=mid:1"))).size(),
                    "a change without a new version passed");
            assertEquals(1, EmittedSdpSemantics.versions(List.of(first, description("4", "a=mid:1"))).size(),
                    "a version grown by two passed");
            assertEquals(1, EmittedSdpSemantics.versions(List.of(first, description("3", "a=mid:0"))).size(),
                    "a new version without a change passed");
            var otherId = description("3", "a=mid:1").replace("4611731400430051336", "77");
            assertEquals(1, EmittedSdpSemantics.versions(List.of(first, otherId)).size(),
                    "a changed session id passed");
        }));
        var certificate = DtlsCertificate.generateEcdsa().certificate();
        var encoded = certificate.getEncoded();
        tests.add(LEDGER.test("a fingerprint is the digest of a certificate the connection holds", () -> {
            var section = "m=application 9 UDP/DTLS/SCTP webrtc-datachannel";
            var right = fingerprint("sha-256", sha256(encoded));
            assertEquals(List.of(), EmittedSdpSemantics.fingerprints(description("1", section, right),
                    List.of(certificate)));
            assertEquals(List.of(), EmittedSdpSemantics.fingerprints(description("1", right, section),
                    List.of(certificate)), "a session-level fingerprint covers the section");
            var prefix = fingerprint("sha-256", sha256(Arrays.copyOf(encoded, 64)));
            assertEquals(1, EmittedSdpSemantics.fingerprints(description("1", section, prefix),
                    List.of(certificate)).size(), "the digest of a prefix of the certificate passed");
            var md5 = fingerprint("md5", java.security.MessageDigest.getInstance("MD5").digest(encoded));
            assertEquals(1, EmittedSdpSemantics.fingerprints(description("1", section, md5), List.of(certificate))
                    .size(), "an MD5 fingerprint passed");
            assertEquals(1, EmittedSdpSemantics.fingerprints(description("1", section), List.of(certificate))
                    .size(), "a DTLS section without a fingerprint passed");
            assertEquals(List.of(), EmittedSdpSemantics.fingerprints(description("1",
                    "m=application 0 UDP/DTLS/SCTP webrtc-datachannel"), List.of(certificate)),
                    "a rejected section needs no fingerprint");
            X509Certificate other = DtlsCertificate.generateEcdsa().certificate();
            assertEquals(1, EmittedSdpSemantics.fingerprints(description("1", section, right), List.of(other))
                    .size(), "the fingerprint of another certificate passed");
        }));
        return tests.stream();
    }
}
