package com.github.auties00.parley.harness.sdp;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/// The rules a description Parley writes must follow beyond its grammar, each read from the description by the
/// [SecondSdpReader] and taken from an RFC, never from Parley:
///
/// - the origin across the descriptions one connection creates (RFC 3264 section 8, RFC 9429 section 5.2.2): the
///   `o=` line stays the same but for its version, which grows by exactly one when the rest of the description
///   changed and stays the same when it did not;
/// - no typed attribute line twice in one level (the session part or a media section): every attribute the harness
///   types either may appear once in a level (`mid`, `ice-ufrag`, `setup`, ... by their RFCs) or carries one entry per
///   line (a source attribute, a candidate, a payload type's feedback), so a line repeated word for word says nothing
///   new and, for the former, breaks its RFC;
/// - the fingerprints (RFC 8122 section 5): each names a hash function of the RFC 8122 registry other than MD2 and
///   MD5, which implementations MUST NOT use, and is that function of the DER encoding of a certificate the
///   connection holds, computed by the JDK's `MessageDigest` over `Certificate.getEncoded()`; and every media section
///   of a DTLS protocol that is not rejected carries one, at its level or the session's (RFC 8122 section 5, RFC 8842
///   section 5).
final class EmittedSdpSemantics {
    /// RFC 8122 section 5 (the "Hash Function Textual Names" registry) and the JDK's standard names of the functions.
    private static final Map<String, String> HASHES = Map.of("sha-1", "SHA-1", "sha-224", "SHA-224", "sha-256",
            "SHA-256", "sha-384", "SHA-384", "sha-512", "SHA-512");

    /// RFC 8122 section 5: "MUST NOT use the MD2 and MD5 hash functions to calculate fingerprints".
    private static final List<String> FORBIDDEN_HASHES = List.of("md2", "md5");

    private EmittedSdpSemantics() {
    }

    /// One broken rule.
    ///
    /// @param subject     the attribute name or line type the rule is about
    /// @param line        the line that breaks it, or the first line of the description
    /// @param description the rule and how it is broken
    record Violation(String subject, String line, String description) {
        /// {@return the violation as a difference of kind `EMITTED_SEMANTIC`, for [SdpDifferences]}
        SdpDifferences.Difference difference(String what) {
            return new SdpDifferences.Difference("EMITTED_SEMANTIC", subject, line, "EMITTED_SEMANTIC (" + what
                    + "): " + description);
        }
    }

    private static SecondSdpReader reader() {
        return new SecondSdpReader(SdpGrammar.load());
    }

    /// {@return the violations of the origin rule across the descriptions one connection created, in the order it
    /// created them}
    static List<Violation> versions(List<String> created) {
        var violations = new ArrayList<Violation>();
        var second = reader();
        String previous = null;
        Map<String, String> previousOrigin = null;
        for (var sdp : created) {
            var line = firstLine(sdp, "o=");
            if (line == null) {
                violations.add(new Violation("o", "<description>", "a created description has no o= line"));
                previous = null;
                continue;
            }
            if (!(second.readField(line) instanceof SecondSdpReader.Reading.Accepted(var origin))) {
                // the grammar check reports the line itself
                previous = null;
                continue;
            }
            if (previous != null) {
                for (var field : List.of("username", "sessionId", "networkType", "addressType", "address")) {
                    if (!Objects.equals(previousOrigin.get(field), origin.get(field))) {
                        violations.add(new Violation("o", line, "RFC 3264 section 8: the o= line of a later "
                                + "description MUST be identical but for its version, and its " + field + " went from "
                                + previousOrigin.get(field) + " to " + origin.get(field)));
                    }
                }
                var before = new BigInteger(previousOrigin.get("sessionVersion"));
                var after = new BigInteger(origin.get("sessionVersion"));
                var changed = !body(previous).equals(body(sdp));
                var expected = changed ? before.add(BigInteger.ONE) : before;
                if (!after.equals(expected)) {
                    violations.add(new Violation("o", line, "RFC 3264 section 8 and RFC 9429 section 5.2.2: the "
                            + "description " + (changed ? "changed, so its version MUST grow by one"
                            : "did not change, so its version MUST stay the same") + ", from " + before
                            + " to " + expected + ", and it is " + after));
                }
            }
            previous = sdp;
            previousOrigin = origin;
        }
        return violations;
    }

    /// {@return the violations of the rule that no typed attribute line appears twice in a level}
    static List<Violation> repeatedLines(String sdp) {
        var violations = new ArrayList<Violation>();
        var level = new HashSet<String>();
        var reported = new HashSet<String>();
        for (var line : lines(sdp)) {
            if (line.startsWith("m=")) {
                level.clear();
                reported.clear();
                continue;
            }
            if (!line.startsWith("a=") || !SecondSdpReader.TYPED.contains(name(line))) {
                continue;
            }
            if (!level.add(line) && reported.add(line)) {
                violations.add(new Violation(name(line), line, "the line appears more than once in its level"));
            }
        }
        return violations;
    }

    /// {@return the violations of the fingerprint rules, for a description written by a connection that holds
    /// `certificates`}
    static List<Violation> fingerprints(String sdp, List<X509Certificate> certificates) {
        var violations = new ArrayList<Violation>();
        if (certificates.isEmpty()) {
            violations.add(new Violation("fingerprint", "<description>", "the connection reports no certificate"));
            return violations;
        }
        var second = reader();
        var sessionFingerprint = false;
        var inSession = true;
        String section = null;
        var sectionNeeds = false;
        var sectionFingerprint = false;
        for (var line : lines(sdp)) {
            if (line.startsWith("m=")) {
                if (section != null && sectionNeeds && !sectionFingerprint && !sessionFingerprint) {
                    violations.add(missing(section));
                }
                inSession = false;
                section = line;
                sectionFingerprint = false;
                sectionNeeds = second.readField(line) instanceof SecondSdpReader.Reading.Accepted(var fields)
                        && fields.get("protocol").contains("TLS") && !fields.get("port").equals("0");
                continue;
            }
            if (!line.startsWith("a=fingerprint:")) {
                continue;
            }
            if (inSession) {
                sessionFingerprint = true;
            } else {
                sectionFingerprint = true;
            }
            if (!(second.readAttribute(line) instanceof SecondSdpReader.Reading.Accepted(var fields))) {
                // the grammar check reports the line itself
                continue;
            }
            var hash = fields.get("hash");
            if (FORBIDDEN_HASHES.contains(hash)) {
                violations.add(new Violation("fingerprint", line, "RFC 8122 section 5: implementations MUST NOT use "
                        + hash + " to calculate fingerprints"));
                continue;
            }
            var algorithm = HASHES.get(hash);
            if (algorithm == null) {
                violations.add(new Violation("fingerprint", line, "RFC 8122 section 5: " + hash + " is no hash "
                        + "function of the Hash Function Textual Names registry"));
                continue;
            }
            var digests = new ArrayList<String>();
            for (var certificate : certificates) {
                digests.add(digest(algorithm, certificate));
            }
            if (!digests.contains(fields.get("fingerprint"))) {
                violations.add(new Violation("fingerprint", line, "RFC 8122 section 5: the fingerprint is not the "
                        + algorithm + " of the DER encoding of any certificate the connection holds, which are "
                        + digests));
            }
        }
        if (section != null && sectionNeeds && !sectionFingerprint && !sessionFingerprint) {
            violations.add(missing(section));
        }
        return violations;
    }

    private static Violation missing(String section) {
        return new Violation("fingerprint", section, "RFC 8122 section 5 and RFC 8842 section 5: a media section of a "
                + "DTLS protocol carries no a=fingerprint at its level or the session's");
    }

    /// {@return `algorithm` of the DER encoding of `certificate`, in the RFC 8122 form: upper-case hexadecimal pairs
    /// joined by colons}
    static String digest(String algorithm, X509Certificate certificate) {
        try {
            var bytes = MessageDigest.getInstance(algorithm).digest(certificate.getEncoded());
            return HexFormat.ofDelimiter(":").withUpperCase().formatHex(bytes);
        } catch (NoSuchAlgorithmException | CertificateEncodingException exception) {
            throw new IllegalStateException("cannot compute " + algorithm + " of a certificate", exception);
        }
    }

    /// {@return the description without its `o=` lines, the part whose change moves the version}
    private static String body(String sdp) {
        var builder = new StringBuilder();
        for (var line : lines(sdp)) {
            if (!line.startsWith("o=")) {
                builder.append(line).append('\n');
            }
        }
        return builder.toString();
    }

    private static List<String> lines(String sdp) {
        var result = new ArrayList<String>();
        for (var line : sdp.split("\r?\n", -1)) {
            if (!line.isEmpty()) {
                result.add(line);
            }
        }
        return result;
    }

    private static String firstLine(String sdp, String prefix) {
        for (var line : lines(sdp)) {
            if (line.startsWith(prefix)) {
                return line;
            }
        }
        return null;
    }

    private static String name(String line) {
        var text = line.substring(2);
        var colon = text.indexOf(':');
        return colon < 0 ? text : text.substring(0, colon);
    }
}
