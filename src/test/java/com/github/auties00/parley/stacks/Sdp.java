package com.github.auties00.parley.stacks;

import java.util.HexFormat;
import java.util.Optional;
import java.util.regex.Pattern;

/// Reads the facts the stacks tests take from a session description by the grammar of RFC 8866 section 5 (one
/// `<type>=<value>` line each, an attribute `a=<name>:<value>`), without Parley's SDP reader, and alters a description
/// the way a tampered signalling path would.
final class Sdp {
    /// An `a=fingerprint` line: a hash name and the colon-separated hexadecimal bytes (RFC 8122 section 5).
    private static final Pattern FINGERPRINT = Pattern.compile(
            "(?m)^(a=fingerprint:\\S+ )([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*)(?=\\s|$)");

    private Sdp() {
    }

    /// {@return the value of the first `a=<name>:` line, session or media level, or empty when there is none}
    static Optional<String> attribute(String sdp, String name) {
        var prefix = "a=" + name + ":";
        return sdp.lines().map(String::strip).filter(line -> line.startsWith(prefix)).findFirst()
                .map(line -> line.substring(prefix.length()).strip());
    }

    /// {@return whether the description has the property attribute `a=<name>`, one without a value}
    static boolean flag(String sdp, String name) {
        return sdp.lines().map(String::strip).anyMatch(("a=" + name)::equals);
    }

    /// {@return the description with the last byte of every `a=fingerprint` changed, so it names a certificate
    /// other than the one the peer presents}
    ///
    /// @throws AssertionError if the description has no fingerprint
    static String alterFingerprint(String sdp) {
        var matcher = FINGERPRINT.matcher(sdp);
        var result = new StringBuilder();
        var found = false;
        while (matcher.find()) {
            found = true;
            var value = matcher.group(2);
            var last = Integer.parseInt(value.substring(value.length() - 2), 16) ^ 0x01;
            var altered = value.substring(0, value.length() - 2) + HexFormat.of().withUpperCase().toHexDigits((byte) last);
            matcher.appendReplacement(result, matcher.group(1).replace("$", "\\$") + altered);
        }
        if (!found) {
            throw new AssertionError("the description has no a=fingerprint:\n" + sdp);
        }
        matcher.appendTail(result);
        return result.toString();
    }
}
