package com.github.auties00.parley.stacks;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/// Reads the facts the stacks tests take from a session description by the grammar of RFC 8866 section 5 (one
/// `<type>=<value>` line each, an attribute `a=<name>:<value>`), without Parley's SDP reader, and alters a description
/// the way a tampered signalling path would.
final class Sdp {
    /// An `a=fingerprint` line: a hash name and the colon-separated hexadecimal bytes (RFC 8122 section 5).
    private static final Pattern FINGERPRINT = Pattern.compile(
            "(?m)^(a=fingerprint:)(\\S+)( )([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*)(?=\\s|$)");

    private Sdp() {
    }

    /// How a tampered signalling path alters an `a=fingerprint`. RFC 8122 section 5 makes the certificate's
    /// fingerprint, the hash function named and every byte of the hash, what an endpoint compares, so each of these
    /// names a certificate other than the one the peer presents.
    enum Tamper {
        /// The first byte of the hash flipped in its lowest bit.
        FIRST_BYTE,
        /// The byte in the middle of the hash flipped in its lowest bit.
        MIDDLE_BYTE,
        /// The last byte of the hash flipped in its lowest bit.
        LAST_BYTE,
        /// The bytes kept, the hash function named another one of the RFC 8122 registry (`sha-256` becomes `sha-1`,
        /// `sha-1` becomes `sha-256`), whose output differs in length.
        HASH_NAME,
        /// The last byte of the hash removed.
        TRUNCATED;

        @Override
        public String toString() {
            return name().toLowerCase(Locale.ROOT).replace('_', '-');
        }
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

    /// {@return the description with every `a=fingerprint` altered by `tamper`}
    ///
    /// @throws AssertionError if the description has no fingerprint
    static String alterFingerprint(String sdp, Tamper tamper) {
        var matcher = FINGERPRINT.matcher(sdp);
        var result = new StringBuilder();
        var found = false;
        while (matcher.find()) {
            found = true;
            var hash = matcher.group(2);
            var bytes = new ArrayList<>(List.of(matcher.group(4).split(":")));
            switch (tamper) {
                case FIRST_BYTE -> flip(bytes, 0);
                case MIDDLE_BYTE -> flip(bytes, bytes.size() / 2);
                case LAST_BYTE -> flip(bytes, bytes.size() - 1);
                case HASH_NAME -> hash = hash.equalsIgnoreCase("sha-1") ? "sha-256" : "sha-1";
                case TRUNCATED -> bytes.removeLast();
            }
            var altered = matcher.group(1) + hash + matcher.group(3) + String.join(":", bytes);
            matcher.appendReplacement(result, altered.replace("\\", "\\\\").replace("$", "\\$"));
        }
        if (!found) {
            throw new AssertionError("the description has no a=fingerprint:\n" + sdp);
        }
        matcher.appendTail(result);
        return result.toString();
    }

    private static void flip(List<String> bytes, int index) {
        var value = Integer.parseInt(bytes.get(index), 16) ^ 0x01;
        bytes.set(index, HexFormat.of().withUpperCase().toHexDigits((byte) value));
    }

    /// {@return the description with every `a=<name>:` line set to `value`, or with one such line added at the end
    /// of every `m=application` section when it has none}
    static String withAttribute(String sdp, String name, String value) {
        var prefix = "a=" + name + ":";
        var line = prefix + value;
        var separator = sdp.contains("\r\n") ? "\r\n" : "\n";
        var lines = sdp.lines().toList();
        var replaced = lines.stream().anyMatch(each -> each.strip().startsWith(prefix));
        var result = new ArrayList<String>();
        var inApplication = false;
        for (var each : lines) {
            if (each.startsWith("m=")) {
                if (inApplication && !replaced) {
                    result.add(line);
                }
                inApplication = each.startsWith("m=application");
            }
            result.add(each.strip().startsWith(prefix) ? line : each);
        }
        if (inApplication && !replaced) {
            result.add(line);
        }
        return String.join(separator, result) + separator;
    }

    /// {@return the description without its `a=candidate` lines, so the peer learns the sender's addresses only from
    /// the checks it receives (RFC 8445 section 7.3.1.3, peer-reflexive candidates)}
    static String withoutCandidates(String sdp) {
        var separator = sdp.contains("\r\n") ? "\r\n" : "\n";
        var kept = sdp.lines().filter(line -> !line.strip().startsWith("a=candidate:")).toList();
        return String.join(separator, kept) + separator;
    }

    /// {@return the description without the TCP candidates whose `tcptype` (RFC 6544 section 4.5) is one of
    /// `tcpTypes`}
    static String withoutTcpCandidates(String sdp, java.util.Set<String> tcpTypes) {
        var separator = sdp.contains("\r\n") ? "\r\n" : "\n";
        var kept = sdp.lines().filter(line -> {
            var stripped = line.strip();
            if (!stripped.startsWith("a=candidate:")) {
                return true;
            }
            var cells = List.of(stripped.split(" "));
            var type = cells.indexOf("tcptype");
            return type < 0 || type + 1 >= cells.size() || !tcpTypes.contains(cells.get(type + 1));
        }).toList();
        return String.join(separator, kept) + separator;
    }

    /// {@return the description with its `a=candidate` lines replaced by one UDP host candidate of component 1 at
    /// `address` and `port`, written by the grammar of RFC 8839 section 5.1, in the first media section}
    static String withOnlyCandidate(String sdp, String address, int port) {
        var separator = sdp.contains("\r\n") ? "\r\n" : "\n";
        var candidate = "a=candidate:1 1 udp 2130706431 " + address + " " + port + " typ host";
        var result = new ArrayList<>(Sdp.withoutCandidates(sdp).lines().toList());
        // The candidate goes at the end of the first media section, after its other attributes (RFC 8866 5)
        var end = result.size();
        var sections = 0;
        for (var index = 0; index < result.size(); index++) {
            if (result.get(index).startsWith("m=") && sections++ == 1) {
                end = index;
                break;
            }
        }
        result.add(end, candidate);
        return String.join(separator, result) + separator;
    }

    /// A candidate line as RFC 8839 section 5.1 writes it.
    ///
    /// @param transport `udp` or `tcp`, lower case
    /// @param address   the connection address
    /// @param port      the port
    /// @param type      the candidate type
    record CandidateLine(String transport, String address, int port, String type) {
    }

    /// {@return the `a=candidate` lines of the description, in order}
    static List<CandidateLine> candidates(String sdp) {
        var result = new ArrayList<CandidateLine>();
        for (var line : sdp.lines().map(String::strip).toList()) {
            if (!line.startsWith("a=candidate:")) {
                continue;
            }
            var cells = line.substring("a=candidate:".length()).split(" ");
            // foundation component transport priority address port "typ" type
            if (cells.length < 8 || !cells[6].equals("typ")) {
                throw new AssertionError("a candidate line breaks RFC 8839 5.1: " + line);
            }
            result.add(new CandidateLine(cells[2].toLowerCase(Locale.ROOT), cells[4], Integer.parseInt(cells[5]),
                    cells[7]));
        }
        return result;
    }
}
