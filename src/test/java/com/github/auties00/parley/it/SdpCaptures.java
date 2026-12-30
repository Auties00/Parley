package com.github.auties00.parley.it;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/// Records the session descriptions browsers write, as fixtures of the SDP harness (`harness.sdp`): every description
/// a page script returns while the system property `parley.sdpCaptures` names a directory is written there, under
/// `<browser>/<scenario>-<n>.sdp`, with a line in `index.tsv` naming the browser's user agent, the scenario and the
/// SHA-256 of the file.
///
/// A capture keeps the browser's text except its addresses: every IP literal that is not loopback or unspecified is
/// replaced, consistently within one description, by an address of the documentation ranges (RFC 5737 for IPv4,
/// RFC 3849 for IPv6), so a fixture never holds an address of the machine it was captured on. The addresses are
/// found by position (the address of `o=` and `c=`, a candidate's connection address and `raddr`, the address of
/// `a=rtcp` and `a=remote-candidates`), never by pattern, since a fingerprint has the shape of an IPv6 address.
///
/// The interop scenarios record through [BrowserPage] whenever the property is set, so running a browser's interop
/// suite with it captures every scenario's descriptions; `SdpCaptureTest` captures a fixed set of its own.
final class SdpCaptures {
    /// The system property naming the capture directory.
    static final String PROPERTY = "parley.sdpCaptures";

    private static final Pattern SAFE_NAME = Pattern.compile("[^A-Za-z0-9._-]+");
    private static final Object LOCK = new Object();
    private static final Map<String, Integer> COUNTS = new LinkedHashMap<>();
    private static final InheritableThreadLocal<String> SCENARIO = new InheritableThreadLocal<>();

    private SdpCaptures() {
    }

    /// {@return the capture directory, if the property names one}
    static Optional<Path> directory() {
        return Optional.ofNullable(System.getProperty(PROPERTY)).filter(value -> !value.isBlank()).map(Path::of);
    }

    /// Names the scenario the descriptions captured on this thread from now on belong to.
    static void scenario(String name) {
        SCENARIO.set(name);
    }

    /// Records `text` when it is a session description and the capture directory is set.
    ///
    /// @param page the page that returned it
    /// @param text a script's result
    static void offer(BrowserPage page, String text) {
        if (!text.startsWith("v=0\r\n") && !text.startsWith("v=0\n")) {
            return;
        }
        var directory = directory();
        if (directory.isEmpty()) {
            return;
        }
        record(directory.get(), page.browser().name(), page.userAgent(),
                Optional.ofNullable(SCENARIO.get()).orElse("unnamed"), text);
    }

    /// Writes one capture and its index line.
    static Path record(Path directory, String browser, String userAgent, String scenario, String sdp) {
        var safe = SAFE_NAME.matcher(scenario).replaceAll("_");
        if (safe.length() > 120) {
            safe = safe.substring(0, 120);
        }
        var sanitized = sanitize(sdp);
        var leaked = localAddressIn(sanitized);
        if (leaked.isPresent()) {
            throw new IllegalStateException("a capture of " + browser + " " + scenario
                    + " still holds an address of this machine after sanitizing; nothing was written");
        }
        synchronized (LOCK) {
            var key = browser + "/" + safe;
            var count = COUNTS.merge(key, 1, Integer::sum);
            var name = safe + "-" + count + ".sdp";
            try {
                var folder = directory.resolve(browser);
                Files.createDirectories(folder);
                var file = folder.resolve(name);
                Files.writeString(file, sanitized, StandardCharsets.UTF_8);
                var index = directory.resolve("index.tsv");
                if (!Files.exists(index)) {
                    Files.writeString(index, "# file\tbrowser\tuser agent\tscenario\tsha256\n",
                            StandardCharsets.UTF_8);
                }
                Files.writeString(index, browser + "/" + name + "\t" + browser + "\t" + userAgent.replace('\t', ' ')
                        + "\t" + scenario.replace('\t', ' ') + "\t" + sha256(sanitized) + "\n",
                        StandardCharsets.UTF_8, StandardOpenOption.APPEND);
                return file;
            } catch (IOException exception) {
                throw new UncheckedIOException("cannot write the capture " + key, exception);
            }
        }
    }

    /// {@return `sdp` with every IP literal at an address position replaced by a documentation address}
    static String sanitize(String sdp) {
        var addresses = new Addresses();
        var lines = sdp.split("\r\n|\n", -1);
        var out = new StringBuilder();
        for (var i = 0; i < lines.length; i++) {
            if (i > 0) {
                out.append("\r\n");
            }
            out.append(sanitizeLine(lines[i], addresses));
        }
        return out.toString();
    }

    private static String sanitizeLine(String line, Addresses addresses) {
        if (line.startsWith("o=")) {
            return replaceToken(line, 2, 5, addresses);
        }
        if (line.startsWith("c=")) {
            var tokens = line.substring(2).split(" ", -1);
            if (tokens.length >= 3) {
                var slash = tokens[2].indexOf('/');
                var host = slash < 0 ? tokens[2] : tokens[2].substring(0, slash);
                tokens[2] = addresses.map(host) + (slash < 0 ? "" : tokens[2].substring(slash));
            }
            return "c=" + String.join(" ", tokens);
        }
        if (line.startsWith("a=candidate:")) {
            var tokens = line.substring("a=candidate:".length()).split(" ", -1);
            if (tokens.length > 4) {
                tokens[4] = addresses.map(tokens[4]);
            }
            for (var i = 6; i + 1 < tokens.length; i++) {
                if (tokens[i].equals("raddr")) {
                    tokens[i + 1] = addresses.map(tokens[i + 1]);
                }
            }
            return "a=candidate:" + String.join(" ", tokens);
        }
        if (line.startsWith("a=rtcp:")) {
            var tokens = line.substring("a=rtcp:".length()).split(" ", -1);
            if (tokens.length >= 4) {
                tokens[3] = addresses.map(tokens[3]);
            }
            return "a=rtcp:" + String.join(" ", tokens);
        }
        if (line.startsWith("a=remote-candidates:")) {
            var tokens = line.substring("a=remote-candidates:".length()).split(" ", -1);
            for (var i = 1; i < tokens.length; i += 3) {
                tokens[i] = addresses.map(tokens[i]);
            }
            return "a=remote-candidates:" + String.join(" ", tokens);
        }
        return line;
    }

    private static String replaceToken(String line, int prefix, int index, Addresses addresses) {
        var tokens = line.substring(prefix).split(" ", -1);
        if (tokens.length > index) {
            tokens[index] = addresses.map(tokens[index]);
        }
        return line.substring(0, prefix) + String.join(" ", tokens);
    }

    /// The documentation addresses given out within one description.
    private static final class Addresses {
        private final Map<String, String> mapped = new LinkedHashMap<>();
        private int ipv4;
        private int ipv6;

        /// {@return `token` unchanged unless it is an IP literal that is neither loopback nor unspecified, else the
        /// documentation address that stands for it}
        String map(String token) {
            InetAddress address;
            try {
                address = InetAddress.ofLiteral(token);
            } catch (IllegalArgumentException exception) {
                return token;
            }
            if (address.isLoopbackAddress() || address.isAnyLocalAddress()) {
                return token;
            }
            return mapped.computeIfAbsent(address.getHostAddress().toLowerCase(Locale.ROOT), _ -> {
                if (address.getAddress().length == 4) {
                    // 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, 253 hosts each (RFC 5737)
                    var n = ipv4++;
                    var block = n / 253;
                    var host = n % 253 + 1;
                    return switch (block) {
                        case 0 -> "192.0.2." + host;
                        case 1 -> "198.51.100." + host;
                        default -> "203.0.113." + host;
                    };
                }
                // 2001:db8::/32 (RFC 3849)
                return "2001:db8::" + Integer.toHexString(++ipv6);
            });
        }
    }

    /// {@return an address of one of this machine's interfaces, other than loopback, that `text` holds, if any}
    static Optional<String> localAddressIn(String text) {
        try {
            var interfaces = java.net.NetworkInterface.networkInterfaces().toList();
            for (var networkInterface : interfaces) {
                for (var address : networkInterface.inetAddresses().toList()) {
                    if (address.isLoopbackAddress()) {
                        continue;
                    }
                    var literal = address.getHostAddress();
                    var scope = literal.indexOf('%');
                    var plain = scope < 0 ? literal : literal.substring(0, scope);
                    var compressed = address instanceof java.net.Inet6Address
                            ? compress(plain) : plain;
                    for (var form : new java.util.LinkedHashSet<>(java.util.List.of(plain, compressed))) {
                        if (containsToken(text, form)) {
                            return Optional.of(form);
                        }
                    }
                }
            }
            return Optional.empty();
        } catch (java.net.SocketException exception) {
            throw new UncheckedIOException("cannot list this machine's addresses to check a capture", exception);
        }
    }

    /// {@return whether `text` holds `token` bounded by characters that cannot be part of an address}
    private static boolean containsToken(String text, String token) {
        var from = 0;
        while (true) {
            var index = text.toLowerCase(Locale.ROOT).indexOf(token.toLowerCase(Locale.ROOT), from);
            if (index < 0) {
                return false;
            }
            var before = index == 0 ? ' ' : text.charAt(index - 1);
            var end = index + token.length();
            var after = end >= text.length() ? ' ' : text.charAt(end);
            if (!isAddressChar(before) && !isAddressChar(after)) {
                return true;
            }
            from = index + 1;
        }
    }

    private static boolean isAddressChar(char c) {
        return Character.isLetterOrDigit(c) || c == '.' || c == ':';
    }

    /// {@return an IPv6 literal in the RFC 5952 form, the longest run of zero groups as `::`}
    private static String compress(String full) {
        var groups = full.split(":");
        var parts = new String[groups.length];
        for (var i = 0; i < groups.length; i++) {
            parts[i] = Integer.toHexString(Integer.parseInt(groups[i], 16));
        }
        var bestStart = -1;
        var bestLength = 0;
        for (var i = 0; i < parts.length; ) {
            if (!parts[i].equals("0")) {
                i++;
                continue;
            }
            var j = i;
            while (j < parts.length && parts[j].equals("0")) {
                j++;
            }
            if (j - i > bestLength && j - i > 1) {
                bestStart = i;
                bestLength = j - i;
            }
            i = j;
        }
        if (bestStart < 0) {
            return String.join(":", parts);
        }
        var head = String.join(":", java.util.Arrays.copyOfRange(parts, 0, bestStart));
        var tail = String.join(":", java.util.Arrays.copyOfRange(parts, bestStart + bestLength, parts.length));
        return head + "::" + tail;
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }
}
