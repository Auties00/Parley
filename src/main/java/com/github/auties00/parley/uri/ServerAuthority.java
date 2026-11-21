package com.github.auties00.parley.uri;

import java.net.Inet6Address;
import java.util.Objects;

/// The host and port of a STUN or TURN server URI, checked against the URI host grammar.
///
/// The host is an IPv4 address, a host name, or an IPv6 address (with an optional zone id) without its brackets;
/// the percent-encoded octets of a host name are decoded. A host that is none of these is refused when the URI is
/// parsed, so a malformed configuration fails at once instead of reaching the resolver.
///
/// @param host the host, without brackets and decoded
/// @param port the port, `1..65535`
/// @spec https://www.rfc-editor.org/rfc/rfc3986.html RFC 3986: Uniform Resource Identifier (URI): Generic Syntax
/// @spec https://www.rfc-editor.org/rfc/rfc6874.html RFC 6874: Representing IPv6 Zone Identifiers in Address Literals and Uniform Resource Identifiers
/// @spec https://www.rfc-editor.org/rfc/rfc7064.html RFC 7064: URI Scheme for the Session Traversal Utilities for NAT (STUN) Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc7065.html RFC 7065: Traversal Using Relays around NAT (TURN) Uniform Resource Identifiers
public record ServerAuthority(String host, int port) {
    /// The longest host name a DNS query can carry, without its trailing dot.
    private static final int MAX_NAME_LENGTH = 253;

    /// The longest DNS label.
    private static final int MAX_LABEL_LENGTH = 63;

    /// The separator of an IPv6 zone id in a URI, a percent-encoded `%`.
    private static final String ZONE_SEPARATOR = "%25";

    /// Creates an authority.
    ///
    /// @throws IllegalArgumentException if `port` is outside `1..65535`
    public ServerAuthority {
        Objects.requireNonNull(host, "host cannot be null");
        if (port < 1 || port > 0xFFFF) {
            throw new IllegalArgumentException("port out of range: " + port);
        }
    }

    /// Parses `host[:port]` or `[ipv6][:port]`, the raw scheme-specific part of the URI without its query.
    ///
    /// The URI forms take no user information (`user@host`), and a port is one to five ASCII digits.
    ///
    /// @param text        the raw text, still percent-encoded
    /// @param defaultPort the port of a text that names none
    /// @return the authority
    /// @throws IllegalArgumentException if the host is not an IPv4 address, a host name or a bracketed IPv6 address,
    ///                                  or the port is malformed or out of range
    public static ServerAuthority parse(String text, int defaultPort) {
        Objects.requireNonNull(text, "text cannot be null");
        String host;
        String rest;
        if (text.startsWith("[")) {
            var close = text.indexOf(']');
            if (close < 0) {
                throw new IllegalArgumentException("unterminated IPv6 literal: " + text);
            }
            host = parseIpv6(text.substring(1, close), text);
            rest = text.substring(close + 1);
        } else {
            var colon = text.indexOf(':');
            host = parseName(colon < 0 ? text : text.substring(0, colon), text);
            rest = colon < 0 ? "" : text.substring(colon);
        }
        var port = defaultPort;
        if (!rest.isEmpty()) {
            if (rest.charAt(0) != ':') {
                throw new IllegalArgumentException("malformed port: " + text);
            }
            port = parsePort(rest.substring(1), text);
        }
        if (port < 1 || port > 0xFFFF) {
            throw new IllegalArgumentException("port out of range: " + text);
        }
        return new ServerAuthority(host, port);
    }

    /// Checks a host in the form [#parse(String, int)] returns it: a host name of letters, digits, `-`, `_` and dots
    /// (an IPv4 address when it is only digits and dots), or an IPv6 address without brackets with an optional
    /// `%` zone id of unreserved characters.
    ///
    /// A host this accepts is one [#format(String)] writes as a URI host that parses back to the same host, so a
    /// server built from it always has a URI form.
    ///
    /// @param host the host, without brackets and decoded
    /// @return `host`
    /// @throws IllegalArgumentException if `host` is none of these, including a host name holding a percent-encoded
    ///                                  octet, whitespace or a URI delimiter, and a bracketed IPv6 address
    public static String checkHost(String host) {
        Objects.requireNonNull(host, "host cannot be null");
        if (host.indexOf(':') < 0) {
            return checkName(host, host);
        }
        var percent = host.indexOf('%');
        return checkIpv6(percent < 0 ? host : host.substring(0, percent),
                percent < 0 ? null : host.substring(percent + 1), host);
    }

    /// {@return `host` as a URI host: in brackets, with its zone separator percent-encoded, when it is an IPv6
    /// address}
    ///
    /// @param host the host, as [#parse(String, int)] returns it
    public static String format(String host) {
        Objects.requireNonNull(host, "host cannot be null");
        if (host.indexOf(':') < 0) {
            return host;
        }
        var percent = host.indexOf('%');
        var literal = percent < 0 ? host : host.substring(0, percent) + ZONE_SEPARATOR + host.substring(percent + 1);
        return "[" + literal + "]";
    }

    /// Checks the text in brackets: an IPv6 address and an optional `%25` zone id of unreserved characters.
    private static String parseIpv6(String literal, String text) {
        var separator = literal.indexOf(ZONE_SEPARATOR);
        var address = separator < 0 ? literal : literal.substring(0, separator);
        var zone = separator < 0 ? null : decode(literal.substring(separator + ZONE_SEPARATOR.length()), text);
        return checkIpv6(address, zone, text);
    }

    /// Checks an IPv6 address and its decoded zone id, or `null` for none, and joins them with `%`.
    private static String checkIpv6(String address, String zone, String text) {
        if (address.indexOf(':') < 0 || !isIpv6Characters(address)) {
            throw new IllegalArgumentException("not an IPv6 literal: " + text);
        }
        try {
            Inet6Address.ofLiteral(address);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("not an IPv6 literal: " + text, exception);
        }
        if (zone == null) {
            return address;
        }
        if (zone.isEmpty() || !zone.chars().allMatch(ServerAuthority::isUnreserved)) {
            throw new IllegalArgumentException("malformed IPv6 zone id: " + text);
        }
        return address + "%" + zone;
    }

    /// Checks a host that is not in brackets: a host name of letters, digits, `-`, `_` and dots, which must be an
    /// IPv4 address when it is only digits and dots.
    private static String parseName(String raw, String text) {
        return checkName(decode(raw, text), text);
    }

    /// Checks a decoded host name.
    private static String checkName(String name, String text) {
        if (name.isEmpty()) {
            throw new IllegalArgumentException("empty host: " + text);
        }
        var length = name.endsWith(".") ? name.length() - 1 : name.length();
        if (length == 0 || length > MAX_NAME_LENGTH) {
            throw new IllegalArgumentException("malformed host: " + text);
        }
        var labelStart = 0;
        var numeric = true;
        for (var i = 0; i <= length; i++) {
            if (i == length || name.charAt(i) == '.') {
                if (i == labelStart || i - labelStart > MAX_LABEL_LENGTH) {
                    throw new IllegalArgumentException("malformed host: " + text);
                }
                labelStart = i + 1;
                continue;
            }
            var c = name.charAt(i);
            if (!isNameCharacter(c)) {
                throw new IllegalArgumentException("malformed host: " + text);
            }
            numeric &= c >= '0' && c <= '9';
        }
        if (numeric && !isIpv4(name)) {
            throw new IllegalArgumentException("malformed IPv4 address: " + text);
        }
        return name;
    }

    /// Parses one to five ASCII digits; [Integer#parseInt(String)] would also take a sign and non-ASCII digits.
    private static int parsePort(String digits, String text) {
        if (digits.isEmpty() || digits.length() > 5) {
            throw new IllegalArgumentException("malformed port: " + text);
        }
        var port = 0;
        for (var i = 0; i < digits.length(); i++) {
            var c = digits.charAt(i);
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("malformed port: " + text);
            }
            port = port * 10 + (c - '0');
        }
        return port;
    }

    /// Decodes the percent-encoded octets of `raw`; a decoded octet outside ASCII is refused, since a host name is
    /// ASCII.
    private static String decode(String raw, String text) {
        if (raw.indexOf('%') < 0) {
            return raw;
        }
        var builder = new StringBuilder(raw.length());
        for (var i = 0; i < raw.length(); i++) {
            var c = raw.charAt(i);
            if (c != '%') {
                builder.append(c);
                continue;
            }
            if (i + 2 >= raw.length()) {
                throw new IllegalArgumentException("malformed percent-encoding: " + text);
            }
            var high = Character.digit(raw.charAt(i + 1), 16);
            var low = Character.digit(raw.charAt(i + 2), 16);
            if (high < 0 || low < 0 || high > 7 || raw.charAt(i + 1) >= 0x80 || raw.charAt(i + 2) >= 0x80) {
                throw new IllegalArgumentException("malformed percent-encoding: " + text);
            }
            builder.append((char) (high << 4 | low));
            i += 2;
        }
        return builder.toString();
    }

    /// {@return whether `name` is four dotted decimal octets of `0..255`}
    private static boolean isIpv4(String name) {
        var octets = name.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }
        for (var octet : octets) {
            if (octet.isEmpty() || octet.length() > 3 || Integer.parseInt(octet) > 255) {
                return false;
            }
        }
        return true;
    }

    /// {@return whether `text` holds only the characters an IPv6 address is written with}
    private static boolean isIpv6Characters(String text) {
        for (var i = 0; i < text.length(); i++) {
            var c = text.charAt(i);
            if (c != ':' && c != '.' && !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F')) {
                return false;
            }
        }
        return true;
    }

    /// {@return whether `c` may appear in a host name label}
    private static boolean isNameCharacter(int c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_';
    }

    /// {@return whether `c` is an RFC 3986 unreserved character}
    private static boolean isUnreserved(int c) {
        return isNameCharacter(c) || c == '.' || c == '~';
    }
}
