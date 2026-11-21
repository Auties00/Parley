package com.github.auties00.parley.stun;

import com.github.auties00.parley.uri.ServerAuthority;

import java.net.InetSocketAddress;
import java.net.URI;
import java.util.Locale;
import java.util.Objects;

/// A STUN server named by a `stun:` or `stuns:` URI.
///
/// ```text
/// stun:stun.example.org          host, default port 3478
/// stun:192.0.2.1:19302           IPv4 literal and port
/// stun:[2001:db8::1]:3478        IPv6 literal in brackets
/// stuns:stun.example.org         STUN over TLS, default port 5349
/// ```
///
/// @param host   the host name or IP literal, without brackets
/// @param port   the port, `1..65535`
/// @param secure whether the URI is `stuns:`, STUN over TLS
/// @spec https://www.rfc-editor.org/rfc/rfc7064.html RFC 7064: URI Scheme for the Session Traversal Utilities for NAT (STUN) Protocol
public record StunServer(String host, int port, boolean secure) {
    /// The default port of `stun:`.
    public static final int DEFAULT_PORT = 3478;

    /// The default port of `stuns:`.
    public static final int DEFAULT_SECURE_PORT = 5349;

    /// Creates a server.
    ///
    /// @param host   the host name or IP literal
    /// @param port   the port
    /// @param secure whether the server speaks TLS
    /// @throws IllegalArgumentException if `host` is not an IPv4 address, a host name of letters, digits, `-`, `_` and
    ///                                  dots, or an IPv6 address without brackets with an optional `%` zone id, or
    ///                                  `port` is outside `1..65535`
    public StunServer {
        Objects.requireNonNull(host, "host cannot be null");
        if (port < 1 || port > 0xFFFF) {
            throw new IllegalArgumentException("invalid STUN server " + host + ":" + port);
        }
        ServerAuthority.checkHost(host);
    }

    /// Parses a `stun:` or `stuns:` URI.
    ///
    /// The host is an IPv4 address, a host name (percent-encoded octets decoded) or a bracketed IPv6 address with an
    /// optional `%25` zone id; the URI takes no user information, and the port is one to five ASCII digits.
    ///
    /// @param uri the URI
    /// @return the server
    /// @throws IllegalArgumentException if the scheme is not `stun` or `stuns`, or the host or port is malformed
    public static StunServer parse(URI uri) {
        Objects.requireNonNull(uri, "uri cannot be null");
        var scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        var secure = switch (scheme) {
            case "stun" -> false;
            case "stuns" -> true;
            default -> throw new IllegalArgumentException("not a stun: or stuns: URI: " + uri);
        };
        var part = uri.getRawSchemeSpecificPart();
        if (part == null || part.contains("?") || part.contains("/") || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("malformed STUN URI: " + uri);
        }
        var authority = ServerAuthority.parse(part, secure ? DEFAULT_SECURE_PORT : DEFAULT_PORT);
        return new StunServer(authority.host(), authority.port(), secure);
    }

    /// {@return the address of the server, unresolved, for a [com.github.auties00.parley.net.NetworkStack] to resolve}
    public InetSocketAddress unresolvedAddress() {
        return InetSocketAddress.createUnresolved(host, port);
    }

    /// {@return the server as a URI, with brackets around an IPv6 literal}
    public URI toUri() {
        return URI.create((secure ? "stuns:" : "stun:") + ServerAuthority.format(host) + ":" + port);
    }
}
