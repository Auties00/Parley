package com.github.auties00.parley.ice;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.function.Predicate;

/// Ready-made filters for [IceAgent.Builder#remoteAddressFilter(Predicate)].
///
/// ICE checks every address a peer signals, so an agent that accepts descriptions from untrusted peers, as a server
/// does, sends STUN checks, and opens TCP connections, to any address a peer names: hosts of the server's own private
/// network or a cloud metadata service among them. These filters keep the checks to addresses a remote peer can
/// legitimately own.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6890.html RFC 6890: Special-Purpose IP Address Registries
/// @spec https://www.rfc-editor.org/rfc/rfc1918.html RFC 1918: Address Allocation for Private Internets
/// @spec https://www.rfc-editor.org/rfc/rfc6598.html RFC 6598: IANA-Reserved IPv4 Prefix for Shared Address Space
/// @spec https://www.rfc-editor.org/rfc/rfc4193.html RFC 4193: Unique Local IPv6 Unicast Addresses
public final class RemoteAddresses {
    /// The filter [#publicOnly()] returns.
    private static final Predicate<InetSocketAddress> PUBLIC_ONLY = address -> isPublic(address.getAddress());

    private RemoteAddresses() {
        throw new AssertionError("RemoteAddresses cannot be instantiated");
    }

    /// {@return a filter that passes only globally routable unicast addresses}
    ///
    /// It refuses loopback, link-local (`169.254.0.0/16`, the usual cloud metadata address included, and
    /// `fe80::/10`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), shared (`100.64.0.0/10`), unique
    /// local (`fc00::/7`), site-local (`fec0::/10`), unspecified, `0.0.0.0/8`, multicast, broadcast and documentation
    /// (`2001:db8::/32`, `3fff::/20` and the three IPv4 ranges) addresses, the IPv4 ranges reserved for benchmarking
    /// (`198.18.0.0/15`) and future use (`240.0.0.0/4`), and these IPv6 ranges:
    ///
    /// - `::/96`, the unspecified and loopback addresses and the deprecated IPv4-compatible addresses;
    /// - `64:ff9b:1::/48`, the local-use NAT64 prefix, which a site translates to any IPv4 address, private ones
    ///   included, in whatever layout its prefix length gives;
    /// - `100::/64`, the discard-only prefix;
    /// - `2001::/23`, the IETF protocol assignments, Teredo (`2001::/32`) and benchmarking (`2001:2::/48`) among them;
    /// - `5f00::/16`, segment routing identifiers.
    ///
    /// An IPv6 address that embeds an IPv4 one in a known layout passes only when the embedded address does: an
    /// IPv4-mapped (`::ffff:0:0/96`) or IPv4-translated (`::ffff:0:0:0/96`) address, a well-known NAT64 address
    /// (`64:ff9b::/96`) and a 6to4 address (`2002::/16`, the IPv4 address in its second to fifth bytes). A peer
    /// reachable only over a LAN then cannot connect; a server that serves such peers keeps the default filter or
    /// writes its own.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8215.html RFC 8215: Local-Use IPv4/IPv6 Translation Prefix
    /// @spec https://www.rfc-editor.org/rfc/rfc6052.html RFC 6052: IPv6 Addressing of IPv4/IPv6 Translators
    /// @spec https://www.rfc-editor.org/rfc/rfc3056.html RFC 3056: Connection of IPv6 Domains via IPv4 Clouds
    /// @spec https://www.rfc-editor.org/rfc/rfc6666.html RFC 6666: A Discard Prefix for IPv6
    /// @spec https://www.rfc-editor.org/rfc/rfc4291.html RFC 4291: IP Version 6 Addressing Architecture
    /// @spec https://www.rfc-editor.org/rfc/rfc9637.html RFC 9637: Expanding the IPv6 Documentation Space
    public static Predicate<InetSocketAddress> publicOnly() {
        return PUBLIC_ONLY;
    }

    /// {@return whether `address` is a globally routable unicast address}
    private static boolean isPublic(InetAddress address) {
        if (address == null || address.isAnyLocalAddress() || address.isLoopbackAddress()
                || address.isLinkLocalAddress() || address.isSiteLocalAddress() || address.isMulticastAddress()) {
            return false;
        }
        var bytes = address.getAddress();
        if (address instanceof Inet4Address) {
            return isPublicIpv4(bytes, 0);
        }
        if (address instanceof Inet6Address) {
            return isPublicIpv6(bytes);
        }
        return false;
    }

    /// {@return whether the IPv6 address `bytes` is globally routable unicast}; the JDK's predicates already refused
    /// the unspecified, loopback, link-local, site-local and multicast addresses
    private static boolean isPublicIpv6(byte[] bytes) {
        var first = bytes[0] & 0xFF;
        var second = bytes[1] & 0xFF;
        var third = bytes[2] & 0xFF;
        var fourth = bytes[3] & 0xFF;
        if (first == 0x00 && second == 0x00) {
            if (allZero(bytes, 2, 10)) {
                // ::/96, IPv4-compatible
                return false;
            }
            if (allZero(bytes, 2, 6) && (bytes[8] & 0xFF) == 0xFF && (bytes[9] & 0xFF) == 0xFF
                    && bytes[10] == 0 && bytes[11] == 0) {
                // ::ffff:0:0:0/96, IPv4-translated
                return isPublicIpv4(bytes, 12);
            }
            // the rest of ::/16 is unassigned, ::ffff:0:0/96 the JDK turns into an Inet4Address
            return false;
        }
        if (first == 0x00 && second == 0x64 && third == 0xFF && fourth == 0x9B) {
            if (allZero(bytes, 4, 8)) {
                // 64:ff9b::/96, the well-known NAT64 prefix
                return isPublicIpv4(bytes, 12);
            }
            // 64:ff9b:1::/48 is local use; the rest of 64:ff9b::/32 is unassigned
            return false;
        }
        if (first == 0x01 && second == 0x00 && allZero(bytes, 2, 6)) {
            // 100::/64, discard only
            return false;
        }
        if (first == 0x20 && second == 0x01) {
            if (third < 0x02) {
                // 2001::/23, IETF protocol assignments: Teredo, benchmarking, ORCHID
                return false;
            }
            if (third == 0x0D && fourth == 0xB8) {
                // 2001:db8::/32, documentation
                return false;
            }
            return true;
        }
        if (first == 0x20 && second == 0x02) {
            // 2002::/16, 6to4 of the IPv4 address that follows
            return isPublicIpv4(bytes, 2);
        }
        if (first == 0x3F && second == 0xFF && (third & 0xF0) == 0x00) {
            // 3fff::/20, documentation
            return false;
        }
        if (first == 0x5F && second == 0x00) {
            // 5f00::/16, segment routing
            return false;
        }
        // fc00::/7, unique local
        return (first & 0xFE) != 0xFC;
    }

    /// {@return whether the IPv4 address at `offset` of `bytes` is globally routable unicast}
    private static boolean isPublicIpv4(byte[] bytes, int offset) {
        var a = bytes[offset] & 0xFF;
        var b = bytes[offset + 1] & 0xFF;
        var c = bytes[offset + 2] & 0xFF;
        return !(a == 0 || a == 10 || a == 127 || a >= 224
                || a == 100 && b >= 64 && b < 128
                || a == 169 && b == 254
                || a == 172 && b >= 16 && b < 32
                || a == 192 && b == 168
                || a == 192 && b == 0 && (c == 0 || c == 2)
                || a == 198 && (b == 18 || b == 19)
                || a == 198 && b == 51 && c == 100
                || a == 203 && b == 0 && c == 113);
    }

    /// {@return whether `length` bytes of `bytes` from `offset` are all zero}
    private static boolean allZero(byte[] bytes, int offset, int length) {
        for (var index = offset; index < offset + length; index++) {
            if (bytes[index] != 0) {
                return false;
            }
        }
        return true;
    }
}
