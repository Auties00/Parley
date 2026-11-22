package com.github.auties00.parley.turn;

import java.util.Objects;

/// An ICMP error a TURN server received for a datagram it relayed to a peer, which it reports in a Data indication's
/// `ICMP` attribute instead of data.
///
/// @param peer      the peer the refused datagram was sent to
/// @param icmpType  the ICMP (IPv4) or ICMPv6 type, such as `3` Destination Unreachable or `1` for ICMPv6
/// @param icmpCode  the ICMP code, such as `3` Port Unreachable or `4` Fragmentation Needed
/// @param errorData the 32-bit error data: the next-hop MTU of an IPv4 "fragmentation needed" (type 3, code 4) or an
///                  ICMPv6 "packet too big" (type 2), zero otherwise
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
public record TurnIcmpError(java.net.InetSocketAddress peer, int icmpType, int icmpCode, long errorData) {
    /// Creates an error.
    ///
    /// @param peer      the peer
    /// @param icmpType  the ICMP type, `0..127`
    /// @param icmpCode  the ICMP code, `0..511`
    /// @param errorData the error data, `0..2^32-1`
    /// @throws IllegalArgumentException if a field is out of range
    public TurnIcmpError {
        Objects.requireNonNull(peer, "peer cannot be null");
        if (icmpType < 0 || icmpType > 0x7F || icmpCode < 0 || icmpCode > 0x1FF || errorData < 0 || errorData > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("ICMP fields out of range");
        }
    }
}
