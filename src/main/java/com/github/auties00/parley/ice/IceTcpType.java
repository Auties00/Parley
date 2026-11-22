package com.github.auties00.parley.ice;

import java.util.Locale;
import java.util.Optional;

/// The connection direction of a TCP candidate.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
public enum IceTcpType {
    /// The candidate opens connections and never accepts them; its port is `9`.
    ACTIVE,

    /// The candidate accepts connections and never opens them.
    PASSIVE,

    /// The candidate attempts simultaneous open; Parley parses it but forms no pairs with it.
    SO;

    /// {@return the `tcptype` token, such as `passive`, which is also the W3C `RTCIceTcpCandidateType` value}
    public String value() {
        return name().toLowerCase(Locale.ROOT);
    }

    /// {@return the type whose [#value()] is `value`, case-insensitively, or an empty optional when none is}
    ///
    /// @param value the token
    public static Optional<IceTcpType> ofValue(String value) {
        return switch (value.toLowerCase(Locale.ROOT)) {
            case "active" -> Optional.of(ACTIVE);
            case "passive" -> Optional.of(PASSIVE);
            case "so" -> Optional.of(SO);
            default -> Optional.empty();
        };
    }
}
