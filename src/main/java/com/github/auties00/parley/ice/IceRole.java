package com.github.auties00.parley.ice;

import java.util.Objects;
import java.util.Optional;

/// The role of an ICE agent in a session: the controlling agent nominates the candidate pair, the controlled agent
/// follows.
///
/// The offerer starts as controlling and the answerer as controlled, unless one of them is a lite agent, which is
/// always controlled. When both claim the same role, the tie-breakers in their checks decide (RFC 8445 section
/// 7.3.1.1).
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
public enum IceRole {
    /// The agent that nominates the pair.
    CONTROLLING("controlling"),

    /// The agent that accepts the peer's nomination.
    CONTROLLED("controlled");

    /// The W3C enumeration value.
    private final String value;

    IceRole(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCIceRole` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCIceRole` value, as JavaScript writes it
    public static Optional<IceRole> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }

    /// {@return the other role}
    public IceRole opposite() {
        return this == CONTROLLING ? CONTROLLED : CONTROLLING;
    }
}
