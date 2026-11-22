package com.github.auties00.parley.ice;

import java.util.Objects;
import java.util.Optional;

/// Which local candidates an ICE agent uses, as the W3C `RTCIceTransportPolicy`.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
public enum IceTransportPolicy {
    /// Every candidate: host, server-reflexive and relayed.
    ALL("all"),

    /// Relayed candidates only, so the peer never learns a local or reflexive address; remote `.local` candidates
    /// are ignored.
    RELAY("relay");

    /// The W3C enumeration value.
    private final String value;

    IceTransportPolicy(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCIceTransportPolicy` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCIceTransportPolicy` value, as JavaScript writes it
    public static Optional<IceTransportPolicy> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
