package com.github.auties00.parley.ice;

import java.util.Objects;
import java.util.Optional;

/// The state of a candidate pair in the checklist.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
public enum IceCandidatePairState {
    /// The pair waits for a pair with the same foundation to succeed before it is checked.
    FROZEN("frozen"),

    /// The pair will be checked when its turn comes.
    WAITING("waiting"),

    /// A check of the pair is outstanding.
    IN_PROGRESS("in-progress"),

    /// A check of the pair produced a valid pair.
    SUCCEEDED("succeeded"),

    /// A check of the pair failed or timed out, or consent on it expired.
    FAILED("failed");

    /// The W3C enumeration value.
    private final String value;

    IceCandidatePairState(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCStatsIceCandidatePairState` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCStatsIceCandidatePairState` value, as JavaScript writes it
    public static Optional<IceCandidatePairState> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
