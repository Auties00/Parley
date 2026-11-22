package com.github.auties00.parley.ice;

import java.util.Objects;
import java.util.Optional;

/// The local candidate gathering state of an ICE agent, with the meanings of the W3C `RTCIceGathererState`.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
public enum IceGatheringState {
    /// Gathering has not started.
    NEW("new"),

    /// Candidates are being gathered.
    GATHERING("gathering"),

    /// Every candidate has been gathered; this is the end-of-candidates indication of trickle ICE.
    COMPLETE("complete");

    /// The W3C enumeration value.
    private final String value;

    IceGatheringState(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCIceGathererState` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCIceGathererState` value, as JavaScript writes it
    public static Optional<IceGatheringState> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
