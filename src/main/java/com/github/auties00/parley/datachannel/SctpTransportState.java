package com.github.auties00.parley.datachannel;

import java.util.Objects;
import java.util.Optional;

/// The state of an [SctpTransport], as the W3C `RTCSctpTransportState`.
///
/// @spec https://www.w3.org/TR/webrtc/#dom-rtcsctptransportstate WebRTC: Real-Time Communication in Browsers, RTCSctpTransportState
public enum SctpTransportState {
    /// The association is not established yet.
    CONNECTING("connecting"),
    /// The association is established; channels can open.
    CONNECTED("connected"),
    /// The association was shut down, aborted or never established; the transport is unusable.
    CLOSED("closed");

    /// The W3C enumeration value.
    private final String value;

    SctpTransportState(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCSctpTransportState` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCSctpTransportState` value, as JavaScript writes it
    public static Optional<SctpTransportState> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
