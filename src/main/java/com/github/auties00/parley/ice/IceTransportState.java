package com.github.auties00.parley.ice;

import java.util.Objects;
import java.util.Optional;

/// The connectivity state of an ICE transport, with the meanings of the W3C `RTCIceTransportState`.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc8863.html RFC 8863: Interactive Connectivity Establishment Patiently Awaiting Connectivity (ICE PAC)
public enum IceTransportState {
    /// Gathering or waiting for remote candidates; no check has run.
    NEW("new"),

    /// Checks are running and no pair is usable yet.
    CHECKING("checking"),

    /// A pair is selected and media can flow; checks may still run.
    CONNECTED("connected"),

    /// A pair is nominated, local gathering is complete, the peer signalled the end of its candidates, and no check
    /// is left to run.
    COMPLETED("completed"),

    /// The selected pair stopped answering consent checks for a few seconds; it may recover.
    DISCONNECTED("disconnected"),

    /// Every pair failed, or consent on the selected pair expired with no other pair to fall back to, after the
    /// patiently-awaiting-connectivity timer of RFC 8863 ran out. The state is terminal until an ICE restart, the
    /// only way to recover.
    FAILED("failed"),

    /// The transport is closed.
    CLOSED("closed");

    /// The W3C enumeration value.
    private final String value;

    IceTransportState(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCIceTransportState` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCIceTransportState` value, as JavaScript writes it
    public static Optional<IceTransportState> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
