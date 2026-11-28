package com.github.auties00.parley.datachannel;

import java.util.Objects;
import java.util.Optional;

/// The ready state of a [DataChannel], as the W3C `RTCDataChannelState`.
///
/// @spec https://www.w3.org/TR/webrtc/#dom-rtcdatachannelstate WebRTC: Real-Time Communication in Browsers, RTCDataChannelState
public enum DataChannelState {
    /// The channel waits for its SCTP transport to connect; it cannot send yet.
    CONNECTING("connecting"),
    /// The channel can send and receive.
    OPEN("open"),
    /// The channel's outgoing stream is being reset; it no longer sends, and still delivers what it received.
    CLOSING("closing"),
    /// Both directions of the channel's stream were reset, or the transport closed.
    CLOSED("closed");

    /// The W3C enumeration value.
    private final String value;

    DataChannelState(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCDataChannelState` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCDataChannelState` value, as JavaScript writes it
    public static Optional<DataChannelState> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
