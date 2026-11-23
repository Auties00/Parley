package com.github.auties00.parley.dtls;

import java.util.Objects;
import java.util.Optional;

/// The lifecycle states of a [DtlsTransport], the values of the W3C `RTCDtlsTransportState`.
///
/// A transport moves from [#NEW] to [#CONNECTING] when its handshake starts, then to [#CONNECTED] or [#FAILED]; a
/// connected transport ends in [#CLOSED] when either side sends `close_notify`, or in [#FAILED] on a fatal alert.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
public enum DtlsState {
    /// The handshake has not started.
    NEW("new"),

    /// The handshake is running.
    CONNECTING("connecting"),

    /// The handshake completed and the association carries data.
    CONNECTED("connected"),

    /// The association was closed by either side with `close_notify`, or locally.
    CLOSED("closed"),

    /// The handshake failed or the association received a fatal alert.
    FAILED("failed");

    /// The W3C enumeration value.
    private final String value;

    DtlsState(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCDtlsTransportState` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCDtlsTransportState` value, as JavaScript writes it
    public static Optional<DtlsState> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
