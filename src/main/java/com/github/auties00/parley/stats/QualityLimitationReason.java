package com.github.auties00.parley.stats;

import java.util.Objects;
import java.util.Optional;

/// The reason an outbound video encoding is sent below its configured quality, the W3C
/// `RTCQualityLimitationReason`.
///
/// Parley does not encode, so it never sees CPU limitation; the reason is [#BANDWIDTH] while the congestion controller
/// allocates the encoding less than its bitrate cap and the encoding sends at least 80% of the target it was given,
/// measured over the last second or more, so the target is what holds it back; [#NONE] otherwise, also for an
/// encoding whose source writes far less than its target.
///
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
public enum QualityLimitationReason {
    /// `none`: the encoding is not limited.
    NONE("none"),
    /// `cpu`: the encoder is limited by the CPU.
    CPU("cpu"),
    /// `bandwidth`: the encoding is limited by the bandwidth estimate.
    BANDWIDTH("bandwidth"),
    /// `other`: any other limitation.
    OTHER("other");

    /// The W3C enumeration value.
    private final String value;

    QualityLimitationReason(String value) {
        this.value = value;
    }

    /// {@return the W3C enumeration value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C enumeration value, as JavaScript writes it
    public static Optional<QualityLimitationReason> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value().equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
