package com.github.auties00.parley.peer;

import java.util.Objects;
import java.util.Optional;

/// What an encoder should give up first when it cannot keep both the frame rate and the resolution of a video
/// encoding, the W3C `RTCDegradationPreference`.
///
/// Parley does not encode: the preference is a hint that [LocalTrackEvent.EncodingChanged] passes to the
/// application's encoder.
///
/// @spec https://www.w3.org/TR/webrtc-extensions/ WebRTC Extensions
public enum DegradationPreference {
    /// Keep the frame rate and lower the resolution, `maintain-framerate`; suits motion such as games or sport.
    MAINTAIN_FRAMERATE("maintain-framerate"),
    /// Keep the resolution and lower the frame rate, `maintain-resolution`; suits screen content and text.
    MAINTAIN_RESOLUTION("maintain-resolution"),
    /// Lower both in a balanced way, `balanced`.
    BALANCED("balanced"),
    /// Keep both and let the quality drop instead, `maintain-framerate-and-resolution`.
    MAINTAIN_FRAMERATE_AND_RESOLUTION("maintain-framerate-and-resolution");

    /// The W3C enumeration value.
    private final String value;

    DegradationPreference(String value) {
        this.value = value;
    }

    /// {@return the W3C `RTCDegradationPreference` value, as JavaScript writes it}
    public String value() {
        return value;
    }

    /// {@return the constant whose [#value()] is `value`, or an empty optional when none is}
    ///
    /// @param value the W3C `RTCDegradationPreference` value, as JavaScript writes it
    public static Optional<DegradationPreference> ofValue(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        for (var constant : values()) {
            if (constant.value.equals(value)) {
                return Optional.of(constant);
            }
        }
        return Optional.empty();
    }
}
