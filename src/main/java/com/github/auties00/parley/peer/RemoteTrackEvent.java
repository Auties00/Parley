package com.github.auties00.parley.peer;

import java.time.Duration;
import java.util.Objects;

/// An event of a [RemoteTrack]: the W3C `MediaStreamTrack` `mute`, `unmute` and `ended` events of a track a
/// receiver delivers to, and the DTMF tones the peer sends as RFC 4733 telephone events.
///
/// @spec https://www.w3.org/TR/mediacapture-streams/ Media Capture and Streams
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
public sealed interface RemoteTrackEvent {
    /// The track stopped receiving media: the peer sent an RTCP BYE for its sources, or a negotiation stopped the
    /// peer's sending direction.
    record Muted() implements RemoteTrackEvent {
    }

    /// The track receives media again: an RTP packet arrived while it was muted. A new track starts muted, so the
    /// first packet raises this event.
    record Unmuted() implements RemoteTrackEvent {
    }

    /// The track ended, because its transceiver stopped or the connection closed; no event follows.
    record Ended() implements RemoteTrackEvent {
    }

    /// The peer sent a DTMF tone as an RFC 4733 telephone event on the track's audio stream, raised once per tone
    /// when its end arrives (or when the next tone starts, if every end packet was lost), on an audio track in
    /// [RemoteTrackMode#JITTER_BUFFERED] mode. A track in [RemoteTrackMode#RAW_PACKETS] mode delivers the event
    /// packets themselves.
    ///
    /// @param tone     the tone: `0` to `9`, `*`, `#` or `A` to `D`
    /// @param duration how long the tone lasted, by the event's clock
    /// @param volume   the power level of the tone in `-dBm0`, `0` (loudest) to `63`
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
    record ToneReceived(char tone, Duration duration, int volume) implements RemoteTrackEvent {
        /// Validates the tone, duration and volume.
        ///
        /// @throws IllegalArgumentException if `tone` is no DTMF tone, `duration` is negative, or `volume` is outside
        ///                                  `0..63`
        public ToneReceived {
            Objects.requireNonNull(duration, "duration cannot be null");
            if ("0123456789*#ABCD".indexOf(tone) < 0) {
                throw new IllegalArgumentException("not a DTMF tone: " + tone);
            }
            if (duration.isNegative()) {
                throw new IllegalArgumentException("duration cannot be negative");
            }
            if (volume < 0 || volume > 63) {
                throw new IllegalArgumentException("volume must be in 0..63: " + volume);
            }
        }
    }
}
