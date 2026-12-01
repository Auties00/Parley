package com.github.auties00.parley.stats;

import com.github.auties00.parley.media.MediaKind;

import java.time.Instant;
import java.util.Objects;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;

/// A track attached to a sender, `media-source` (the W3C `RTCAudioSourceStats` and `RTCVideoSourceStats` in one record).
///
/// @param id              the identifier of this object
/// @param timestamp       when the object was measured
/// @param trackIdentifier the id of the local track
/// @param kind            the media kind
/// @param audioLevel           the linear audio level of the last audio frame whose metadata states one (`1` is
///                             0 dBov, `0.1` is -20 dBov), or an empty optional for video or before such a frame
/// @param totalAudioEnergy     the sum over the audio frames with a level of the squared level times the frame's
///                             duration, or an empty optional for video or before such a frame; the difference
///                             between two readings divided by the difference in [#totalSamplesDuration()] is the
///                             mean square level of that interval
/// @param totalSamplesDuration the duration of the audio written, in seconds, or an empty optional for video
/// @param width                the width of the last video frame whose metadata states its size, in pixels; of a
///                             picture written once per simulcast layer, the width of its largest layer
/// @param height               the height of that frame, in pixels
/// @param frames               the video frames the application wrote to the track, a picture written once per
///                             simulcast layer (consecutive writes with one RTP timestamp) counting once, or an
///                             empty optional for audio, which the W3C `RTCAudioSourceStats` gives no frame count,
///                             and for a track that forwards packets rather than frames
/// @param framesPerSecond      the video frames written in the last second, counted as `frames` counts them, or an
///                             empty optional for audio, for a track that forwards packets and in the first second
///                             after the attachment
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
public record MediaSourceStats(String id, Instant timestamp, String trackIdentifier, MediaKind kind,
                               OptionalDouble audioLevel, OptionalDouble totalAudioEnergy,
                               OptionalDouble totalSamplesDuration, OptionalInt width, OptionalInt height,
                               OptionalLong frames, OptionalDouble framesPerSecond) implements RtcStats {
    /// Creates the statistics object.
    public MediaSourceStats {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(timestamp, "timestamp cannot be null");
        Objects.requireNonNull(trackIdentifier, "trackIdentifier cannot be null");
        Objects.requireNonNull(kind, "kind cannot be null");
        Objects.requireNonNull(audioLevel, "audioLevel cannot be null");
        Objects.requireNonNull(totalAudioEnergy, "totalAudioEnergy cannot be null");
        Objects.requireNonNull(totalSamplesDuration, "totalSamplesDuration cannot be null");
        Objects.requireNonNull(width, "width cannot be null");
        Objects.requireNonNull(height, "height cannot be null");
        Objects.requireNonNull(frames, "frames cannot be null");
        Objects.requireNonNull(framesPerSecond, "framesPerSecond cannot be null");
    }

    /// {@return `MEDIA_SOURCE`}
    @Override
    public RtcStatsType type() {
        return RtcStatsType.MEDIA_SOURCE;
    }
}
