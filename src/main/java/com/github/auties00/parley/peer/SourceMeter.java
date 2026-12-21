package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.AudioFrameMetadata;
import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.CustomFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.GenericFrameMetadata;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.rtp.extension.AudioLevel;

import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;

/// Measures what a [LocalTrack]'s application writes, for the W3C `media-source` statistics: the audio level and
/// energy of audio frames, and the picture size and frame rate of video frames.
///
/// Audio frames carry their level in their metadata (`audioLevelDbov`, the level in -dBov); a frame's duration is
/// the RTP timestamp step to the next frame in the negotiated clock rate, or, before a codec is negotiated, the time
/// to the next write. A step of a second or more, too large to be one frame (a long pause, a jump of the timestamps), gives the frame the
/// duration of the last plausible step instead, and the newest frame, whose next one is not written yet, counts with
/// that duration too, so every frame counts once with its level paired to its own duration. The newest frame's
/// duration is a guess until the next frame arrives, and a shorter real step (speech resuming after a
/// discontinuous-transmission gap, a shorter packet time, jitter between writes) would make the reported totals
/// fall; the totals are cumulative, so a snapshot never reports less than an earlier one did, and the next ones
/// rise again once the frames written catch up. The frame rate counts the pictures written in the last second on the
/// connection's clock. A video frame with the RTP timestamp of the one before it is another simulcast layer of the
/// same picture: it counts no second frame, and the picture's size is that of its largest layer.
///
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
final class SourceMeter {
    /// The window of the frame rate, one second in nanoseconds.
    private static final long WINDOW_NANOS = 1_000_000_000L;
    /// The most write times kept for the frame rate; a source writing faster reports this many frames per second.
    private static final int MAX_WINDOW_FRAMES = 1024;

    /// A snapshot of the measurements.
    ///
    /// @param audioLevel           the linear level of the last audio frame that stated one, `0` to `1`
    /// @param totalAudioEnergy     the sum of the squared level times the duration of every audio frame with a level,
    ///                             in seconds, present once a frame stated a level
    /// @param totalSamplesDuration the duration of the audio written, in seconds, present for audio
    /// @param width                the width of the last video frame whose metadata carries its size
    /// @param height               the height of that frame
    /// @param framesPerSecond      the video frames written in the last second, present for video
    record Snapshot(OptionalDouble audioLevel, OptionalDouble totalAudioEnergy, OptionalDouble totalSamplesDuration,
                    OptionalInt width, OptionalInt height, OptionalDouble framesPerSecond) {
    }

    /// Guards every field.
    private final Object lock = new Object();
    /// The write times of the last second, a circular buffer of [#MAX_WINDOW_FRAMES] entries.
    private final long[] writes = new long[MAX_WINDOW_FRAMES];
    /// The index of the oldest write time in [#writes].
    private int head;
    /// The number of write times in [#writes].
    private int count;
    /// Whether a video frame was written.
    private boolean video;
    /// Whether an audio frame was written.
    private boolean audio;
    /// The linear level of the last audio frame that stated one, or `NaN`.
    private double audioLevel = Double.NaN;
    /// The sum of the squared levels times the durations of the audio frames before the newest one.
    private double totalAudioEnergy;
    /// The duration of the audio frames before the newest one, in seconds.
    private double totalSamplesDuration;
    /// The last plausible step between two audio frames, in seconds, the duration of a frame whose own step is not
    /// known; `0` before one.
    private double lastFrameDuration;
    /// The highest [Snapshot#totalAudioEnergy()] reported, the floor of the next one.
    private double reportedAudioEnergy;
    /// The highest [Snapshot#totalSamplesDuration()] reported, the floor of the next one.
    private double reportedSamplesDuration;
    /// The linear level of the newest audio frame, or `NaN` when it states none.
    private double newestLevel = Double.NaN;
    /// The RTP timestamp of the previous audio frame, or `-1`.
    private long previousTimestamp = -1;
    /// The write time of the previous audio frame.
    private long previousAudioNanos;
    /// The last video width, or `-1`.
    private int width = -1;
    /// The last video height, or `-1`.
    private int height = -1;
    /// The RTP timestamp of the last video frame, which the other simulcast layers of its picture share.
    private long pictureTimestamp;
    /// Whether a layer of the last picture stated its size, which only a larger layer of that picture replaces.
    private boolean pictureSized;

    /// Records a written frame.
    ///
    /// @param frame     the frame
    /// @param nowNanos  the write time on the connection's clock
    /// @param clockRate the RTP clock rate of the codec the frame is sent with, when one is negotiated
    /// @return whether the frame is a new frame of the source, which another simulcast layer of the picture written
    /// last is not
    boolean record(EncodedFrame frame, long nowNanos, OptionalInt clockRate) {
        synchronized (lock) {
            return switch (frame.metadata()) {
                case AudioFrameMetadata metadata -> {
                    recordAudio(frame.rtpTimestamp(), metadata, nowNanos, clockRate);
                    yield true;
                }
                case Vp8FrameMetadata metadata -> recordVideo(frame.rtpTimestamp(), metadata.resolution(), nowNanos);
                case Vp9FrameMetadata metadata -> recordVideo(frame.rtpTimestamp(), metadata.resolution(), nowNanos);
                case H264FrameMetadata metadata -> recordVideo(frame.rtpTimestamp(), metadata.resolution(), nowNanos);
                case H265FrameMetadata metadata -> recordVideo(frame.rtpTimestamp(), metadata.resolution(), nowNanos);
                case Av1FrameMetadata metadata -> recordVideo(frame.rtpTimestamp(), metadata.resolution(), nowNanos);
                case GenericFrameMetadata metadata ->
                        recordVideo(frame.rtpTimestamp(), metadata.resolution(), nowNanos);
                case CustomFrameMetadata metadata when metadata.kind() == MediaKind.AUDIO -> {
                    recordAudio(frame.rtpTimestamp(), AudioFrameMetadata.none(), nowNanos, clockRate);
                    yield true;
                }
                case CustomFrameMetadata metadata ->
                        recordVideo(frame.rtpTimestamp(), metadata.resolution(), nowNanos);
            };
        }
    }

    /// Records an audio frame; the caller holds the lock.
    private void recordAudio(long rtpTimestamp, AudioFrameMetadata metadata, long nowNanos, OptionalInt clockRate) {
        if (audio) {
            if (clockRate.isPresent() && clockRate.getAsInt() > 0) {
                var step = (rtpTimestamp - previousTimestamp) & 0xFFFF_FFFFL;
                if (step > 0 && step < clockRate.getAsInt()) {
                    lastFrameDuration = (double) step / clockRate.getAsInt();
                }
            } else {
                var elapsed = nowNanos - previousAudioNanos;
                if (elapsed > 0 && elapsed < WINDOW_NANOS) {
                    lastFrameDuration = elapsed / 1e9;
                }
            }
            totalSamplesDuration += lastFrameDuration;
            if (!Double.isNaN(newestLevel)) {
                totalAudioEnergy += newestLevel * newestLevel * lastFrameDuration;
            }
        }
        audio = true;
        previousTimestamp = rtpTimestamp & 0xFFFF_FFFFL;
        previousAudioNanos = nowNanos;
        newestLevel = Double.NaN;
        if (metadata.audioLevelDbov().isPresent()) {
            audioLevel = AudioLevel.linear(metadata.audioLevelDbov().getAsInt());
            newestLevel = audioLevel;
        }
    }

    /// Records a video frame and returns whether it starts a picture; the caller holds the lock.
    private boolean recordVideo(long rtpTimestamp, Optional<Resolution> resolution, long nowNanos) {
        var timestamp = rtpTimestamp & 0xFFFF_FFFFL;
        if (video && timestamp == pictureTimestamp) {
            if (resolution.isPresent() && (!pictureSized || (long) resolution.get().width()
                    * resolution.get().height() > (long) width * height)) {
                width = resolution.get().width();
                height = resolution.get().height();
                pictureSized = true;
            }
            return false;
        }
        video = true;
        pictureTimestamp = timestamp;
        pictureSized = resolution.isPresent();
        if (resolution.isPresent()) {
            width = resolution.get().width();
            height = resolution.get().height();
        }
        prune(nowNanos);
        if (count == MAX_WINDOW_FRAMES) {
            head = (head + 1) % MAX_WINDOW_FRAMES;
            count--;
        }
        writes[(head + count) % MAX_WINDOW_FRAMES] = nowNanos;
        count++;
        return true;
    }

    /// Drops the write times older than the window; the caller holds the lock.
    private void prune(long nowNanos) {
        while (count > 0 && nowNanos - writes[head] >= WINDOW_NANOS) {
            head = (head + 1) % MAX_WINDOW_FRAMES;
            count--;
        }
    }

    /// {@return the measurements at `nowNanos`, on the clock the writes were recorded with}
    Snapshot snapshot(long nowNanos) {
        synchronized (lock) {
            prune(nowNanos);
            var newestEnergy = Double.isNaN(newestLevel) ? 0 : newestLevel * newestLevel * lastFrameDuration;
            reportedAudioEnergy = Math.max(reportedAudioEnergy, totalAudioEnergy + newestEnergy);
            reportedSamplesDuration = Math.max(reportedSamplesDuration, totalSamplesDuration + lastFrameDuration);
            return new Snapshot(Double.isNaN(audioLevel) ? OptionalDouble.empty() : OptionalDouble.of(audioLevel),
                    Double.isNaN(audioLevel) ? OptionalDouble.empty() : OptionalDouble.of(reportedAudioEnergy),
                    audio ? OptionalDouble.of(reportedSamplesDuration) : OptionalDouble.empty(),
                    width < 0 ? OptionalInt.empty() : OptionalInt.of(width),
                    height < 0 ? OptionalInt.empty() : OptionalInt.of(height),
                    video ? OptionalDouble.of(count) : OptionalDouble.empty());
        }
    }
}
