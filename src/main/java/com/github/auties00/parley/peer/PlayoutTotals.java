package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.AudioPlayoutStatistics;
import com.github.auties00.parley.jitter.VideoAssemblerStatistics;

/// Sums the statistics of the jitter buffers one receive stream used, so the statistics of the stream count every
/// packet, frame and sample since it started, whichever codec's buffer handled it.
///
/// webrtc-stats requires the cumulative counters of an `inbound-rtp` and a `media-playout` object to never decrease
/// for the object's lifetime; a peer that switches codec on the same SSRC moves the stream to another buffer whose
/// own counters start at zero, so the stream reports the sum of every buffer, live or closed, and takes only its
/// gauges (levels, frame size, rates, targets, playout times) from the buffer that plays now.
///
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
final class PlayoutTotals {
    private PlayoutTotals() {
        throw new AssertionError("PlayoutTotals cannot be instantiated");
    }

    /// {@return the counters of `earlier` plus those of `later`, with the gauges of `later`}
    ///
    /// Each buffer counts samples at its own codec's sample rate, so both are first expressed at the higher of the
    /// two: a sample at a lower rate stands for several at the higher one, and the per-sample delay sums grow by the
    /// same factor. The sum is therefore at the highest rate any buffer of the stream used, which only grows, so no
    /// sample count goes down when a codec of a higher rate takes over.
    static AudioPlayoutStatistics add(AudioPlayoutStatistics unscaledEarlier, AudioPlayoutStatistics unscaledLater) {
        var rate = Math.max(unscaledEarlier.sampleRate(), unscaledLater.sampleRate());
        var earlier = scale(unscaledEarlier, rate);
        var later = scale(unscaledLater, rate);
        return new AudioPlayoutStatistics(earlier.packetsReceived() + later.packetsReceived(),
                earlier.packetsLate() + later.packetsLate(),
                earlier.packetsDiscarded() + later.packetsDiscarded(), later.jitter(),
                earlier.jitterBufferDelay().plus(later.jitterBufferDelay()),
                earlier.jitterBufferTargetDelay().plus(later.jitterBufferTargetDelay()),
                earlier.jitterBufferMinimumDelay().plus(later.jitterBufferMinimumDelay()),
                earlier.jitterBufferEmittedCount() + later.jitterBufferEmittedCount(),
                earlier.totalSamplesReceived() + later.totalSamplesReceived(),
                earlier.totalPlayoutDelay().plus(later.totalPlayoutDelay()),
                earlier.concealedSamples() + later.concealedSamples(),
                earlier.silentConcealedSamples() + later.silentConcealedSamples(),
                earlier.concealmentEvents() + later.concealmentEvents(),
                earlier.insertedSamplesForDeceleration() + later.insertedSamplesForDeceleration(),
                earlier.removedSamplesForAcceleration() + later.removedSamplesForAcceleration(),
                later.targetDelay(), rate, later.estimatedPlayoutTimestamp(), later.audioLevel(),
                earlier.totalAudioEnergy() + later.totalAudioEnergy(), later.synchronizationDelay());
    }

    /// {@return the counters of `earlier` plus those of `later`, with the gauges of `later`}
    static VideoAssemblerStatistics add(VideoAssemblerStatistics earlier, VideoAssemblerStatistics later) {
        return new VideoAssemblerStatistics(earlier.packetsReceived() + later.packetsReceived(),
                earlier.packetsDiscarded() + later.packetsDiscarded(),
                earlier.packetsRecovered() + later.packetsRecovered(),
                earlier.packetsLost() + later.packetsLost(), earlier.nackCount() + later.nackCount(),
                earlier.keyFrameRequests() + later.keyFrameRequests(),
                earlier.framesReceived() + later.framesReceived(),
                earlier.framesDropped() + later.framesDropped(),
                earlier.keyFramesReleased() + later.keyFramesReleased(),
                earlier.jitterBufferDelay().plus(later.jitterBufferDelay()),
                earlier.jitterBufferTargetDelay().plus(later.jitterBufferTargetDelay()),
                earlier.jitterBufferMinimumDelay().plus(later.jitterBufferMinimumDelay()),
                earlier.jitterBufferEmittedCount() + later.jitterBufferEmittedCount(),
                earlier.freezeCount() + later.freezeCount(),
                earlier.totalFreezesDuration().plus(later.totalFreezesDuration()), later.frameWidth(),
                later.frameHeight(), later.framesPerSecond(), later.estimatedPlayoutTimestamp(),
                later.synchronizationDelay(),
                earlier.framesAssembledFromMultiplePackets() + later.framesAssembledFromMultiplePackets(),
                earlier.totalAssemblyTime().plus(later.totalAssemblyTime()),
                earlier.totalInterFrameDelay().plus(later.totalInterFrameDelay()),
                earlier.totalSquaredInterFrameDelay() + later.totalSquaredInterFrameDelay(),
                earlier.pauseCount() + later.pauseCount(),
                earlier.totalPausesDuration().plus(later.totalPausesDuration()));
    }

    /// {@return `statistics` with its sample counts and per-sample delay sums expressed at `rate`, itself when it is
    /// already at that rate}
    ///
    /// @param rate the sample rate, in hertz, at least the one of `statistics`
    static AudioPlayoutStatistics scale(AudioPlayoutStatistics statistics, int rate) {
        var from = statistics.sampleRate();
        if (from == rate || from <= 0) {
            return statistics;
        }
        return new AudioPlayoutStatistics(statistics.packetsReceived(), statistics.packetsLate(),
                statistics.packetsDiscarded(), statistics.jitter(),
                statistics.jitterBufferDelay().multipliedBy(rate).dividedBy(from),
                statistics.jitterBufferTargetDelay().multipliedBy(rate).dividedBy(from),
                statistics.jitterBufferMinimumDelay().multipliedBy(rate).dividedBy(from),
                samples(statistics.jitterBufferEmittedCount(), from, rate),
                samples(statistics.totalSamplesReceived(), from, rate),
                statistics.totalPlayoutDelay().multipliedBy(rate).dividedBy(from),
                samples(statistics.concealedSamples(), from, rate),
                samples(statistics.silentConcealedSamples(), from, rate), statistics.concealmentEvents(),
                samples(statistics.insertedSamplesForDeceleration(), from, rate),
                samples(statistics.removedSamplesForAcceleration(), from, rate), statistics.targetDelay(), rate,
                statistics.estimatedPlayoutTimestamp(), statistics.audioLevel(), statistics.totalAudioEnergy(),
                statistics.synchronizationDelay());
    }

    /// {@return `count` samples at `from` hertz as samples at `rate` hertz}
    private static long samples(long count, int from, int rate) {
        return count / from * rate + count % from * rate / from;
    }
}
