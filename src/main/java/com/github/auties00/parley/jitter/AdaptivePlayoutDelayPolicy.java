package com.github.auties00.parley.jitter;

/// The default [PlayoutDelayPolicy], [PlayoutDelayPolicy#adaptive()]: the target covers the 95th percentile of the
/// recent packet delays or twice the RFC 3550 interarrival jitter, whichever is larger, and the delay is kept between
/// the target and two frames above it, adapted at most once per [#ADAPTATION_SPACING] frames.
///
/// Not thread-safe: the buffer that owns it calls it under its lock.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.8 RFC 3550 appendix A.8: Estimating the Interarrival Jitter
final class AdaptivePlayoutDelayPolicy implements PlayoutDelayPolicy {
    /// The factory, shared by every configuration that keeps the default.
    static final Factory FACTORY = AdaptivePlayoutDelayPolicy::new;

    /// The number of recent packet delays the percentile is taken over: about two seconds of 20 ms frames.
    static final int HISTORY = 100;

    /// The percentile of the packet delays the target covers.
    private static final double PERCENTILE = 0.95;

    /// The frames between two delay adaptations while audio plays.
    static final int ADAPTATION_SPACING = 10;

    /// The frames above the target the delay may reach before a frame is skipped.
    private static final int EXCESS_FRAMES = 2;

    /// The RTP clock rate the jitter is measured in, as RFC 3550 counts it.
    private final int clockRate;

    /// The recent transit times in nanoseconds, a ring of the last [#HISTORY] starting at [#head].
    private final long[] transits = new long[HISTORY];

    /// The index of the oldest transit time in [#transits].
    private int head;

    /// The number of transit times in [#transits].
    private int count;

    /// The scratch array the percentile is selected in, so taking it allocates nothing.
    private final long[] scratch = new long[HISTORY];

    /// The RFC 3550 jitter estimate, in timestamp units.
    private double jitter;

    /// The previous transit time in nanoseconds, valid once [#hasPrevious] is set.
    private long previousTransit;

    /// Whether a packet set [#previousTransit].
    private boolean hasPrevious;

    /// Creates the policy of one buffer.
    ///
    /// @param clockRate the stream's RTP clock rate in hertz, positive
    AdaptivePlayoutDelayPolicy(int clockRate) {
        this.clockRate = clockRate;
    }

    @Override
    public void onPacket(long transitNanos, long arrivalNanos, boolean marker) {
        if (count < HISTORY) {
            transits[(head + count) % HISTORY] = transitNanos;
            count++;
        } else {
            transits[head] = transitNanos;
            head = (head + 1) % HISTORY;
        }
        if (hasPrevious) {
            var difference = Math.abs(transitNanos - previousTransit) * (double) clockRate / 1_000_000_000.0;
            jitter += (difference - jitter) / 16;
        }
        previousTransit = transitNanos;
        hasPrevious = true;
    }

    @Override
    public long targetDelayNanos() {
        return Math.max(percentileNanos(), toNanos((long) (2 * jitter)));
    }

    @Override
    public Decision decide(long bufferedNanos, long targetNanos, long frameNanos) {
        var excess = bufferedNanos - targetNanos;
        if (excess > EXCESS_FRAMES * frameNanos) {
            return Decision.ACCELERATE;
        }
        return excess < 0 ? Decision.DECELERATE : Decision.PLAY;
    }

    @Override
    public int adaptationSpacing() {
        return ADAPTATION_SPACING;
    }

    /// {@return the 95th percentile of the recent transit times above the fastest one}
    private long percentileNanos() {
        if (count < 2) {
            return 0;
        }
        var minimum = Long.MAX_VALUE;
        for (var i = 0; i < count; i++) {
            var transit = transits[i];
            scratch[i] = transit;
            minimum = Math.min(minimum, transit);
        }
        var index = (int) Math.ceil(PERCENTILE * count) - 1;
        return select(scratch, count, Math.max(0, Math.min(index, count - 1))) - minimum;
    }

    /// {@return the `k`-th smallest of `values[0, count)`, which it reorders: a quickselect, linear on average,
    /// rather than a full sort}
    static long select(long[] values, int count, int k) {
        var low = 0;
        var high = count - 1;
        while (low < high) {
            var pivot = values[(low + high) >>> 1];
            var i = low;
            var j = high;
            while (i <= j) {
                while (values[i] < pivot) {
                    i++;
                }
                while (values[j] > pivot) {
                    j--;
                }
                if (i <= j) {
                    var swap = values[i];
                    values[i] = values[j];
                    values[j] = swap;
                    i++;
                    j--;
                }
            }
            if (k <= j) {
                high = j;
            } else if (k >= i) {
                low = i;
            } else {
                return values[k];
            }
        }
        return values[k];
    }

    /// {@return a span in timestamp units as nanoseconds, without overflowing for large spans}
    private long toNanos(long units) {
        return units / clockRate * 1_000_000_000L + units % clockRate * 1_000_000_000L / clockRate;
    }

    @Override
    public String toString() {
        return "PlayoutDelayPolicy.adaptive()";
    }
}
