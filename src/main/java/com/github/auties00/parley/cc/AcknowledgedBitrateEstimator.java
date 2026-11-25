package com.github.auties00.parley.cc;

import java.util.OptionalLong;

/// Estimates the throughput the receiver acknowledged, from the sizes and arrival times of the packets transport
/// feedback reports as received.
///
/// Bytes are summed over a window ([#INITIAL_WINDOW_NANOS] for the first sample, [#WINDOW_NANOS] afterwards), and the
/// estimate is the rate of the most recent windows that together span [#RATE_WINDOW_NANOS] of arrivals, the receive
/// rate over the last half second of arrivals the draft bases a decrease on: a sustained change moves it fully within
/// about half a second, while a single window's outlier moves it by a fraction.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
final class AcknowledgedBitrateEstimator {
    /// The window of the first sample.
    static final long INITIAL_WINDOW_NANOS = 500_000_000L;

    /// The window of later samples.
    static final long WINDOW_NANOS = 150_000_000L;

    /// How far before the window start an arrival may lie and still count as a reordered one; an older arrival means
    /// the receiver's clock stepped back, and restarts the window so it cannot stall until the clock catches up.
    static final long MAX_REORDER_NANOS = 2_000_000_000L;

    /// The span of arrivals the estimate covers.
    static final long RATE_WINDOW_NANOS = 500_000_000L;

    /// The number of completed windows kept; each lasts at least [#WINDOW_NANOS], so these always cover
    /// [#RATE_WINDOW_NANOS].
    private static final int WINDOWS = 8;

    /// The bytes of the completed windows, a ring indexed from [#newestWindow] backwards.
    private final long[] windowBytesRing;

    /// The durations of the completed windows, parallel to [#windowBytesRing].
    private final long[] windowNanosRing;

    /// The slot of the newest completed window.
    private int newestWindow;

    /// The number of completed windows the estimate covers.
    private int windowCount;

    private long windowStartNanos;
    private boolean windowStarted;
    private long windowBytes;
    private long lastArrivalNanos;
    private long estimateBps;
    private boolean estimated;

    /// Creates an estimator with no estimate.
    AcknowledgedBitrateEstimator() {
        this.windowBytesRing = new long[WINDOWS];
        this.windowNanosRing = new long[WINDOWS];
    }

    /// Feeds one acknowledged packet.
    ///
    /// A packet that arrived before the window under construction started, as when the reverse path reorders feedback
    /// messages, is counted into that window: every acknowledged byte is counted once and the windows tile the
    /// arrival timeline, so the estimate converges on the acknowledged throughput whatever order feedback arrives in.
    /// An arrival more than [#MAX_REORDER_NANOS] before the window start restarts the window, and so does one more
    /// than [#RATE_WINDOW_NANOS] after the latest arrival, since a window spanning a pause in sending would read as a
    /// collapse of the link.
    ///
    /// @param arrivalNanos the arrival time on the receiver's clock
    /// @param sizeBytes    the packet size
    void onPacket(long arrivalNanos, int sizeBytes) {
        if (!windowStarted || arrivalNanos < windowStartNanos - MAX_REORDER_NANOS
                || arrivalNanos - lastArrivalNanos > RATE_WINDOW_NANOS) {
            windowStarted = true;
            windowStartNanos = arrivalNanos;
            windowBytes = 0;
            lastArrivalNanos = arrivalNanos;
        }
        lastArrivalNanos = Math.max(lastArrivalNanos, arrivalNanos);
        var window = estimated ? WINDOW_NANOS : INITIAL_WINDOW_NANOS;
        var elapsed = arrivalNanos - windowStartNanos;
        if (elapsed > window) {
            update(windowBytes, elapsed);
            windowStartNanos = arrivalNanos;
            windowBytes = 0;
        }
        windowBytes += sizeBytes;
    }

    /// {@return the estimated acknowledged throughput, in bits per second, if enough data was acknowledged}
    OptionalLong estimate() {
        return estimated ? OptionalLong.of(estimateBps) : OptionalLong.empty();
    }

    /// Forgets the window under construction, as when the sender leaves application-limited mode and the old
    /// window would understate the link.
    void resetWindow() {
        windowStarted = false;
    }

    /// Adds a completed window and recomputes the estimate over the newest windows spanning [#RATE_WINDOW_NANOS].
    private void update(long bytes, long nanos) {
        newestWindow = (newestWindow + 1) % WINDOWS;
        windowBytesRing[newestWindow] = bytes;
        windowNanosRing[newestWindow] = nanos;
        var count = Math.min(windowCount + 1, WINDOWS);
        var totalBytes = 0L;
        var totalNanos = 0L;
        var covered = 0;
        while (covered < count && totalNanos < RATE_WINDOW_NANOS) {
            var slot = Math.floorMod(newestWindow - covered, WINDOWS);
            totalBytes += windowBytesRing[slot];
            totalNanos += windowNanosRing[slot];
            covered++;
        }
        windowCount = covered;
        estimateBps = (long) (totalBytes * 8e9 / totalNanos);
        estimated = true;
    }
}
