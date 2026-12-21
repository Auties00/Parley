package com.github.auties00.parley.cc;

import java.time.Duration;
import java.util.Objects;

/// Groups packets sent in short bursts and computes the inter-group delay variation of the GCC arrival-time model:
/// the difference between the inter-arrival time and the inter-departure time of two consecutive groups.
///
/// A group spans packets sent within [Parameters#groupLength()] of its first packet. A packet that arrives within
/// [Parameters#burstDelta()] of the previous one with a negative propagation delta joins the current group even when it
/// was sent later, because a burst that left a queue together carries no delay information of its own.
///
/// The send and arrival times may be on two different clocks, the sender's and the receiver's, since only their
/// differences are compared: a send-side estimator feeds it the local send times and the arrival times feedback
/// reports, a receive-side one the departure times a packet carries (an absolute send time, or an RTP timestamp
/// converted to nanoseconds) and the local arrival times.
///
/// {@snippet lang = java :
/// var interArrival = new InterArrival();
/// var trendline = new TrendlineEstimator();
/// // for each packet, in arrival order
/// if (interArrival.onPacket(sendNanos, arrivalNanos, sizeBytes)) {
///     var usage = trendline.update(interArrival);
/// }
/// }
///
/// # Threading
///
/// An instance is not safe for use by several threads at once: the estimator that owns it serializes its calls, as
/// every building block of this package expects. A packet costs no allocation.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
public final class InterArrival {
    private final long groupLengthNanos;
    private final long burstDeltaNanos;
    private final long maxBurstDurationNanos;
    private final long arrivalJumpNanos;

    // The group being built, valid once hasCurrent is set
    private boolean hasCurrent;
    private long currentFirstSendNanos;
    private long currentLastSendNanos;
    private long currentFirstArrivalNanos;
    private long currentLastArrivalNanos;
    private long currentSizeBytes;

    // The last complete group, valid once hasPrevious is set
    private boolean hasPrevious;
    private long previousLastSendNanos;
    private long previousLastArrivalNanos;
    private long previousSizeBytes;

    // The deltas of the last two groups a packet completed
    private long sendDeltaNanos;
    private long arrivalDeltaNanos;
    private long sizeDeltaBytes;
    private long groupArrivalNanos;

    /// Creates an instance with no group and the thresholds of [Parameters#DEFAULT].
    public InterArrival() {
        this(Parameters.DEFAULT);
    }

    /// Creates an instance with no group and the given thresholds.
    ///
    /// @param parameters the thresholds
    public InterArrival(Parameters parameters) {
        Objects.requireNonNull(parameters, "parameters");
        this.groupLengthNanos = parameters.groupLength().toNanos();
        this.burstDeltaNanos = parameters.burstDelta().toNanos();
        this.maxBurstDurationNanos = parameters.maxBurstDuration().toNanos();
        this.arrivalJumpNanos = parameters.arrivalJump().toNanos();
    }

    /// Feeds one received packet, in arrival order.
    ///
    /// A packet sent before the first packet of the group being built (reordered across groups) is ignored.
    ///
    /// @param sendNanos    the departure time, on the sender's clock
    /// @param arrivalNanos the arrival time, on the receiver's clock
    /// @param sizeBytes    the packet size
    /// @return whether this packet completed a group that has a predecessor, in which case [#sendDeltaNanos()],
    ///         [#arrivalDeltaNanos()], [#sizeDeltaBytes()] and [#groupArrivalNanos()] now describe the two groups
    public boolean onPacket(long sendNanos, long arrivalNanos, int sizeBytes) {
        if (!hasCurrent) {
            startGroup(sendNanos, arrivalNanos, sizeBytes);
            return false;
        }
        if (sendNanos < currentFirstSendNanos) {
            return false;
        }
        if (!startsNewGroup(sendNanos, arrivalNanos)) {
            currentLastSendNanos = Math.max(currentLastSendNanos, sendNanos);
            currentLastArrivalNanos = Math.max(currentLastArrivalNanos, arrivalNanos);
            currentSizeBytes += sizeBytes;
            return false;
        }
        var completed = false;
        if (hasPrevious) {
            var sendDelta = currentLastSendNanos - previousLastSendNanos;
            var arrivalDelta = currentLastArrivalNanos - previousLastArrivalNanos;
            if (Math.abs(arrivalDelta - sendDelta) > arrivalJumpNanos || arrivalDelta < 0) {
                hasPrevious = false;
                startGroup(sendNanos, arrivalNanos, sizeBytes);
                return false;
            }
            sendDeltaNanos = sendDelta;
            arrivalDeltaNanos = arrivalDelta;
            sizeDeltaBytes = currentSizeBytes - previousSizeBytes;
            groupArrivalNanos = currentLastArrivalNanos;
            completed = true;
        }
        hasPrevious = true;
        previousLastSendNanos = currentLastSendNanos;
        previousLastArrivalNanos = currentLastArrivalNanos;
        previousSizeBytes = currentSizeBytes;
        startGroup(sendNanos, arrivalNanos, sizeBytes);
        return completed;
    }

    /// {@return the departure spacing of the last packets of the two groups the last completing packet compared, in
    /// nanoseconds; `0` before any}
    public long sendDeltaNanos() {
        return sendDeltaNanos;
    }

    /// {@return the arrival spacing of the last packets of the two groups the last completing packet compared, in
    /// nanoseconds; `0` before any}
    public long arrivalDeltaNanos() {
        return arrivalDeltaNanos;
    }

    /// {@return the size of the newer of the two groups the last completing packet compared minus the size of the
    /// older, in bytes; `0` before any}
    public long sizeDeltaBytes() {
        return sizeDeltaBytes;
    }

    /// {@return the arrival time of the last packet of the newer of the two groups the last completing packet
    /// compared; `0` before any}
    public long groupArrivalNanos() {
        return groupArrivalNanos;
    }

    /// {@return the delay variation of the two groups the last completing packet compared, arrival delta minus send
    /// delta, in nanoseconds: positive while a queue on the path grows}
    public long delayVariationNanos() {
        return arrivalDeltaNanos - sendDeltaNanos;
    }

    /// Forgets every group, as after a long gap in arrivals or a change of route; the deltas of the last comparison
    /// are kept until the next one.
    public void reset() {
        hasCurrent = false;
        hasPrevious = false;
    }

    private boolean startsNewGroup(long sendNanos, long arrivalNanos) {
        if (belongsToBurst(sendNanos, arrivalNanos)) {
            return false;
        }
        return sendNanos - currentFirstSendNanos > groupLengthNanos;
    }

    private boolean belongsToBurst(long sendNanos, long arrivalNanos) {
        var arrivalDelta = arrivalNanos - currentLastArrivalNanos;
        var sendDelta = sendNanos - currentLastSendNanos;
        if (sendDelta == 0) {
            return true;
        }
        var propagationDelta = arrivalDelta - sendDelta;
        return propagationDelta < 0
                && arrivalDelta <= burstDeltaNanos
                && arrivalNanos - currentFirstArrivalNanos < maxBurstDurationNanos;
    }

    private void startGroup(long sendNanos, long arrivalNanos, int sizeBytes) {
        hasCurrent = true;
        currentFirstSendNanos = sendNanos;
        currentLastSendNanos = sendNanos;
        currentFirstArrivalNanos = arrivalNanos;
        currentLastArrivalNanos = arrivalNanos;
        currentSizeBytes = sizeBytes;
    }

    /// The thresholds that group packets and break the history, which a path whose bursts or clocks
    /// behave unlike a browser's may tune: a satellite or cellular link that delivers in larger bursts widens the
    /// burst spacing and span, a sender that paces in longer bursts widens the group. Every duration is at most one
    /// day.
    ///
    /// The estimators Parley builds in, the controller of [CongestionController#gcc(CongestionConfig)], the
    /// [Pacer] and [RembGenerator], run [#DEFAULT], which [CongestionConfig] does not change; a tuned record takes
    /// effect in a [CustomCongestionController] that runs the block itself.
    ///
    /// @param groupLength      the send-time span of one group, positive; 5 ms by default, the burst time of
    ///                         draft-ietf-rmcat-gcc-02 section 5.2
    /// @param burstDelta       the arrival spacing under which a packet joins the current group as part of a burst,
    ///                         zero or positive; 5 ms by default
    /// @param maxBurstDuration the longest a burst lasts before a new group is forced, zero or positive; 100 ms by
    ///                         default
    /// @param arrivalJump      the arrival-minus-send jump after which the history is taken as broken (a clock jump or
    ///                         reordering) and reset, positive; 3 s by default
    public record Parameters(Duration groupLength, Duration burstDelta, Duration maxBurstDuration,
                             Duration arrivalJump) {
        /// The thresholds GCC uses: 5 ms groups and bursts, 100 ms bursts at most, a 3 s jump.
        public static final Parameters DEFAULT = new Parameters(Duration.ofMillis(5), Duration.ofMillis(5),
                Duration.ofMillis(100), Duration.ofSeconds(3));

        /// Validates the ranges.
        ///
        /// @throws IllegalArgumentException if a component is out of range
        public Parameters {
            GccParameters.positive(groupLength, "groupLength");
            GccParameters.notNegative(burstDelta, "burstDelta");
            GccParameters.notNegative(maxBurstDuration, "maxBurstDuration");
            GccParameters.positive(arrivalJump, "arrivalJump");
        }

        /// {@return a copy with another group span}
        ///
        /// @param groupLength the send-time span of one group, positive
        /// @throws IllegalArgumentException if `groupLength` is out of range
        public Parameters withGroupLength(Duration groupLength) {
            return new Parameters(groupLength, burstDelta, maxBurstDuration, arrivalJump);
        }

        /// {@return a copy with another burst arrival spacing}
        ///
        /// @param burstDelta the burst arrival spacing, zero or positive
        /// @throws IllegalArgumentException if `burstDelta` is out of range
        public Parameters withBurstDelta(Duration burstDelta) {
            return new Parameters(groupLength, burstDelta, maxBurstDuration, arrivalJump);
        }

        /// {@return a copy with another longest burst}
        ///
        /// @param maxBurstDuration the longest burst, zero or positive
        /// @throws IllegalArgumentException if `maxBurstDuration` is out of range
        public Parameters withMaxBurstDuration(Duration maxBurstDuration) {
            return new Parameters(groupLength, burstDelta, maxBurstDuration, arrivalJump);
        }

        /// {@return a copy with another history-breaking jump}
        ///
        /// @param arrivalJump the jump that resets the history, positive
        /// @throws IllegalArgumentException if `arrivalJump` is out of range
        public Parameters withArrivalJump(Duration arrivalJump) {
            return new Parameters(groupLength, burstDelta, maxBurstDuration, arrivalJump);
        }
    }
}
