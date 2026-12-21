package com.github.auties00.parley.rtp.session;

import java.util.random.RandomGenerator;

/// The RTCP transmission timing of RFC 3550 section 6.3 and appendix A.7, with the AVPF early feedback rules of
/// RFC 4585 section 3.5.
///
/// The average RTCP size follows every compound packet sent and received (section 6.3.3). A regular report whose
/// timer expires is reconsidered against the current membership and goes out only when the recomputed interval
/// since the previous one has passed (section 6.3.6); when members leave, the pending timer is pulled in by the
/// same proportion (reverse reconsideration, section 6.3.4).
///
/// The interval itself comes from the configuration's [RtcpIntervalPolicy]; a policy that does not
/// [reconsider][RtcpIntervalPolicy#reconsiders()] turns off the reconsideration, the reverse reconsideration and the
/// postponement after early feedback, so its reports keep their period.
///
/// Not thread-safe: the session serializes access.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
final class RtcpScheduler {
    /// The fraction of the session bandwidth RTCP uses.
    static final double RTCP_FRACTION = 0.05;
    /// The share of the RTCP bandwidth reserved for senders.
    static final double SENDER_FRACTION = 0.25;
    /// The compensation for the timer reconsideration algorithm converging below the intended average.
    static final double COMPENSATION = Math.E - 1.5;
    /// The UDP and IPv4 header bytes counted in the average RTCP size.
    static final int LOWER_LAYER_OVERHEAD = 28;
    /// The longest interval a policy may set, one day, the longest setting Parley takes; a deadline that far ahead
    /// cannot overflow the clock.
    static final long MAX_INTERVAL_NANOS = 86_400_000_000_000L;

    /// The settings, replaced by [#reconfigure(RtcpConfig, long, int, int, boolean)].
    private RtcpConfig config;
    private final RandomGenerator random;
    /// The configuration's interval policy.
    private RtcpIntervalPolicy policy;
    /// Whether [#policy] reconsiders its reports.
    private boolean reconsiders;
    /// The view of this scheduler [#policy] is called with, filled before each call.
    private final Context context = new Context();
    private double averageSize;
    /// The number of sizes [#averageSize] has taken in, which tells [#onRegularUnsent(long, int)] how far the sizes
    /// recorded after a regular report decayed its share of the average.
    private long averageUpdates;
    /// The value of [#averageUpdates] once the last regular report sent entered the average, or `-1` before one.
    private long regularMark = -1;
    private boolean initial = true;
    /// `t_rr_last` of RFC 4585 section 3.5.3: when the previous regular report actually went out, which `trr-int`
    /// counts from.
    private long lastRegularNanos = Long.MIN_VALUE;
    /// `tp` of RFC 3550: when the previous regular report was due, whether it went out or `trr-int` suppressed it
    /// (RFC 4585 section 3.5.3), or when the session started before the first.
    private long previousTransmissionNanos;
    /// `pmembers` of RFC 3550: the members counted when the previous regular report was due, sent or suppressed.
    private int previousMembers = 1;
    private long nextRegularNanos;
    private boolean allowEarly = true;

    RtcpScheduler(RtcpConfig config, RandomGenerator random, long nowNanos, int initialAverageSize) {
        this.config = config;
        this.random = random;
        this.policy = config.intervalPolicy();
        this.reconsiders = policy.reconsiders();
        this.averageSize = initialAverageSize + LOWER_LAYER_OVERHEAD;
        this.previousTransmissionNanos = nowNanos;
        this.nextRegularNanos = nowNanos + interval(2, 0, false);
    }

    /// Takes new settings: the next regular report is rescheduled from the previous one (or from the start, before
    /// one) under the new interval, at the earliest now; the size average, the early feedback allowance and the
    /// membership counted at the previous report carry over.
    void reconfigure(RtcpConfig newConfig, long nowNanos, int members, int senders, boolean weSent) {
        config = newConfig;
        policy = newConfig.intervalPolicy();
        reconsiders = policy.reconsiders();
        var interval = initial ? interval(2, 0, false) : interval(members, senders, weSent);
        nextRegularNanos = Math.max(nowNanos, previousTransmissionNanos + interval);
    }

    /// Computes the deterministic interval `Td` of RFC 3550 A.7, in seconds.
    static double deterministicInterval(int members, int senders, double rtcpBandwidthBytes, boolean weSent,
                                        double averageSize, double minimumSeconds) {
        double n = members;
        var c = averageSize / rtcpBandwidthBytes;
        if (senders <= members * SENDER_FRACTION) {
            if (weSent) {
                c = averageSize / (SENDER_FRACTION * rtcpBandwidthBytes);
                n = senders;
            } else {
                c = averageSize / ((1 - SENDER_FRACTION) * rtcpBandwidthBytes);
                n = members - senders;
            }
        }
        return Math.max(minimumSeconds, n * c);
    }

    /// {@return the interval in nanoseconds the policy gives for the current membership, between one nanosecond and
    /// [#MAX_INTERVAL_NANOS]}
    long interval(int members, int senders, boolean weSent) {
        context.members = Math.max(members, 1);
        context.senders = senders;
        context.weSent = weSent;
        return Math.clamp(policy.intervalNanos(context), 1, MAX_INTERVAL_NANOS);
    }

    /// {@return the randomized interval in nanoseconds before a BYE may leave, under the BYE reconsideration of RFC
    /// 3550 section 6.3.7: computed as for a first report with `byeMembers` members (the leaving participant plus
    /// the BYEs received since it decided to leave), none of them senders, and the BYE's own size as the average}
    ///
    /// @param byeMembers the members to count, at least one
    /// @param byeSize    the size of the compound BYE packet, in bytes
    long byeInterval(int byeMembers, int byeSize) {
        var minimum = config.minimumInterval().toNanos() / 1e9 / 2;
        var rtcpBandwidth = config.sessionBandwidthBps() * RTCP_FRACTION / 8;
        var td = deterministicInterval(Math.max(byeMembers, 1), 0, rtcpBandwidth, false,
                byeSize + LOWER_LAYER_OVERHEAD, minimum);
        var t = td * (random.nextDouble() + 0.5) / COMPENSATION;
        return (long) (t * 1e9);
    }

    /// {@return whether a regular report is due}
    boolean regularDue(long nowNanos) {
        return nowNanos >= nextRegularNanos;
    }

    long nextRegularNanos() {
        return nextRegularNanos;
    }

    /// Reconsiders a regular report whose timer expired (RFC 3550 section 6.3.6): the interval is computed again
    /// for the current membership, and the report may leave only when that interval since the previous report has
    /// passed; otherwise the timer moves to the end of the recomputed interval.
    ///
    /// @return whether the report may go out now
    boolean reconsider(long nowNanos, int members, int senders, boolean weSent) {
        if (!reconsiders) {
            return true;
        }
        var due = previousTransmissionNanos + interval(members, senders, weSent);
        if (due <= nowNanos) {
            return true;
        }
        nextRegularNanos = due;
        return false;
    }

    /// Applies the reverse reconsideration of RFC 3550 section 6.3.4 when the membership shrank below the count of
    /// the previous report: the pending timer and the previous transmission time move towards now by the ratio of
    /// the new count to the old one, so a session that lost members does not wait out an interval sized for them.
    ///
    /// @return whether the next regular report moved earlier
    boolean onMembership(long nowNanos, int members) {
        if (!reconsiders || members >= previousMembers || nextRegularNanos <= nowNanos) {
            return false;
        }
        var ratio = (double) members / previousMembers;
        nextRegularNanos = nowNanos + (long) (ratio * (nextRegularNanos - nowNanos));
        previousTransmissionNanos = nowNanos - (long) (ratio * (nowNanos - previousTransmissionNanos));
        previousMembers = members;
        return true;
    }

    /// {@return whether the `trr-int` allows a regular report now; a suppressed report is rescheduled the same way}
    ///
    /// Each call draws the dithered `T_rr_current_interval = RND*T_rr_interval` of RFC 4585 section 3.5.3, step 2,
    /// with `RND` uniform in `[0.5, 1.5)`, so a regular report may follow the previous one after as little as half the
    /// `trr-int`.
    boolean trrAllows(long nowNanos) {
        var trr = config.trrInterval().toNanos();
        if (trr == 0 || lastRegularNanos == Long.MIN_VALUE) {
            return true;
        }
        var current = (long) (trr * (random.nextDouble() + 0.5));
        return nowNanos - lastRegularNanos >= current;
    }

    /// Records a regular report sent (or suppressed by `trr-int`) and schedules the next one; a suppressed report
    /// moves `tp` and `pmembers` as a sent one does (RFC 4585 section 3.5.3), but leaves the size average and the
    /// time `trr-int` counts from unchanged.
    void onRegular(long nowNanos, int sizeBytes, boolean sent, int members, int senders, boolean weSent) {
        if (sent) {
            updateAverage(sizeBytes);
            regularMark = averageUpdates;
            lastRegularNanos = nowNanos;
        }
        previousTransmissionNanos = nowNanos;
        previousMembers = Math.max(members, 1);
        initial = false;
        allowEarly = true;
        nextRegularNanos = nowNanos + interval(members, senders, weSent);
    }

    /// Decides whether feedback may go out now as an early compound packet (RFC 4585 section 3.5.2).
    ///
    /// @return `true` when an early packet may be sent now; the next regular report is then pushed back so the
    ///         average rate is kept; `false` when the feedback must wait for the next regular report
    boolean tryEarly(long nowNanos, int members, int senders, boolean weSent) {
        if (!config.avpf() || !allowEarly) {
            return false;
        }
        allowEarly = false;
        if (reconsiders && lastRegularNanos != Long.MIN_VALUE) {
            var t = interval(members, senders, weSent);
            nextRegularNanos = Math.max(nextRegularNanos, previousTransmissionNanos + 2 * t);
        }
        return true;
    }

    /// {@return whether [#tryEarly(long, int, int, boolean)] would allow an early packet now}
    boolean earlyAllowed() {
        return config.avpf() && allowEarly;
    }

    /// {@return the mark of the last regular report sent, which [#onRegularUnsent(long, int)] names it by, or `-1`
    /// before one}
    long regularMark() {
        return regularMark;
    }

    /// Takes `sizeBytes` out of the size the regular report at `mark` entered the average with, bytes the report
    /// counted but did not send (a contribution that failed to write), so the average follows the bytes that left as
    /// if the report had been recorded at its sent size; does nothing once a later regular report entered the average.
    /// The interval already drawn for the next report stays.
    ///
    /// @param mark      the [#regularMark()] read when the report was recorded
    /// @param sizeBytes the bytes counted but not sent, at most the size the report was recorded with
    void onRegularUnsent(long mark, int sizeBytes) {
        if (mark < 0 || mark != regularMark || sizeBytes <= 0) {
            return;
        }
        // Each size recorded since scaled the report's share of the average by 15/16
        averageSize -= sizeBytes / 16.0 * Math.pow(15.0 / 16.0, averageUpdates - mark);
    }

    /// Records an early or reduced-size packet's size in the average.
    void onFeedbackSent(int sizeBytes) {
        updateAverage(sizeBytes);
    }

    /// Records a received compound packet's size in the average (RFC 3550 section 6.3.3).
    ///
    /// @param sizeBytes the compound packet's size without the lower-layer headers
    void onReceived(int sizeBytes) {
        updateAverage(sizeBytes);
    }

    private void updateAverage(int sizeBytes) {
        averageSize = (sizeBytes + LOWER_LAYER_OVERHEAD) / 16.0 + averageSize * 15.0 / 16.0;
        averageUpdates++;
    }

    double averageSize() {
        return averageSize;
    }

    /// The view of the scheduler an [RtcpIntervalPolicy] reads; the membership is set before each call.
    private final class Context implements RtcpIntervalContext {
        private int members;
        private int senders;
        private boolean weSent;

        @Override
        public int members() {
            return members;
        }

        @Override
        public int senders() {
            return senders;
        }

        @Override
        public boolean weSent() {
            return weSent;
        }

        @Override
        public double averagePacketSize() {
            return averageSize;
        }

        @Override
        public boolean initial() {
            return initial;
        }

        @Override
        public long minimumIntervalNanos() {
            return config.minimumInterval().toNanos();
        }

        @Override
        public long sessionBandwidthBps() {
            return config.sessionBandwidthBps();
        }

        @Override
        public RandomGenerator random() {
            return random;
        }
    }
}
