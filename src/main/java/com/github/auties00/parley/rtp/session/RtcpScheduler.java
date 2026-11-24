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

    private final RtcpConfig config;
    private final RandomGenerator random;
    private double averageSize;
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
        this.averageSize = initialAverageSize + LOWER_LAYER_OVERHEAD;
        this.previousTransmissionNanos = nowNanos;
        this.nextRegularNanos = nowNanos + interval(2, 0, false);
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

    /// {@return the randomized interval in nanoseconds for the current membership}
    long interval(int members, int senders, boolean weSent) {
        var minimum = config.minimumInterval().toNanos() / 1e9;
        if (initial) {
            minimum /= 2;
        }
        var rtcpBandwidth = config.sessionBandwidthBps() * RTCP_FRACTION / 8;
        var td = deterministicInterval(Math.max(members, 1), senders, rtcpBandwidth, weSent, averageSize, minimum);
        var t = td * (random.nextDouble() + 0.5) / COMPENSATION;
        return (long) (t * 1e9);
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
        if (members >= previousMembers || nextRegularNanos <= nowNanos) {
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
        if (lastRegularNanos != Long.MIN_VALUE) {
            var t = interval(members, senders, weSent);
            nextRegularNanos = Math.max(nextRegularNanos, previousTransmissionNanos + 2 * t);
        }
        return true;
    }

    /// {@return whether [#tryEarly(long, int, int, boolean)] would allow an early packet now}
    boolean earlyAllowed() {
        return config.avpf() && allowEarly;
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
    }

    double averageSize() {
        return averageSize;
    }
}
