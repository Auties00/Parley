package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.ReceptionReport;

/// The reception statistics of one incoming SSRC, as RFC 3550 appendix A defines them: sequence validation (A.1),
/// loss accounting (A.3) and the interarrival jitter estimator (A.8).
///
/// Not thread-safe: the owning stream serializes access.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
final class ReceptionStatistics {
    /// A forward jump larger than this restarts the sequence (RFC 3550 A.1 `MAX_DROPOUT`).
    static final int MAX_DROPOUT = 3000;
    /// A backward jump larger than this is a restart too (RFC 3550 A.1 `MAX_MISORDER`).
    static final int MAX_MISORDER = 100;
    private static final int SEQUENCE_MOD = 1 << 16;
    /// How long a source may send no RTP packet before reports stop carrying a block for it: RFC 3550 section 6.4
    /// reports only the sources heard since the last report, and 8 seconds is the timeout libwebrtc applies, longer
    /// than the gaps of a live source (Opus DTX included) and than a regular reporting interval.
    static final long REPORT_TIMEOUT_NANOS = 8_000_000_000L;

    private boolean started;
    private int maxSequence;
    private long cycles;
    private long baseSequence;
    private long badSequence = SEQUENCE_MOD + 1;
    private long received;
    private long expectedPrior;
    private long receivedPrior;
    /// The packets received before the last restart of the sequence, which [#received()] no longer counts.
    private long receivedBeforeRestart;
    /// The packets lost before the last restart of the sequence, which [#cumulativeLost()] no longer counts.
    private long lostBeforeRestart;
    private long duplicates;
    private long reordered;
    /// How many times the sequence restarted (RFC 3550 A.1: two sequential packets after a large jump).
    private long restarts;

    /// The jitter in RTP timestamp units, scaled by 16 (RFC 3550 A.8).
    private long jitterQ4;
    private long lastTransit;
    private boolean hasTransit;
    /// The clock rate, in hertz, of [#lastTransit] and [#jitterQ4]; `0` before the first packet.
    private int transitClockRate;
    private long firstArrivalNanos;

    private int lastFractionLost;
    private long lastReportNanos = -1;
    /// When the last packet arrived, in nanoseconds of the session's clock.
    private long lastArrivalNanos;
    /// Whether the source said BYE and has sent no packet since.
    private boolean ended;

    /// Records one packet received for the first time on the network (not recovered or retransmitted).
    ///
    /// @return whether the packet was accepted into the statistics, `false` for the first packet of a suspected
    ///         restart
    boolean update(int sequence, long rtpTimestamp, long arrivalNanos, int clockRate) {
        lastArrivalNanos = arrivalNanos;
        ended = false;
        if (!started) {
            started = true;
            maxSequence = sequence;
            baseSequence = sequence;
            cycles = 0;
            received = 1;
            firstArrivalNanos = arrivalNanos;
            updateJitter(rtpTimestamp, arrivalNanos, clockRate);
            return true;
        }
        var delta = (sequence - maxSequence) & 0xFFFF;
        if (delta == 0) {
            duplicates++;
            received++;
            return true;
        }
        if (delta < MAX_DROPOUT) {
            if (sequence < maxSequence) {
                cycles += SEQUENCE_MOD;
            }
            maxSequence = sequence;
        } else if (delta <= SEQUENCE_MOD - MAX_MISORDER) {
            if (sequence == badSequence) {
                restart(sequence, arrivalNanos);
            } else {
                badSequence = (sequence + 1) & 0xFFFF;
                return false;
            }
        } else {
            reordered++;
        }
        received++;
        updateJitter(rtpTimestamp, arrivalNanos, clockRate);
        return true;
    }

    /// {@return whether [#update(int, long, long, int)] would restart the sequence at `sequence`: it is the second
    /// of two sequential packets after a jump larger than [#MAX_DROPOUT] forward or [#MAX_MISORDER] backward}
    boolean restartsAt(int sequence) {
        if (!started) {
            return false;
        }
        var delta = (sequence - maxSequence) & 0xFFFF;
        return delta >= MAX_DROPOUT && delta <= SEQUENCE_MOD - MAX_MISORDER && sequence == badSequence;
    }

    /// Records the second packet of a pair [#restartsAt(int)] took for a restart, which the caller found to be late
    /// packets of the current numbering: both packets of the pair count as received and reordered, and the sequence
    /// is not restarted.
    void updateLate(int sequence, long rtpTimestamp, long arrivalNanos, int clockRate) {
        lastArrivalNanos = arrivalNanos;
        ended = false;
        badSequence = SEQUENCE_MOD + 1;
        // the first packet of the pair was held back from the statistics as a suspected restart
        received += 2;
        reordered += 2;
        updateJitter(rtpTimestamp, arrivalNanos, clockRate);
    }

    private void restart(int sequence, long arrivalNanos) {
        restarts++;
        receivedBeforeRestart += received;
        lostBeforeRestart += cumulativeLost();
        maxSequence = sequence;
        baseSequence = sequence;
        cycles = 0;
        received = 0;
        expectedPrior = 0;
        receivedPrior = 0;
        badSequence = SEQUENCE_MOD + 1;
        hasTransit = false;
        firstArrivalNanos = arrivalNanos;
    }

    /// Feeds one arrival to the RFC 3550 A.8 estimator. Transit times measured at different clock rates are in
    /// different units, so a packet of another rate than the last one (a source switching from Opus at 48 kHz to
    /// G.711 at 8 kHz) restarts the transit and rescales the jitter to its rate rather than taking the difference.
    private void updateJitter(long rtpTimestamp, long arrivalNanos, int clockRate) {
        if (clockRate != transitClockRate) {
            if (transitClockRate != 0) {
                jitterQ4 = jitterQ4 * clockRate / transitClockRate;
            }
            transitClockRate = clockRate;
            hasTransit = false;
        }
        var elapsed = arrivalNanos - firstArrivalNanos;
        var arrival = (elapsed / 1_000_000_000L) * clockRate + (elapsed % 1_000_000_000L) * clockRate / 1_000_000_000L;
        var transit = arrival - rtpTimestamp;
        if (hasTransit) {
            // widened before the absolute value: a difference of -2^31 has no positive int
            var d = Math.abs((long) (int) (transit - lastTransit));
            jitterQ4 += d - ((jitterQ4 + 8) >> 4);
        }
        lastTransit = transit;
        hasTransit = true;
    }

    boolean started() {
        return started;
    }

    /// Notes that the source said BYE, so it is no longer reported until it sends again.
    void end() {
        ended = true;
    }

    /// {@return whether a report at `nowNanos` carries a block for the source: it sent a packet within
    /// [#REPORT_TIMEOUT_NANOS] and has not said BYE since}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4 RFC 3550 section 6.4: Sender and Receiver Reports
    boolean reportable(long nowNanos) {
        return started && !ended && nowNanos - lastArrivalNanos < REPORT_TIMEOUT_NANOS;
    }

    /// {@return the extended highest sequence number received}
    long extendedHighestSequence() {
        return cycles + maxSequence;
    }

    long expected() {
        return started ? extendedHighestSequence() - baseSequence + 1 : 0;
    }

    long received() {
        return received;
    }

    long cumulativeLost() {
        return expected() - received;
    }

    /// {@return the packets received since the stream started, across every restart of the sequence}
    ///
    /// [#received()] restarts with the sequence, as the receiver reports of RFC 3550 need; a published counter is a
    /// total for the SSRC and never goes backwards.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    long totalReceived() {
        return receivedBeforeRestart + received;
    }

    /// {@return the packets lost since the stream started, across every restart of the sequence; the sequence numbers
    /// a restart jumps over are not counted as lost}
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    long totalLost() {
        return lostBeforeRestart + cumulativeLost();
    }

    /// {@return how many times the source restarted its sequence numbers}
    ///
    /// [#update(int, long, long, int)] restarts the sequence on the second of two sequential packets after a jump
    /// larger than [#MAX_DROPOUT] forward or [#MAX_MISORDER] backward, so a caller compares the count before and
    /// after an update to learn that the packet it recorded is the first of the new sequence it accepts.
    long restarts() {
        return restarts;
    }

    long duplicates() {
        return duplicates;
    }

    long reordered() {
        return reordered;
    }

    /// {@return the interarrival jitter in RTP timestamp units}
    long jitter() {
        return jitterQ4 >> 4;
    }

    int lastFractionLost() {
        return lastFractionLost;
    }

    /// Builds a reception report block and starts a new reporting interval.
    ///
    /// @param lastSenderReport  the `LSR` field, `0` when no sender report was received
    /// @param delaySinceLsrNanos the delay since that sender report arrived, ignored without one
    ReceptionReport report(long ssrc, long lastSenderReport, long delaySinceLsrNanos, long nowNanos) {
        var expected = expected();
        var expectedInterval = expected - expectedPrior;
        expectedPrior = expected;
        var receivedInterval = received - receivedPrior;
        receivedPrior = received;
        var lostInterval = expectedInterval - receivedInterval;
        var fraction = expectedInterval == 0 || lostInterval <= 0 ? 0 : (int) ((lostInterval << 8) / expectedInterval);
        lastFractionLost = Math.min(fraction, 255);
        lastReportNanos = nowNanos;
        var lost = Math.clamp(cumulativeLost(), -0x800000L, 0x7FFFFFL);
        var dlsr = lastSenderReport == 0 ? 0 : com.github.auties00.parley.rtp.NtpTime.compactOfNanos(delaySinceLsrNanos);
        return new ReceptionReport(ssrc, lastFractionLost, (int) lost, extendedHighestSequence() & 0xFFFFFFFFL,
                jitter() & 0xFFFFFFFFL, lastSenderReport, dlsr);
    }
}
