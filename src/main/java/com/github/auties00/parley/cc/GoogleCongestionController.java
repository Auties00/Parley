package com.github.auties00.parley.cc;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.rtp.session.SentPacket;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

/// The Google Congestion Control estimator of draft-ietf-rmcat-gcc-02, in its send-side form driven by
/// transport-wide congestion control feedback or RFC 8888 congestion control feedback.
///
/// The target is the smallest of three estimates, clamped to the configured bounds:
///
/// - the delay-based estimate: packet groups' inter-arrival delay variation is filtered into a trend, an over-use
///   detector with an adaptive threshold classifies it, and an AIMD controller raises or lowers the rate, using the
///   acknowledged throughput as the base of a decrease and the result of probes as a direct measurement;
/// - the loss-based estimate, from the loss the feedback reports (or, when no feedback arrives, from receiver
///   reports), capped at the delay-based one;
/// - the most recent REMB, the receiver's own limit.
///
/// The congestion window then bounds the bytes in flight to what the target sends in one round trip, two intervals
/// between feedback messages and [CongestionController#WINDOW_QUEUE_ALLOWANCE]: while more are in flight the pacer holds every packet but audio,
/// and the reported target is lowered step by step with the window's fill (and raised back as it drains). The window
/// applies only while feedback keeps arriving: the pacer is told when it stops applying, so it lifts on time even
/// when no packet is sent and no feedback arrives, and the pacer's keep-alive draws feedback meanwhile.
///
/// The pacer runs at the target times the configured pacing factor. Probing starts with the first sent packet, once
/// a video packet was sent (audio carries no probe): two initial probes and exponential probing, then periodic probes
/// while the sender is application-limited.
///
/// Without any feedback (a peer that only sends REMB and receiver reports) the delay-based estimate is absent and the
/// target follows the loss-based estimate capped at the REMB.
///
/// @implNote This implementation runs the loss-based controller the GCC draft specifies (section 6), not the
/// heuristic "loss-based v2" controller of later libwebrtc releases, which no specification describes; the choice is
/// deliberate.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
/// @spec https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01 draft-holmer-rmcat-transport-wide-cc-extensions-01: RTP Extensions for Transport-wide Congestion Control
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
/// @spec https://datatracker.ietf.org/doc/html/draft-alvestrand-rmcat-remb-03 RTCP message for Receiver Estimated Maximum Bitrate
final class GoogleCongestionController implements CongestionController {
    private static final System.Logger LOGGER = ContextLogger.of(GoogleCongestionController.class);

    /// The diagnostic context of the controller, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("cc");

    /// The round-trip time assumed before any measurement: 200 ms.
    static final long DEFAULT_RTT_NANOS = 200_000_000L;

    /// Receiver-report loss is used only when no feedback reported loss for this long.
    static final long TWCC_LOSS_FRESHNESS_NANOS = 2_000_000_000L;

    /// The congestion window applies only while feedback arrived within this long.
    static final long WINDOW_FEEDBACK_TIMEOUT_NANOS = 2_000_000_000L;

    /// The smallest congestion window, in bytes: a few packets, so a low target can still make progress.
    static final long MIN_WINDOW_BYTES = 6_000;

    /// The lowest share of the estimate the congestion window pushback lowers the reported target to.
    static final double MIN_PUSHBACK_RATIO = 0.1;

    /// The receivers whose report state is remembered at most; reports name local send streams only.
    static final int MAX_REPORTED_SSRCS = 64;

    /// The smoothing of feedback-derived round-trip time samples.
    private static final double RTT_SMOOTHING = 0.9;

    /// The longest interval between two feedback messages taken as one sample of the feedback spacing, so a pause in
    /// feedback does not widen the congestion window for long after it.
    static final long MAX_FEEDBACK_SPACING_NANOS = 500_000_000L;

    /// The rise of an RFC 8888 report timestamp, relative to the local arrival of its feedback and beyond the highest
    /// such offset seen, taken as a step of the receiver's wall clock: 10 ms. A slower feedback path or a report sent
    /// after it was stamped only lowers the offset, so a rise past it is a clock step or a shorter reverse route, and
    /// treating either as a step only moves later arrival times earlier, which the delay detector reads as no
    /// congestion.
    static final long REPORT_CLOCK_STEP_NANOS = 10_000_000L;

    /// The nanoseconds of local time over which the highest report offset decays by one nanosecond, `10_000` (0.1 ms
    /// per second), above the relative drift of two hosts' clocks, so the offset of a receiver whose clock runs slow
    /// keeps a later forward step detectable.
    private static final long REPORT_OFFSET_DECAY_NANOS = 10_000L;

    /// The configuration in force, replaced whole by [#reconfigure(UnaryOperator)]; guarded by [#lock]. Not
    /// volatile: the feedback path reads it under the lock, where a volatile read would cost it the scalar
    /// replacement of its short-lived objects.
    private CongestionConfig config;
    private final MonotonicClock clock;
    private final Pacer pacer;
    private final ReentrantLock lock;
    /// Hands the targets of updates to the listener, serially and without a lock held.
    private final SerialDelivery<Update> targetDelivery;
    // The estimators below describe one network route; a route change replaces them, under the lock
    private SendHistory history;
    private InterArrival interArrival;
    private TrendlineEstimator trendline;
    private AimdRateController delayBased;
    private LossBasedController lossBased;
    private AcknowledgedBitrateEstimator acknowledged;
    private ProbeController probeController;
    private ProbeBitrateEstimator probeEstimator;
    private final Map<Long, long[]> receiverReportState;
    private final Consumer<? super TargetBitrate> listener;
    private TargetBitrate target;
    private long targetSequence;
    private long deliveredSequence;
    private long maxBitrateBps;
    /// The floor of the target: the configured minimum, or a ceiling set below it.
    private long minBitrateBps;
    private long rembLimitBps;
    private long rttNanos;
    private boolean reportedRtt;
    private boolean feedbackRttKnown;
    private boolean transportFeedbackSeen;
    private long lastFeedbackNanos;
    /// The smoothed interval between two feedback messages, or 0 before two arrived. The bytes sent after the newest
    /// packet a feedback names stay in flight until the next feedback, so the congestion window covers this spacing.
    private long feedbackSpacingNanos;
    private long lastTwccLossNanos;
    private boolean twccLossSeen;
    /// The packets the newest transport feedback named for the first time, whose losses are held back until the
    /// next feedback: a packet reported lost is only not received yet, and the next feedback reports it received
    /// when it arrived late, so a path that reorders without losing counts no loss.
    private long heldExpected;
    /// The packets of [#heldExpected] the newest feedback reported lost, less those a later one reported received.
    private long heldLost;
    private boolean probingStarted;
    /// Whether a video packet was sent. The initial probes wait for it: a probe is carried by queued packets and by
    /// padding, the session pads only on a video stream that has sent media, and audio leaves the pacer without
    /// waiting in its queue, so the pacer would drop a probe started by an audio packet at once.
    private boolean paddableSent;
    private long referenceTime;
    private boolean referenceTimeKnown;
    private long reportTimestamp;
    private boolean reportTimestampKnown;
    /// The forward steps of the RFC 8888 receiver's wall clock detected so far, subtracted from every report
    /// timestamp so a step does not show as a sudden queueing delay.
    private long reportClockStepNanos;
    /// The highest offset of a corrected report timestamp from the local arrival of its feedback, decayed by
    /// [#REPORT_OFFSET_DECAY_NANOS]; meaningful while [#reportTimestampKnown].
    private long reportOffsetNanos;
    /// The local time [#reportOffsetNanos] was last updated at.
    private long reportOffsetAtNanos;
    private double pushbackRatio = 1;
    private boolean congested;
    /// The congestion state last handed to the pacer, so a sent packet that leaves the window as it was takes no
    /// pacer lock; guarded by the lock, as every hand-over is.
    private boolean pacerCongested;
    /// The time the window stops applying last handed to the pacer with [#pacerCongested].
    private long pacerCongestedUntil;
    /// The received packets whose arrival time fed the estimators.
    private long matchedArrivals;

    /// Creates a controller.
    ///
    /// @param config      the configuration
    /// @param startThread whether the pacer runs its own thread; tests drive it through [Pacer#process(long)]
    GoogleCongestionController(CongestionConfig config, boolean startThread) {
        this.config = Objects.requireNonNull(config, "config");
        this.clock = config.clock();
        var startPacing = (long) (config.startBitrateBps() * config.pacingFactor());
        this.pacer = new Pacer(clock, startPacing, config.maxQueueTime().toNanos(), config.paceAudio(),
                startThread ? config.threadFactory() : null, startThread ? config.scheduler().orElse(null) : null,
                config.failureListener());
        this.lock = new ReentrantLock();
        this.targetDelivery = new SerialDelivery<>(this::deliverTarget, LOGGER, "Target listener failed");
        this.history = new SendHistory();
        this.interArrival = new InterArrival();
        this.trendline = new TrendlineEstimator();
        this.delayBased = new AimdRateController(config.minBitrateBps(), config.startBitrateBps(), config.maxBitrateBps());
        this.lossBased = new LossBasedController(config.minBitrateBps(), config.startBitrateBps(), config.maxBitrateBps());
        this.acknowledged = new AcknowledgedBitrateEstimator();
        this.probeController = new ProbeController(config.maxBitrateBps());
        this.probeEstimator = new ProbeBitrateEstimator();
        this.receiverReportState = new HashMap<>();
        this.listener = config.targetListener();
        this.maxBitrateBps = config.maxBitrateBps();
        this.minBitrateBps = config.minBitrateBps();
        this.rembLimitBps = Long.MAX_VALUE;
        this.rttNanos = DEFAULT_RTT_NANOS;
        this.target = new TargetBitrate(config.startBitrateBps(), config.startBitrateBps(), 0,
                Duration.ofNanos(rttNanos), clock.nanos());
    }

    @Override
    public Pacer pacer() {
        return pacer;
    }

    @Override
    public TargetBitrate currentTarget() {
        lock.lock();
        try {
            return target;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public long bytesInFlight() {
        lock.lock();
        try {
            return history.bytesInFlight();
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void setMaxBitrate(long maxBitrateBps) {
        if (maxBitrateBps <= 0) {
            throw new IllegalArgumentException("maxBitrateBps must be positive");
        }
        Update update;
        lock.lock();
        try {
            var now = clock.nanos();
            this.maxBitrateBps = maxBitrateBps;
            this.minBitrateBps = Math.min(config.minBitrateBps(), maxBitrateBps);
            delayBased.setMaxBitrate(maxBitrateBps);
            lossBased.setMaxBitrate(maxBitrateBps);
            var probes = probeController.onMaxBitrate(maxBitrateBps, now);
            update = recompute(now, probes);
            applyPacing(update);
        } finally {
            lock.unlock();
        }
        notifyTarget(update);
    }

    /// Records a sent packet; a packet sent while the pacer sends a probe is attributed to that probe.
    ///
    /// The congestion window pushback steps with every sent packet, so the target falls while the window stays
    /// full between two feedback messages; a target it changes is told to the listener before this returns.
    ///
    /// @param packet the packet
    @Override
    public void onPacketSent(SentPacket packet) {
        Objects.requireNonNull(packet, "packet");
        var cluster = Optional.ofNullable(Pacer.currentProbe());
        List<ProbeCluster> initialProbes = List.of();
        Update update = null;
        lock.lock();
        try {
            history.add(packet.transportSequence(), packet.ssrc(), packet.sequence(), packet.size(),
                    packet.sendNanos(), packet.priority(), cluster);
            if (packet.priority() == OutgoingPacketScheduler.Priority.VIDEO) {
                paddableSent = true;
            }
            if (!probingStarted && paddableSent) {
                probingStarted = true;
                initialProbes = probeController.onStart(target.bitsPerSecond(), packet.sendNanos());
            }
            // Under the lock, so a stale state computed here cannot overwrite a newer one feedback applied meanwhile
            var estimate = estimate();
            updatePushback(estimate, packet.sendNanos());
            if (Math.max(minBitrateBps, (long) (estimate * pushbackRatio)) != target.bitsPerSecond()) {
                update = publish(estimate, packet.sendNanos(), List.of());
                applyPacing(update);
            } else {
                applyCongested(updateCongestion(packet.sendNanos()));
            }
            // An indexed loop: on every packet but the first the list is empty, and a forEach with a bound method
            // reference would allocate the reference and an iterator per packet where escape analysis cannot remove
            // them
            for (var index = 0; index < initialProbes.size(); index++) {
                pacer.addProbe(initialProbes.get(index));
            }
        } finally {
            lock.unlock();
        }
        if (update != null) {
            notifyTarget(update);
        }
    }

    @Override
    public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
        Objects.requireNonNull(feedback, "feedback");
        Update update;
        lock.lock();
        try {
            update = handleTransportFeedback(feedback, arrivalNanos);
            applyPacing(update);
        } finally {
            lock.unlock();
        }
        notifyTarget(update);
    }

    @Override
    public void onCongestionControlFeedback(CongestionControlFeedback feedback, long arrivalNanos) {
        Objects.requireNonNull(feedback, "feedback");
        Update update;
        lock.lock();
        try {
            update = handleCongestionControlFeedback(feedback, arrivalNanos);
            applyPacing(update);
        } finally {
            lock.unlock();
        }
        notifyTarget(update);
    }

    @Override
    public void onRemb(Remb remb, long arrivalNanos) {
        Objects.requireNonNull(remb, "remb");
        Update update;
        lock.lock();
        try {
            rembLimitBps = Math.max(minBitrateBps, remb.bitrateBps());
            lossBased.capAt(rembLimitBps);
            update = recompute(arrivalNanos, List.of());
            applyPacing(update);
        } finally {
            lock.unlock();
        }
        notifyTarget(update);
    }

    @Override
    public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
        Objects.requireNonNull(reports, "reports");
        Update update;
        lock.lock();
        try {
            if (rttNanos > 0) {
                this.rttNanos = rttNanos;
                reportedRtt = true;
            }
            long expected = 0;
            long lost = 0;
            for (var report : reports) {
                if (!receiverReportState.containsKey(report.ssrc())
                        && receiverReportState.size() >= MAX_REPORTED_SSRCS) {
                    continue;
                }
                var previous = receiverReportState.put(report.ssrc(),
                        new long[]{report.extendedHighestSequence(), report.cumulativeLost()});
                if (previous != null) {
                    var expectedDelta = report.extendedHighestSequence() - previous[0];
                    if (expectedDelta > 0) {
                        expected += expectedDelta;
                        lost += report.cumulativeLost() - previous[1];
                    }
                }
            }
            var twccFresh = twccLossSeen && arrivalNanos - lastTwccLossNanos < TWCC_LOSS_FRESHNESS_NANOS;
            if (!twccFresh && expected > 0) {
                lossBased.onLoss(expected, Math.clamp(lost, 0, expected), this.rttNanos, arrivalNanos);
                if (transportFeedbackSeen) {
                    lossBased.capAt(delayBased.estimate());
                }
            }
            update = recompute(arrivalNanos, List.of());
            applyPacing(update);
        } finally {
            lock.unlock();
        }
        notifyTarget(update);
    }

    @Override
    public CongestionConfig config() {
        lock.lock();
        try {
            return config;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public CongestionConfig reconfigure(UnaryOperator<CongestionConfig> update) {
        Objects.requireNonNull(update, "update");
        CongestionConfig next;
        Update result;
        lock.lock();
        try {
            var current = config;
            next = Objects.requireNonNull(update.apply(current), "update returned null");
            if (next.clock() != current.clock() || next.threadFactory() != current.threadFactory()
                    || next.targetListener() != current.targetListener()
                    || next.failureListener() != current.failureListener()) {
                throw new IllegalArgumentException("the clock, the thread factory and the listeners of a congestion "
                        + "controller are fixed");
            }
            config = next;
            var now = clock.nanos();
            List<ProbeCluster> probes = List.of();
            if (next.minBitrateBps() != current.minBitrateBps() || next.maxBitrateBps() != current.maxBitrateBps()) {
                maxBitrateBps = next.maxBitrateBps();
                minBitrateBps = next.minBitrateBps();
                delayBased.setBounds(minBitrateBps, maxBitrateBps);
                lossBased.setBounds(minBitrateBps, maxBitrateBps);
                probes = probeController.onMaxBitrate(maxBitrateBps, now);
            }
            pacer.setQueueLimits(next.maxQueueTime().toNanos(), next.paceAudio());
            result = recompute(now, probes);
            applyPacing(result);
        } finally {
            lock.unlock();
        }
        notifyTarget(result);
        return next;
    }

    @Override
    public void onRouteChanged() {
        Update update;
        lock.lock();
        try {
            var now = clock.nanos();
            var start = Math.clamp(Math.min(config.startBitrateBps(), target.bitsPerSecond()), minBitrateBps,
                    maxBitrateBps);
            history = new SendHistory();
            interArrival = new InterArrival();
            trendline = new TrendlineEstimator();
            delayBased = new AimdRateController(config.minBitrateBps(), start, config.maxBitrateBps());
            delayBased.setMaxBitrate(maxBitrateBps);
            lossBased = new LossBasedController(config.minBitrateBps(), start, config.maxBitrateBps());
            lossBased.setMaxBitrate(maxBitrateBps);
            acknowledged = new AcknowledgedBitrateEstimator();
            // the pacer may still send the old route's clusters, so the new controller must not reuse their ids
            probeController = new ProbeController(maxBitrateBps, probeController.nextClusterId());
            probeEstimator = new ProbeBitrateEstimator();
            receiverReportState.clear();
            rttNanos = DEFAULT_RTT_NANOS;
            reportedRtt = false;
            feedbackRttKnown = false;
            twccLossSeen = false;
            heldExpected = 0;
            heldLost = 0;
            referenceTimeKnown = false;
            reportTimestampKnown = false;
            pushbackRatio = 1;
            // the next packet sent starts the initial probes again, from the start rate
            probingStarted = false;
            update = recompute(now, List.of());
            applyPacing(update);
        } finally {
            lock.unlock();
        }
        notifyTarget(update);
    }

    @Override
    public void close() {
        pacer.close();
    }

    /// {@return the receivers whose report state is remembered}
    int reportedSsrcs() {
        lock.lock();
        try {
            return receiverReportState.size();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the received packets whose arrival time fed the estimators}
    long matchedArrivals() {
        lock.lock();
        try {
            return matchedArrivals;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the loss fraction of the loss-based controller's last complete sample}
    double lossRatio() {
        lock.lock();
        try {
            return lossBased.lossRatio();
        } finally {
            lock.unlock();
        }
    }

    private record Received(SendHistory.SentPacket packet, long arrivalNanos) {
    }

    private record Update(List<ProbeCluster> probes, long pacingRateBps, long targetBps, boolean congested,
                          Optional<TargetBitrate> target, long sequence, Consumer<? super TargetBitrate> listener) {
    }

    private Update handleTransportFeedback(TransportFeedback feedback, long nowNanos) {
        var reference = feedback.referenceTime64ms() & 0xFFFFFF;
        referenceTime = referenceTimeKnown ? SequenceUnwrapper.nearest(referenceTime, reference, 1 << 24) : reference;
        referenceTimeKnown = true;
        var scan = new FeedbackScan(referenceTime * 64_000_000L);
        feedback.forEachResult(scan);
        return onFeedback(scan.received, scan.expected, scan.lost, scan.recovered, nowNanos);
    }

    /// Matches the results of one transport-wide feedback against the send history: each received packet the
    /// history kept, and each run of lost ones in one step, so a run-length chunk of thousands of losses costs no
    /// more than the packets in it no feedback named before. A result an earlier feedback already gave counts once:
    /// a repeated feedback neither inflates the loss nor feeds the delay estimate a second arrival, and a packet an
    /// earlier feedback reported lost that this one reports received takes its loss back. Used under the lock.
    private final class FeedbackScan implements TransportFeedback.ResultVisitor {
        final List<Received> received = new ArrayList<>();
        long expected;
        long lost;
        /// The packets an earlier feedback reported lost that this one reports received.
        long recovered;
        /// The arrival time of the last received packet, in nanoseconds of the receiver's time base.
        long arrivalNanos;

        FeedbackScan(long referenceNanos) {
            this.arrivalNanos = referenceNanos;
        }

        @Override
        public void received(int transportSequence, long receiveDeltaMicros) {
            arrivalNanos += receiveDeltaMicros * 1_000L;
            var unwrapped = history.unwrap(transportSequence);
            var sent = history.get(unwrapped);
            if (sent.isEmpty()) {
                return;
            }
            switch (history.markReceived(unwrapped)) {
                case ABSENT -> {
                }
                case FIRST -> {
                    received.add(new Received(sent.get(), arrivalNanos));
                    expected++;
                }
                // Counted as expected when it was reported lost; its loss is taken back
                case LOST_BEFORE -> {
                    received.add(new Received(sent.get(), arrivalNanos));
                    recovered++;
                }
            }
        }

        @Override
        public void lost(int firstTransportSequence, int count) {
            var newlyLost = history.markRunLost(history.unwrap(firstTransportSequence), count);
            expected += newlyLost;
            lost += newlyLost;
        }
    }

    /// Matches RFC 8888 feedback against the send history by SSRC and sequence number. A packet reported more than
    /// once (reports overlap when a receiver repeats its window) counts only the first time, except that a packet
    /// reported not yet received and then received was late: its loss is taken back and its arrival feeds the
    /// estimators.
    ///
    /// The report timestamp comes from the receiver's wall clock, which an NTP correction can step forward; a step
    /// larger than [#REPORT_CLOCK_STEP_NANOS] is removed from it and every later one, so the arrival times rebuilt
    /// from it stay continuous.
    private Update handleCongestionControlFeedback(CongestionControlFeedback feedback, long nowNanos) {
        var timestamp = feedback.reportTimestamp();
        var first = !reportTimestampKnown;
        reportTimestamp = first ? timestamp : SequenceUnwrapper.nearest(reportTimestamp, timestamp, 1L << 32);
        reportTimestampKnown = true;
        var reportNanos = reportTimestamp / 65_536 * 1_000_000_000L
                + (reportTimestamp % 65_536) * 1_000_000_000L / 65_536;
        if (first) {
            reportClockStepNanos = 0;
            reportOffsetNanos = reportNanos - nowNanos;
        } else {
            var offset = reportNanos - reportClockStepNanos - nowNanos;
            var decayed = reportOffsetNanos - Math.max(0, nowNanos - reportOffsetAtNanos) / REPORT_OFFSET_DECAY_NANOS;
            if (offset - decayed > REPORT_CLOCK_STEP_NANOS) {
                reportClockStepNanos += offset - decayed;
                reportOffsetNanos = decayed;
            } else {
                reportOffsetNanos = Math.max(offset, decayed);
            }
        }
        reportOffsetAtNanos = nowNanos;
        reportNanos -= reportClockStepNanos;
        var received = new ArrayList<Received>();
        long expected = 0;
        long lost = 0;
        long recovered = 0;
        for (var report : feedback.reports()) {
            var ssrc = report.ssrc();
            var sequence = report.beginSequence();
            for (var metric : report.metrics()) {
                var rtpSequence = sequence;
                sequence = (sequence + 1) & 0xFFFF;
                switch (history.reportBySsrc(ssrc, rtpSequence, metric.received())) {
                    case ABSENT -> {
                        continue;
                    }
                    case FIRST -> {
                        expected++;
                        if (!metric.received()) {
                            lost++;
                            continue;
                        }
                    }
                    case LOST_BEFORE -> recovered++;
                }
                var offset = metric.arrivalTimeOffset();
                if (offset == CongestionControlFeedback.Metric.OVER_RANGE
                        || offset == CongestionControlFeedback.Metric.UNAVAILABLE) {
                    continue;
                }
                var sent = history.getBySsrc(ssrc, rtpSequence).orElseThrow();
                received.add(new Received(sent, reportNanos - offset * 1_000_000_000L / 1_024));
            }
        }
        return onFeedback(received, expected, lost, recovered, nowNanos);
    }

    /// Runs the estimators on the packets one feedback reported.
    ///
    /// The loss-based controller gets the losses of a feedback one feedback later, with the packets the later one
    /// reported received taken back, since both transport-wide feedback and RFC 8888 report a packet that has not
    /// arrived yet as lost and report it again once it arrives.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html#section-3.1 RFC 8888 section 3.1: RTP Congestion Control Feedback Report
    private Update onFeedback(List<Received> received, long expected, long lost, long recovered, long nowNanos) {
        if (transportFeedbackSeen) {
            var spacing = Math.clamp(nowNanos - lastFeedbackNanos, 0, MAX_FEEDBACK_SPACING_NANOS);
            feedbackSpacingNanos = feedbackSpacingNanos == 0 ? spacing
                    : (long) (RTT_SMOOTHING * feedbackSpacingNanos + (1 - RTT_SMOOTHING) * spacing);
        }
        transportFeedbackSeen = true;
        lastFeedbackNanos = nowNanos;
        var late = Math.min(recovered, heldLost);
        heldLost -= late;
        lossBased.onRecovered(recovered - late);
        if (heldExpected > 0) {
            lossBased.onLoss(heldExpected, heldLost, rttNanos, nowNanos);
        }
        heldExpected = expected;
        heldLost = lost;
        if (expected > 0) {
            lastTwccLossNanos = nowNanos;
            twccLossSeen = true;
        }
        if (received.isEmpty()) {
            return recompute(nowNanos, List.of());
        }
        received.sort(Comparator.comparingLong(Received::arrivalNanos));
        var lastSent = Long.MIN_VALUE;
        for (var packet : received) {
            lastSent = Math.max(lastSent, packet.packet().sendNanos());
        }
        updateFeedbackRtt(nowNanos - lastSent);
        OptionalLong probeResult = OptionalLong.empty();
        matchedArrivals += received.size();
        var sentBeforeArrival = Long.MIN_VALUE;
        var arrivalGroupNanos = Long.MIN_VALUE;
        var arrivalGroupSentNanos = Long.MIN_VALUE;
        for (var packet : received) {
            acknowledged.onPacket(packet.arrivalNanos(), packet.packet().sizeBytes());
            if (packet.arrivalNanos() != arrivalGroupNanos) {
                sentBeforeArrival = Math.max(sentBeforeArrival, arrivalGroupSentNanos);
                arrivalGroupNanos = packet.arrivalNanos();
                arrivalGroupSentNanos = Long.MIN_VALUE;
            }
            arrivalGroupSentNanos = Math.max(arrivalGroupSentNanos, packet.packet().sendNanos());
            if (packet.packet().probe().isPresent()) {
                var estimate = probeEstimator.onProbePacket(packet.packet().probe().get(), packet.packet().sendNanos(),
                        packet.arrivalNanos(), packet.packet().sizeBytes(),
                        packet.packet().sendNanos() < sentBeforeArrival, nowNanos);
                if (estimate.isPresent()) {
                    probeResult = estimate;
                    probeController.onProbeResult(packet.packet().probe().get().id());
                }
            }
            if (interArrival.onPacket(packet.packet().sendNanos(), packet.arrivalNanos(),
                    packet.packet().sizeBytes())) {
                trendline.update(interArrival);
            }
        }
        var usage = trendline.state();
        if (probeResult.isPresent() && usage != BandwidthUsage.OVERUSING) {
            delayBased.setEstimate(probeResult.getAsLong(), nowNanos);
            lossBased.raiseTo(probeResult.getAsLong());
        } else {
            delayBased.update(usage, acknowledged.estimate(), rttNanos, nowNanos);
        }
        lossBased.capAt(delayBased.estimate());
        var probes = new ArrayList<>(probeController.onEstimate(delayBased.estimate(), nowNanos));
        probes.addAll(probeController.onProcess(pacer.alrStartNanos(), nowNanos));
        return recompute(nowNanos, probes);
    }

    private void updateFeedbackRtt(long sampleNanos) {
        if (reportedRtt || sampleNanos <= 0) {
            return;
        }
        rttNanos = feedbackRttKnown ? (long) (RTT_SMOOTHING * rttNanos + (1 - RTT_SMOOTHING) * sampleNanos) : sampleNanos;
        feedbackRttKnown = true;
    }

    /// {@return the congestion window in bytes for an estimate}
    ///
    /// The window covers two feedback spacings on top of the round trip and the queue allowance: what is sent before
    /// the next feedback stays in flight until it arrives, and until the one after it when that feedback is lost.
    private long window(long bitrateBps) {
        var nanos = rttNanos + WINDOW_QUEUE_ALLOWANCE.toNanos() + 2 * feedbackSpacingNanos;
        return Math.max(MIN_WINDOW_BYTES, bitrateBps / 8 * nanos / 1_000_000_000L);
    }

    /// {@return whether the window is full now}; updates [#congested]. Called under the lock.
    private boolean updateCongestion(long nowNanos) {
        congested = config.congestionWindow() && transportFeedbackSeen
                && nowNanos - lastFeedbackNanos < WINDOW_FEEDBACK_TIMEOUT_NANOS
                && history.bytesInFlight() > window(estimate());
        return congested;
    }

    /// {@return the estimate before the congestion window pushback}
    private long estimate() {
        var delay = transportFeedbackSeen ? delayBased.estimate() : Long.MAX_VALUE;
        var bitrate = Math.min(Math.min(delay, lossBased.estimate()), rembLimitBps);
        return Math.clamp(bitrate, minBitrateBps, maxBitrateBps);
    }

    /// Steps the pushback ratio with the window's fill, as libwebrtc's congestion window pushback does. Called under
    /// the lock with every recompute and every sent packet.
    private void updatePushback(long bitrate, long nowNanos) {
        if (!config.congestionWindow() || !transportFeedbackSeen
                || nowNanos - lastFeedbackNanos >= WINDOW_FEEDBACK_TIMEOUT_NANOS) {
            pushbackRatio = 1;
            return;
        }
        var fill = (double) history.bytesInFlight() / window(bitrate);
        if (fill > 1.5) {
            pushbackRatio *= 0.9;
        } else if (fill > 1) {
            pushbackRatio *= 0.95;
        } else if (fill < 0.1) {
            pushbackRatio = 1;
        } else {
            pushbackRatio = Math.min(1, pushbackRatio * 1.05);
        }
        pushbackRatio = Math.max(MIN_PUSHBACK_RATIO, pushbackRatio);
    }

    private Update recompute(long nowNanos, List<ProbeCluster> probes) {
        var estimate = estimate();
        updatePushback(estimate, nowNanos);
        return publish(estimate, nowNanos, probes);
    }

    /// {@return the update of an estimate with the current pushback ratio}; takes the new target when it changed.
    /// Called under the lock.
    private Update publish(long estimate, long nowNanos, List<ProbeCluster> probes) {
        var bitrate = Math.max(minBitrateBps, (long) (estimate * pushbackRatio));
        var stable = Math.min(bitrate, delayBased.linkCapacity().orElse(bitrate));
        stable = Math.max(stable, Math.min(minBitrateBps, bitrate));
        var pacing = Math.max(1, (long) (estimate * config.pacingFactor()));
        Optional<TargetBitrate> changed = Optional.empty();
        var lossRatio = lossBased.lossRatio();
        if (bitrate != target.bitsPerSecond() || stable != target.stableBitsPerSecond()
                || lossRatio != target.lossRatio() || rttNanos != target.rtt().toNanos()) {
            target = new TargetBitrate(bitrate, stable, lossRatio, Duration.ofNanos(rttNanos), nowNanos);
            targetSequence++;
            changed = Optional.of(target);
        }
        var congestedNow = updateCongestion(nowNanos);
        return new Update(List.copyOf(probes), pacing, bitrate, congestedNow, changed, targetSequence, listener);
    }

    /// Hands the pacer the rates, the congestion state and the probes of an update. Called under the lock, so the
    /// pacer always holds the state of the newest update: the pacer's own lock is the only one it takes, and it
    /// never calls back into the controller.
    private void applyPacing(Update update) {
        pacer.setPacingAndTarget(update.pacingRateBps(), update.targetBps());
        applyCongested(update.congested());
        update.probes().forEach(pacer::addProbe);
    }

    /// Hands the pacer a congestion state, with the time the window stops applying for want of feedback, that
    /// differs from the one it holds. Called under the lock.
    private void applyCongested(boolean congestedNow) {
        var until = congestedNow ? lastFeedbackNanos + WINDOW_FEEDBACK_TIMEOUT_NANOS : 0;
        if (congestedNow != pacerCongested || until != pacerCongestedUntil) {
            pacerCongested = congestedNow;
            pacerCongestedUntil = until;
            pacer.setCongested(congestedNow, until);
        }
    }

    /// Tells the listener of an update's target, outside the lock; a target older than one already told is
    /// skipped.
    private void notifyTarget(Update update) {
        if (update.target().isEmpty()) {
            return;
        }
        targetDelivery.offer(update);
    }

    /// Hands an update's target to the listener unless a newer one was already told. Called serially by
    /// [#targetDelivery], which also orders the accesses to [#deliveredSequence].
    private void deliverTarget(Update update) {
        if (update.sequence() <= deliveredSequence) {
            return;
        }
        deliveredSequence = update.sequence();
        var target = update.target().get();
        Diagnostics.congestionEstimate(logContext, target.bitsPerSecond(), target.stableBitsPerSecond(),
                target.lossRatio(), target.rtt());
        update.listener().accept(target);
    }
}
