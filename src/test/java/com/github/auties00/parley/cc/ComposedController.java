package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.SentPacket;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/// A congestion controller of the application's own, as the tests build one from the public pieces only: a pacer
/// from [Pacer#builder], the delay estimator of [InterArrival], [TrendlineEstimator] and [AimdRateController] on
/// transport-wide feedback, a [LossBasedController] fed by that feedback and by external loss, an [AlrDetector] over
/// the sent bytes, and reactions to every [CongestionSignal]: a send buffer above [#BUFFER_LIMIT] bytes counts as
/// over-use and holds the pacer, an external estimate caps the target.
///
/// It records what it saw, so the tests can check what reached it and from which thread.
public final class ComposedController implements CustomCongestionController {
    /// The send buffer level above which the controller treats the path as congested.
    public static final long BUFFER_LIMIT = 2_000;

    /// How long a deep send buffer holds the pacer unless a lower level releases it first: 1 s.
    public static final long HOLD_NANOS = 1_000_000_000L;

    private static final int RING = 1 << 16;

    private final CongestionConfig config;
    private final Pacer pacer;
    private final ReentrantLock lock = new ReentrantLock();
    private final ReentrantLock deliveryLock = new ReentrantLock();
    private final InterArrival interArrival;
    private final TrendlineEstimator trendline;
    private final AimdRateController delay;
    private final LossBasedController loss;
    private final AlrDetector alr;
    private final long[] sendNanos = new long[RING];
    private final int[] sizes = new int[RING];
    private final boolean[] outstanding = new boolean[RING];
    private long bytesInFlight;
    private long capBps = Long.MAX_VALUE;
    private long maxBps;
    private long rttNanos = 100_000_000L;
    private long referenceTime = Long.MIN_VALUE;
    private TargetBitrate target;
    private long targetSequence;
    private long deliveredSequence;

    /// The packets [#onPacketSent(SentPacket)] was told of.
    public final AtomicLong packetsSent = new AtomicLong();
    /// The packets the pacer sent as part of a probe, as [Pacer#currentProbe()] named them.
    public final AtomicLong probePackets = new AtomicLong();
    /// The transport-wide feedback messages received.
    public final AtomicLong feedbacks = new AtomicLong();
    /// The group comparisons the delay estimator made.
    public final AtomicLong delaySamples = new AtomicLong();
    /// Every state the delay detector reported, in order.
    public final List<BandwidthUsage> usages = new CopyOnWriteArrayList<>();
    /// Every send buffer level reported, in order.
    public final List<Long> bufferLevels = new CopyOnWriteArrayList<>();
    /// The reports of external loss, as `{expected, lost}`.
    public final List<long[]> externalLosses = new CopyOnWriteArrayList<>();
    /// The calls of [#setMaxBitrate(long)], in order.
    public final List<Long> ceilings = new CopyOnWriteArrayList<>();
    /// The calls of [#onRouteChanged()].
    public final AtomicInteger routeChanges = new AtomicInteger();
    /// The reception report batches received.
    public final AtomicLong receptionReports = new AtomicLong();
    /// Whether [#close()] ran.
    public volatile boolean closed;

    /// The settings of the blocks the controller is built from.
    public record Tuning(InterArrival.Parameters interArrival, TrendlineEstimator.Parameters trendline,
                         AimdRateController.Parameters aimd, LossBasedController.Parameters loss,
                         AlrDetector.Parameters alr) {
        /// Every block at its defaults.
        public static final Tuning DEFAULT = new Tuning(InterArrival.Parameters.DEFAULT,
                TrendlineEstimator.Parameters.DEFAULT, AimdRateController.Parameters.DEFAULT,
                LossBasedController.Parameters.DEFAULT, AlrDetector.Parameters.DEFAULT);
    }

    /// Creates a controller honouring `config`: its bounds, clock, thread factory and listeners.
    ///
    /// @param config the configuration
    public ComposedController(CongestionConfig config) {
        this(config, Tuning.DEFAULT);
    }

    /// Creates a controller honouring `config`, whose blocks run with `tuning`.
    ///
    /// @param config the configuration
    /// @param tuning the settings of the blocks
    public ComposedController(CongestionConfig config, Tuning tuning) {
        this.config = config;
        this.interArrival = new InterArrival(tuning.interArrival());
        this.trendline = new TrendlineEstimator(tuning.trendline());
        this.pacer = Pacer.builder(config.clock(), config.threadFactory())
                .pacingRate((long) (config.startBitrateBps() * config.pacingFactor()))
                .maxQueueTime(config.maxQueueTime())
                .paceAudio(config.paceAudio())
                .failureListener(config.failureListener())
                .build();
        this.delay = new AimdRateController(config.minBitrateBps(), config.startBitrateBps(), config.maxBitrateBps(),
                tuning.aimd());
        this.loss = new LossBasedController(config.minBitrateBps(), config.startBitrateBps(), config.maxBitrateBps(),
                tuning.loss());
        this.alr = new AlrDetector(config.startBitrateBps(), tuning.alr());
        this.maxBps = config.maxBitrateBps();
        this.target = new TargetBitrate(config.startBitrateBps(), config.startBitrateBps(), 0,
                Duration.ofNanos(rttNanos), config.clock().nanos());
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
            return bytesInFlight;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void setMaxBitrate(long maxBitrateBps) {
        if (maxBitrateBps <= 0) {
            throw new IllegalArgumentException("maxBitrateBps must be positive");
        }
        ceilings.add(maxBitrateBps);
        TargetBitrate changed;
        lock.lock();
        try {
            maxBps = maxBitrateBps;
            delay.setMaxBitrate(maxBitrateBps);
            loss.setMaxBitrate(maxBitrateBps);
            changed = recompute(config.clock().nanos());
        } finally {
            lock.unlock();
        }
        tell(changed);
    }

    @Override
    public void onRouteChanged() {
        routeChanges.incrementAndGet();
        lock.lock();
        try {
            interArrival.reset();
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void onPacketSent(SentPacket packet) {
        packetsSent.incrementAndGet();
        if (Pacer.currentProbe() != null) {
            probePackets.incrementAndGet();
        }
        lock.lock();
        try {
            alr.onBytesSent(packet.size(), packet.sendNanos());
            if (packet.hasTransportSequence()) {
                var index = packet.transportSequence();
                if (outstanding[index]) {
                    bytesInFlight -= sizes[index];
                }
                sendNanos[index] = packet.sendNanos();
                sizes[index] = packet.size();
                outstanding[index] = true;
                bytesInFlight += packet.size();
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
        feedbacks.incrementAndGet();
        TargetBitrate changed;
        lock.lock();
        try {
            var reference = feedback.referenceTime64ms() * 64_000_000L;
            if (referenceTime != Long.MIN_VALUE && reference < referenceTime) {
                reference = referenceTime;
            }
            referenceTime = reference;
            var scan = new Scan(reference);
            feedback.forEachResult(scan);
            if (scan.expected > 0) {
                loss.onLoss(scan.expected, scan.lost, rttNanos, arrivalNanos);
            }
            var usage = trendline.state();
            usages.add(usage);
            delay.update(usage, rttNanos, arrivalNanos);
            changed = recompute(arrivalNanos);
        } finally {
            lock.unlock();
        }
        tell(changed);
    }

    @Override
    public void onRemb(Remb remb, long arrivalNanos) {
        onExternalEstimate(remb.bitrateBps(), arrivalNanos);
    }

    @Override
    public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
        receptionReports.incrementAndGet();
        if (rttNanos > 0) {
            lock.lock();
            try {
                this.rttNanos = rttNanos;
            } finally {
                lock.unlock();
            }
        }
    }

    @Override
    public void onSendBufferLevel(long bytes, long nanos) {
        bufferLevels.add(bytes);
        TargetBitrate changed;
        lock.lock();
        try {
            if (bytes > BUFFER_LIMIT) {
                usages.add(BandwidthUsage.OVERUSING);
                delay.update(BandwidthUsage.OVERUSING, rttNanos, nanos);
                pacer.setCongested(true, nanos + HOLD_NANOS);
            } else {
                pacer.setCongested(false, 0);
            }
            changed = recompute(nanos);
        } finally {
            lock.unlock();
        }
        tell(changed);
    }

    @Override
    public void onExternalLoss(long expectedPackets, long lostPackets, long nanos) {
        externalLosses.add(new long[]{expectedPackets, lostPackets});
        TargetBitrate changed;
        lock.lock();
        try {
            loss.onLoss(expectedPackets, lostPackets, rttNanos, nanos);
            changed = recompute(nanos);
        } finally {
            lock.unlock();
        }
        tell(changed);
    }

    @Override
    public void onExternalEstimate(long bitsPerSecond, long nanos) {
        TargetBitrate changed;
        lock.lock();
        try {
            capBps = bitsPerSecond;
            changed = recompute(nanos);
        } finally {
            lock.unlock();
        }
        tell(changed);
    }

    @Override
    public void close() {
        closed = true;
        pacer.close();
    }

    /// {@return whether the sender is application-limited, as the controller's own detector sees it}
    public boolean applicationLimited() {
        lock.lock();
        try {
            return alr.inAlr();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the new target, or `null` when it did not change}; called under the lock.
    private TargetBitrate recompute(long nowNanos) {
        loss.capAt(delay.estimate());
        var bitrate = Math.clamp(Math.min(Math.min(delay.estimate(), loss.estimate()), capBps),
                Math.min(config.minBitrateBps(), maxBps), maxBps);
        pacer.setRates(Math.max(1, (long) (bitrate * config.pacingFactor())), 0);
        alr.setTargetBitrate(bitrate);
        if (bitrate == target.bitsPerSecond()) {
            return null;
        }
        target = new TargetBitrate(bitrate, bitrate, loss.lossRatio(), Duration.ofNanos(rttNanos), nowNanos);
        targetSequence++;
        return target;
    }

    /// Tells the listener of a new target outside the controller's lock, never an older one after a newer one.
    private void tell(TargetBitrate changed) {
        if (changed == null) {
            return;
        }
        deliveryLock.lock();
        try {
            long sequence;
            TargetBitrate newest;
            lock.lock();
            try {
                sequence = targetSequence;
                newest = target;
            } finally {
                lock.unlock();
            }
            if (sequence > deliveredSequence) {
                deliveredSequence = sequence;
                config.targetListener().accept(newest);
            }
        } finally {
            deliveryLock.unlock();
        }
    }

    /// Feeds the received packets of one feedback to the delay estimator, in feedback order; called under the lock.
    private final class Scan implements TransportFeedback.ResultVisitor {
        long arrivalNanos;
        long expected;
        long lost;

        Scan(long referenceNanos) {
            this.arrivalNanos = referenceNanos;
        }

        @Override
        public void received(int transportSequence, long receiveDeltaMicros) {
            arrivalNanos += receiveDeltaMicros * 1_000L;
            if (!outstanding[transportSequence]) {
                return;
            }
            outstanding[transportSequence] = false;
            bytesInFlight -= sizes[transportSequence];
            expected++;
            if (interArrival.onPacket(sendNanos[transportSequence], arrivalNanos, sizes[transportSequence])) {
                delaySamples.incrementAndGet();
                trendline.update(interArrival);
            }
        }

        @Override
        public void lost(int firstTransportSequence, int count) {
            for (var index = 0; index < count; index++) {
                var sequence = (firstTransportSequence + index) & 0xFFFF;
                if (outstanding[sequence]) {
                    outstanding[sequence] = false;
                    bytesInFlight -= sizes[sequence];
                    expected++;
                    lost++;
                }
            }
        }
    }
}
