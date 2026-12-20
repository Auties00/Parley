package com.github.auties00.parley.cc;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.session.PacketArrival;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/// A receive-side bandwidth estimator that reports its estimate to the sender in [Remb] messages, for senders that
/// do not use transport-wide congestion control.
///
/// It runs the delay-based half of GCC on the receiver: the `abs-send-time` header extension gives each packet's
/// departure time, packet groups' inter-arrival delay variation feeds the trendline filter and over-use detector,
/// and an AIMD controller whose decrease is based on the measured incoming rate produces the estimate. The estimate
/// is sent at least every [#REPORT_INTERVAL], and at once when it falls by more than [#DECREASE_REPORT_RATIO]. A
/// report lists the SSRCs heard within the last two seconds, at most [#MAX_SSRCS] of them, so a peer cannot grow the
/// generator's state by inventing sources.
///
/// # Threading
///
/// Every method may be called from any thread. The sink is called without the generator's lock held, serially.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-alvestrand-rmcat-remb-03 RTCP message for Receiver Estimated Maximum Bitrate
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/abs-send-time/README.md Absolute Send Time
public final class RembGenerator implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(RembGenerator.class);

    /// The diagnostic context of the generator, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("cc");

    /// The longest spacing of two reports: 1 s.
    public static final Duration REPORT_INTERVAL = Duration.ofSeconds(1);

    /// A fall of the estimate below this fraction of the last reported one is reported at once.
    public static final double DECREASE_REPORT_RATIO = 0.97;

    /// The lowest estimate reported: 10 kbit/s.
    public static final long MIN_BITRATE_BPS = 10_000;

    /// The highest estimate reported: 1 Gbit/s.
    static final long MAX_BITRATE_BPS = 1_000_000_000L;

    /// The window of the incoming rate measurement: 1 s.
    static final long RATE_WINDOW_NANOS = 1_000_000_000L;

    /// The incoming rate is trusted only after this much data, counted from the first packet or from the first one
    /// after a gap that emptied the rate window: 500 ms.
    static final long MIN_RATE_WINDOW_NANOS = 500_000_000L;

    /// The smallest spacing of two rate controller updates while not over-using: 100 ms.
    static final long UPDATE_INTERVAL_NANOS = 100_000_000L;

    /// A stream not seen for this long is left out of the reported SSRC list: 2 s.
    static final long SSRC_TIMEOUT_NANOS = 2_000_000_000L;

    /// The most SSRCs listed in a report; a new one past it replaces the one heard least recently.
    public static final int MAX_SSRCS = 64;

    /// A gap in arrivals after which the delay history is discarded: 2 s. A send time after a longer silence may
    /// have wrapped any number of times, so it cannot be compared with the send times heard before it.
    static final long STREAM_TIMEOUT_NANOS = 2_000_000_000L;

    /// The `abs-send-time` resolution: 6.18 fixed point seconds.
    private static final int ABS_SEND_TIME_FRACTION_BITS = 18;

    private final long senderSsrc;
    private final MonotonicClock clock;
    private final ReentrantLock lock;
    private final SerialDelivery<RtcpPacket> delivery;
    private final Condition wake;
    private final SequenceUnwrapper sendTimeUnwrapper;
    private final InterArrival interArrival;
    private TrendlineEstimator trendline;
    /// The arrival times of the packets of the rate window, a ring of [#incomingCount] entries from
    /// [#incomingHead], beside their sizes in [#incomingSizes].
    private long[] incomingTimes;
    private long[] incomingSizes;
    private int incomingHead;
    private int incomingCount;
    /// The SSRCs heard, the first [#ssrcCount] entries, beside when each was last heard in [#ssrcSeen].
    private final long[] ssrcs;
    private final long[] ssrcSeen;
    private int ssrcCount;
    /// The index in [#ssrcs] of the last packet's SSRC, which the next packet usually shares.
    private int lastSsrcIndex;
    private AimdRateController controller;
    private long incomingBytes;
    private long firstArrivalNanos;
    private boolean anyPacket;
    /// The arrival time of the last packet, valid once [#anyPacket] is set.
    private long lastArrivalNanos;
    private long lastUpdateNanos;
    private boolean updated;
    private long rttNanos;
    private long lastReportedBps;
    private long lastReportNanos;
    private boolean reported;
    private boolean closed;
    private boolean started;

    private RembGenerator(long senderSsrc, MonotonicClock clock, Consumer<? super RtcpPacket> sink) {
        this.senderSsrc = senderSsrc;
        this.clock = clock;
        this.lock = new ReentrantLock();
        this.delivery = new SerialDelivery<>(sink, LOGGER, "REMB sink failed");
        this.wake = lock.newCondition();
        this.sendTimeUnwrapper = new SequenceUnwrapper(24);
        this.interArrival = new InterArrival();
        this.trendline = new TrendlineEstimator();
        this.incomingTimes = new long[64];
        this.incomingSizes = new long[64];
        this.ssrcs = new long[MAX_SSRCS];
        this.ssrcSeen = new long[MAX_SSRCS];
        this.rttNanos = GoogleCongestionController.DEFAULT_RTT_NANOS;
    }

    /// Creates a generator.
    ///
    /// @param senderSsrc the SSRC REMB messages are sent from (the receiver's RTCP SSRC)
    /// @param clock      the clock arrival times are read on
    /// @param sink       where REMB messages go, typically the RTP session's RTCP sender
    /// @return the generator, with no thread running
    /// @throws IllegalArgumentException if `senderSsrc` is not an unsigned 32-bit value
    public static RembGenerator create(long senderSsrc, MonotonicClock clock, Consumer<? super RtcpPacket> sink) {
        Objects.requireNonNull(clock, "clock");
        Objects.requireNonNull(sink, "sink");
        checkSsrc(senderSsrc);
        return new RembGenerator(senderSsrc, clock, sink);
    }

    /// Records the arrival a session reports to its arrival observer, so the generator can be that observer; an
    /// arrival without an absolute send time is ignored.
    ///
    /// @param arrival the arrival
    /// @throws IllegalArgumentException if the SSRC of `arrival` is not an unsigned 32-bit value or its size is
    ///                                  negative
    public void onPacketReceived(PacketArrival arrival) {
        if (arrival.absSendTime().isPresent()) {
            onPacketReceived(arrival.ssrc(), arrival.absSendTime().getAsInt(), arrival.sizeBytes(),
                    arrival.arrivalNanos());
        }
    }

    /// Records the arrival of a packet carrying the `abs-send-time` header extension, and sends a REMB at once when
    /// the estimate dropped.
    ///
    /// @param ssrc         the SSRC of the packet
    /// @param absSendTime  the 24-bit extension value, seconds in 6.18 fixed point
    /// @param sizeBytes    the packet size, header included
    /// @param arrivalNanos the arrival time, on this generator's clock
    /// @throws IllegalArgumentException if `ssrc` is not an unsigned 32-bit value or `sizeBytes` is negative
    public void onPacketReceived(long ssrc, int absSendTime, int sizeBytes, long arrivalNanos) {
        checkSsrc(ssrc);
        if (sizeBytes < 0) {
            throw new IllegalArgumentException("sizeBytes must not be negative: " + sizeBytes);
        }
        boolean drain;
        lock.lock();
        try {
            heard(ssrc, arrivalNanos);
            if (!anyPacket) {
                anyPacket = true;
                firstArrivalNanos = arrivalNanos;
            } else {
                if (arrivalNanos - lastArrivalNanos > STREAM_TIMEOUT_NANOS) {
                    sendTimeUnwrapper.reset();
                    interArrival.reset();
                    trendline = new TrendlineEstimator();
                }
                expireIncoming(arrivalNanos);
                if (incomingCount == 0) {
                    // the rate window emptied, so the measurement restarts: dividing the bytes since the resumption
                    // by the full window would understate the rate
                    firstArrivalNanos = arrivalNanos;
                }
            }
            lastArrivalNanos = arrivalNanos;
            addIncoming(arrivalNanos, sizeBytes);
            var sendTime = sendTimeUnwrapper.unwrap(absSendTime & 0xFFFFFF);
            var sendNanos = (sendTime >> ABS_SEND_TIME_FRACTION_BITS) * 1_000_000_000L
                    + (((sendTime & ((1L << ABS_SEND_TIME_FRACTION_BITS) - 1)) * 1_000_000_000L) >> ABS_SEND_TIME_FRACTION_BITS);
            var deltas = interArrival.onPacket(sendNanos, arrivalNanos, sizeBytes);
            var usage = deltas.isPresent() ? trendline.update(deltas.get()) : trendline.state();
            drain = enqueue(maybeUpdate(usage, arrivalNanos, deltas.isPresent()));
        } finally {
            lock.unlock();
        }
        if (drain) {
            delivery.drain();
        }
    }

    /// Sends a REMB if the report interval elapsed since the last one.
    public void process() {
        var drain = false;
        lock.lock();
        try {
            var now = clock.nanos();
            if (controller != null && (!reported || now - lastReportNanos >= REPORT_INTERVAL.toNanos())) {
                drain = delivery.enqueue(reportLocked(now));
            }
        } finally {
            lock.unlock();
        }
        if (drain) {
            delivery.drain();
        }
    }

    /// Sets the round-trip time the rate controller's additive increase is sized by.
    ///
    /// @param rtt the round-trip time, positive, at most one day
    /// @throws IllegalArgumentException if `rtt` is not positive or longer than one day
    public void setRtt(Duration rtt) {
        Objects.requireNonNull(rtt, "rtt");
        if (rtt.isNegative() || rtt.isZero()) {
            throw new IllegalArgumentException("rtt must be positive: " + rtt);
        }
        Timeouts.checkSetting(rtt, "rtt");
        lock.lock();
        try {
            rttNanos = rtt.toNanos();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the current estimate, in bits per second, once enough data arrived to make one}
    ///
    /// It is the receive-side bandwidth estimate webrtc-stats reports as the candidate pair's
    /// `availableIncomingBitrate`.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/#candidatepair-dict* W3C Identifiers for WebRTC's Statistics API: RTCIceCandidatePairStats
    public OptionalLong currentEstimate() {
        lock.lock();
        try {
            return controller == null ? OptionalLong.empty() : OptionalLong.of(controller.estimate());
        } finally {
            lock.unlock();
        }
    }

    /// {@return the incoming rate over the last second, in bits per second}
    public long incomingBitrate() {
        lock.lock();
        try {
            expireIncoming(clock.nanos());
            return incomingBytes * 8;
        } finally {
            lock.unlock();
        }
    }

    /// Starts a thread of the [ParleyThreadRole#TIMER] role of `runtime` that sends due reports until [#close()].
    ///
    /// @param runtime the runtime the thread comes from
    /// @throws IllegalStateException if the thread was already started, the generator is closed, or the factory
    ///                               refuses to create the thread, which leaves the generator startable again
    public void start(ParleyRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime");
        start(runtime.threads(ParleyThreadRole.TIMER));
    }

    /// Starts a thread that sends due reports until [#close()].
    ///
    /// @param threadFactory the factory of the thread; one taken from a [ParleyRuntime] starts it from the runtime's
    ///                      [ParleyThreadRole#TIMER] role
    /// @throws IllegalStateException if the thread was already started, the generator is closed, or the factory
    ///                               refuses to create the thread, which leaves the generator startable again
    public void start(ThreadFactory threadFactory) {
        Objects.requireNonNull(threadFactory, "threadFactory");
        lock.lock();
        try {
            if (started || closed) {
                throw new IllegalStateException(closed ? "generator is closed" : "generator already started");
            }
            started = true;
        } finally {
            lock.unlock();
        }
        try {
            logContext.start(ParleyRuntime.roleThreads(threadFactory, ParleyThreadRole.TIMER), this::run);
        } catch (IllegalStateException refused) {
            lock.lock();
            try {
                started = false;
            } finally {
                lock.unlock();
            }
            throw refused;
        }
    }

    /// Stops the thread, if one runs. Idempotent.
    @Override
    public void close() {
        lock.lock();
        try {
            closed = true;
            wake.signalAll();
        } finally {
            lock.unlock();
        }
    }

    private Optional<Remb> maybeUpdate(BandwidthUsage usage, long nowNanos, boolean newSample) {
        if (nowNanos - firstArrivalNanos < MIN_RATE_WINDOW_NANOS) {
            return Optional.empty();
        }
        var incomingBps = incomingBytes * 8 * 1_000_000_000L / Math.min(RATE_WINDOW_NANOS, Math.max(1, nowNanos - firstArrivalNanos));
        if (controller == null) {
            controller = new AimdRateController(MIN_BITRATE_BPS, Math.max(MIN_BITRATE_BPS, incomingBps), MAX_BITRATE_BPS);
            // the thread waits for the first estimate without a deadline
            wake.signalAll();
            lastUpdateNanos = nowNanos;
            updated = true;
            return Optional.of(reportLocked(nowNanos));
        }
        if (!newSample) {
            return Optional.empty();
        }
        if (usage != BandwidthUsage.OVERUSING && updated && nowNanos - lastUpdateNanos < UPDATE_INTERVAL_NANOS) {
            return Optional.empty();
        }
        controller.update(usage, OptionalLong.of(incomingBps), rttNanos, nowNanos);
        lastUpdateNanos = nowNanos;
        updated = true;
        if (reported && controller.estimate() < DECREASE_REPORT_RATIO * lastReportedBps) {
            return Optional.of(reportLocked(nowNanos));
        }
        return Optional.empty();
    }

    private Remb reportLocked(long nowNanos) {
        var estimate = controller.estimate();
        lastReportedBps = estimate;
        lastReportNanos = nowNanos;
        reported = true;
        var kept = 0;
        for (var index = 0; index < ssrcCount; index++) {
            if (nowNanos - ssrcSeen[index] <= SSRC_TIMEOUT_NANOS) {
                ssrcs[kept] = ssrcs[index];
                ssrcSeen[kept] = ssrcSeen[index];
                kept++;
            }
        }
        ssrcCount = kept;
        lastSsrcIndex = 0;
        var list = new Long[kept];
        for (var index = 0; index < kept; index++) {
            list[index] = ssrcs[index];
        }
        Arrays.sort(list);
        return new Remb(senderSsrc, estimate, List.of(list));
    }

    /// Records when `ssrc` was last heard, without allocating once it is known. Called under the lock.
    private void heard(long ssrc, long arrivalNanos) {
        if (lastSsrcIndex < ssrcCount && ssrcs[lastSsrcIndex] == ssrc) {
            ssrcSeen[lastSsrcIndex] = arrivalNanos;
            return;
        }
        var stalest = 0;
        for (var index = 0; index < ssrcCount; index++) {
            if (ssrcs[index] == ssrc) {
                ssrcSeen[index] = arrivalNanos;
                lastSsrcIndex = index;
                return;
            }
            if (ssrcSeen[index] < ssrcSeen[stalest]) {
                stalest = index;
            }
        }
        var index = ssrcCount < MAX_SSRCS ? ssrcCount++ : stalest;
        ssrcs[index] = ssrc;
        ssrcSeen[index] = arrivalNanos;
        lastSsrcIndex = index;
    }

    /// Adds a packet to the rate window and drops the ones older than [#RATE_WINDOW_NANOS]. Called under the lock.
    private void addIncoming(long arrivalNanos, int sizeBytes) {
        if (incomingCount == incomingTimes.length) {
            var times = new long[incomingCount * 2];
            var sizes = new long[incomingCount * 2];
            for (var i = 0; i < incomingCount; i++) {
                times[i] = incomingTimes[(incomingHead + i) % incomingCount];
                sizes[i] = incomingSizes[(incomingHead + i) % incomingCount];
            }
            incomingTimes = times;
            incomingSizes = sizes;
            incomingHead = 0;
        }
        var tail = (incomingHead + incomingCount) % incomingTimes.length;
        incomingTimes[tail] = arrivalNanos;
        incomingSizes[tail] = sizeBytes;
        incomingCount++;
        incomingBytes += sizeBytes;
        expireIncoming(arrivalNanos);
    }

    /// Drops the packets of the rate window older than [#RATE_WINDOW_NANOS]. Called under the lock.
    private void expireIncoming(long nowNanos) {
        while (incomingCount > 0 && nowNanos - incomingTimes[incomingHead] > RATE_WINDOW_NANOS) {
            incomingBytes -= incomingSizes[incomingHead];
            incomingHead = (incomingHead + 1) % incomingTimes.length;
            incomingCount--;
        }
    }

    /// Queues a report, if any, for the sink; called under the lock, so reports reach the sink in the order they
    /// were made.
    ///
    /// @return whether the caller must drain the delivery after releasing the lock
    private boolean enqueue(Optional<Remb> report) {
        return report.isPresent() && delivery.enqueue(report.get());
    }

    /// Checks for a due report on a schedule that advances by one period per check, so the processing time and
    /// spurious wake-ups do not stretch it. Before the first estimate there is nothing to report, and the thread
    /// waits for it without a deadline, so a generator that receives nothing costs no wake-ups.
    private void run() {
        var period = REPORT_INTERVAL.toNanos() / 4;
        try {
            var next = clock.nanos() + period;
            while (true) {
                lock.lock();
                try {
                    if (!closed && controller == null) {
                        do {
                            wake.await();
                        } while (!closed && controller == null);
                        next = clock.nanos() + period;
                    }
                    while (true) {
                        if (closed) {
                            return;
                        }
                        var wait = next - clock.nanos();
                        if (wait <= 0) {
                            break;
                        }
                        wake.awaitNanos(Math.min(wait, period));
                    }
                } finally {
                    lock.unlock();
                }
                process();
                // a sink may leave its interrupt status set; nothing else interrupts this thread, close() signals it
                Thread.interrupted();
                next = TransportFeedbackGenerator.nextDeadline(next, period, clock.nanos());
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    private static void checkSsrc(long ssrc) {
        if (ssrc < 0 || ssrc > 0xFFFF_FFFFL) {
            throw new IllegalArgumentException("ssrc must be an unsigned 32-bit value: " + ssrc);
        }
    }
}
