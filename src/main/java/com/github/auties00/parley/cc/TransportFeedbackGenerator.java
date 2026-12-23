package com.github.auties00.parley.cc;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.PacketArrival;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/// The receive side of transport-wide congestion control: records the arrival time of every packet that carries the
/// `transport-wide-cc` header extension and reports them to the sender in [TransportFeedback] messages.
///
/// Each feedback covers the sequence numbers from the first one not yet reported to the highest one received, and
/// missing ones are reported lost. A packet that arrives after a feedback reported its sequence number lost is
/// reported again, as received, by the next feedback, which then starts at its sequence number and repeats the
/// results that follow it, so a sender that matches feedback against its history takes the loss back: a path that
/// reorders packets without losing them reports no loss. This holds for a packet at most [#BACK_WINDOW] later than
/// the first packet with a higher sequence number that was received, and at most [#MAX_PACKETS_PER_FEEDBACK]
/// sequence numbers behind the first one not yet reported, so a repeat costs at most one more feedback; a packet
/// later than that, or a duplicate, is ignored. The
/// arrival times are quantized to the 250 microsecond ticks of the wire format: the first received packet of a
/// feedback is relative to the reference time (in 64 ms units, the arrival of that packet rounded down) and every
/// later one to the previous received packet. A feedback ends early, and the next one continues, when a delta does
/// not fit the 16-bit signed tick count or the feedback reaches [#MAX_PACKETS_PER_FEEDBACK] packets.
///
/// Once [#start(ThreadFactory)] runs the generator's thread, feedback is sent on a fixed schedule whose interval
/// adapts to the incoming rate: the feedback is kept near [#FEEDBACK_SHARE] of the media rate, assuming
/// [#FEEDBACK_SIZE_BYTES] per message, within [#MIN_INTERVAL] and [#MAX_INTERVAL]; [#DEFAULT_INTERVAL] applies until
/// packet sizes have been reported for a second. [#setInterval(Duration)] fixes the interval instead. The owner
/// may also send at any time with [#sendFeedback()] or [#process()].
///
/// # Threading
///
/// Every method may be called from any thread. The sink is called without the generator's lock held, serially.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01 draft-holmer-rmcat-transport-wide-cc-extensions-01: RTP Extensions for Transport-wide Congestion Control
public final class TransportFeedbackGenerator implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(TransportFeedbackGenerator.class);

    /// The diagnostic context of the generator, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("cc");

    /// The interval before the incoming rate is known: 100 ms.
    public static final Duration DEFAULT_INTERVAL = Duration.ofMillis(100);

    /// The shortest adaptive interval: 50 ms.
    public static final Duration MIN_INTERVAL = Duration.ofMillis(50);

    /// The longest adaptive interval: 250 ms.
    public static final Duration MAX_INTERVAL = Duration.ofMillis(250);

    /// The share of the incoming rate the adaptive interval spends on feedback: 5%, the share RFC 3550 gives RTCP.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    public static final double FEEDBACK_SHARE = 0.05;

    /// The feedback size the adaptive interval assumes, with its IP, UDP and SRTCP overhead: 68 bytes, libwebrtc's
    /// estimate of a typical report.
    public static final int FEEDBACK_SIZE_BYTES = 68;

    /// The window the incoming rate is measured over.
    static final long RATE_WINDOW_NANOS = 1_000_000_000L;

    /// The most packets one feedback reports, which keeps the encoded message well under a typical MTU even when
    /// every delta needs two bytes.
    public static final int MAX_PACKETS_PER_FEEDBACK = 400;

    /// How much later than the first received packet with a higher sequence number a packet may arrive and still be
    /// reported again as received after a feedback reported it lost: 500 ms, the back window libwebrtc keeps
    /// arrivals for.
    public static final Duration BACK_WINDOW = Duration.ofMillis(500);

    /// [#BACK_WINDOW], in nanoseconds.
    private static final long BACK_WINDOW_NANOS = BACK_WINDOW.toNanos();

    /// The receive-delta tick of the wire format, in microseconds.
    static final long TICK_MICROS = 250;

    /// The reference time unit of the wire format, in microseconds.
    static final long REFERENCE_TIME_MICROS = 64_000;

    /// The furthest ahead of or behind the first unreported sequence number a packet may be before the generator
    /// assumes the sender restarted its counter, or kept sending through a long outage, and starts over.
    private static final long MAX_SEQUENCE_JUMP = 0x4000;

    /// The slots of the arrival ring, more than the [#MAX_SEQUENCE_JUMP] sequence numbers the unreported range spans.
    private static final int RING = 1 << 15;

    private final long senderSsrc;
    private final MonotonicClock clock;
    private final ReentrantLock lock;
    private final SerialDelivery<RtcpPacket> delivery;
    private final Condition wake;
    private final SequenceUnwrapper unwrapper;
    /// The arrival time of each recorded sequence number, by `sequence & (RING - 1)`.
    private final long[] arrivalAt;
    /// The unwrapped sequence number each slot of [#arrivalAt] holds, valid only when its [#epochAt] is [#epoch].
    private final long[] sequenceAt;
    /// The [#epoch] in which each slot of [#sequenceAt] was written, `0` for a slot never written: starting over
    /// moves to the next epoch, which empties every slot at once instead of clearing the ring.
    private final int[] epochAt;
    /// The current epoch, never `0`; guarded by [#lock].
    private int epoch = 1;
    /// Whether an arrival was recorded since the generator started or last started over.
    private boolean recorded;
    /// The lowest unwrapped sequence number recorded before the first feedback.
    private long lowest;
    /// The highest unwrapped sequence number recorded.
    private long highest;
    private long nextToReport;
    private boolean reportingStarted;
    private long mediaSsrc;
    private long epochNanos;
    private boolean epochSet;
    private int feedbackCount;
    private long intervalNanos;
    private boolean fixedInterval;
    /// The arrival times of the sized packets of the rate window, a ring of [#rateCount] entries from [#rateHead].
    private long[] rateTimes;
    /// The sizes of those packets.
    private long[] rateSizes;
    private int rateHead;
    private int rateCount;
    private long rateBytes;
    private long firstSizedArrivalNanos = Long.MIN_VALUE;
    private long lastFeedbackNanos;
    private boolean closed;
    private boolean started;
    /// Whether the thread waits, without a deadline, for the first arrival to report; the next recorded packet wakes
    /// it.
    private boolean idle;

    private TransportFeedbackGenerator(long senderSsrc, MonotonicClock clock, Consumer<? super RtcpPacket> sink) {
        this.senderSsrc = senderSsrc;
        this.clock = clock;
        this.lock = new ReentrantLock();
        this.delivery = new SerialDelivery<>(sink, LOGGER, "Transport feedback sink failed");
        this.wake = lock.newCondition();
        this.unwrapper = new SequenceUnwrapper(16);
        this.arrivalAt = new long[RING];
        this.sequenceAt = new long[RING];
        this.epochAt = new int[RING];
        this.intervalNanos = DEFAULT_INTERVAL.toNanos();
        this.rateTimes = new long[64];
        this.rateSizes = new long[64];
    }

    /// Creates a generator.
    ///
    /// @param senderSsrc the SSRC feedback is sent from (the receiver's RTCP SSRC)
    /// @param clock      the clock arrival times are read on
    /// @param sink       where feedback messages go, typically the RTP session's RTCP sender
    /// @return the generator, with no thread running
    /// @throws IllegalArgumentException if `senderSsrc` is not an unsigned 32-bit value
    public static TransportFeedbackGenerator create(long senderSsrc, MonotonicClock clock,
                                                    Consumer<? super RtcpPacket> sink) {
        Objects.requireNonNull(clock, "clock");
        Objects.requireNonNull(sink, "sink");
        checkSsrc(senderSsrc);
        return new TransportFeedbackGenerator(senderSsrc, clock, sink);
    }

    /// Records the arrival a session reports to its arrival observer, with the packet's size, so the generator can be
    /// that observer; an arrival without a transport-wide sequence number is ignored.
    ///
    /// @param arrival the arrival
    /// @throws IllegalArgumentException if the SSRC of `arrival` is not an unsigned 32-bit value or its size is
    ///                                  negative
    public void onPacketReceived(PacketArrival arrival) {
        if (arrival.transportSequence().isPresent()) {
            onPacketReceived(arrival.ssrc(), arrival.transportSequence().getAsInt(), arrival.sizeBytes(),
                    arrival.arrivalNanos());
        }
    }

    /// Records the arrival of a packet carrying a transport-wide sequence number.
    ///
    /// @param mediaSsrc         the SSRC of the packet; the first one seen is named as the media source of the feedback
    /// @param transportSequence the 16-bit sequence number from the header extension
    /// @param arrivalNanos      the arrival time, on this generator's clock
    /// @throws IllegalArgumentException if `mediaSsrc` is not an unsigned 32-bit value
    public void onPacketReceived(long mediaSsrc, int transportSequence, long arrivalNanos) {
        checkSsrc(mediaSsrc);
        lock.lock();
        try {
            record(transportSequence, mediaSsrc, arrivalNanos);
            wakeIdleLocked();
        } finally {
            lock.unlock();
        }
    }

    /// Records the arrival of a packet carrying a transport-wide sequence number, with its size, which the adaptive
    /// feedback interval is derived from.
    ///
    /// @param mediaSsrc         the SSRC of the packet; the first one seen is named as the media source of the feedback
    /// @param transportSequence the 16-bit sequence number from the header extension
    /// @param sizeBytes         the packet's size, headers included
    /// @param arrivalNanos      the arrival time, on this generator's clock
    /// @throws IllegalArgumentException if `mediaSsrc` is not an unsigned 32-bit value or `sizeBytes` is negative
    public void onPacketReceived(long mediaSsrc, int transportSequence, int sizeBytes, long arrivalNanos) {
        checkSsrc(mediaSsrc);
        if (sizeBytes < 0) {
            throw new IllegalArgumentException("sizeBytes cannot be negative: " + sizeBytes);
        }
        lock.lock();
        try {
            record(transportSequence, mediaSsrc, arrivalNanos);
            wakeIdleLocked();
            if (firstSizedArrivalNanos == Long.MIN_VALUE) {
                firstSizedArrivalNanos = arrivalNanos;
            }
            addRateSample(arrivalNanos, sizeBytes);
            if (!fixedInterval && arrivalNanos - firstSizedArrivalNanos >= RATE_WINDOW_NANOS) {
                intervalNanos = adaptiveInterval(rateBytes * 8 * 1_000_000_000L / RATE_WINDOW_NANOS);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Adds a sized arrival to the rate window and drops the samples that left it; the caller holds the lock.
    private void addRateSample(long arrivalNanos, int sizeBytes) {
        if (rateCount == rateTimes.length) {
            var times = new long[rateCount * 2];
            var sizes = new long[rateCount * 2];
            for (var i = 0; i < rateCount; i++) {
                times[i] = rateTimes[(rateHead + i) % rateCount];
                sizes[i] = rateSizes[(rateHead + i) % rateCount];
            }
            rateTimes = times;
            rateSizes = sizes;
            rateHead = 0;
        }
        var tail = (rateHead + rateCount) % rateTimes.length;
        rateTimes[tail] = arrivalNanos;
        rateSizes[tail] = sizeBytes;
        rateCount++;
        rateBytes += sizeBytes;
        while (rateCount > 0 && arrivalNanos - rateTimes[rateHead] > RATE_WINDOW_NANOS) {
            rateBytes -= rateSizes[rateHead];
            rateHead = (rateHead + 1) % rateTimes.length;
            rateCount--;
        }
    }

    /// {@return the feedback interval for an incoming rate, in nanoseconds}
    ///
    /// @param incomingBps the incoming rate, in bits per second
    static long adaptiveInterval(long incomingBps) {
        if (incomingBps <= 0) {
            return MAX_INTERVAL.toNanos();
        }
        var nanos = (long) (FEEDBACK_SIZE_BYTES * 8 * 1e9 / (FEEDBACK_SHARE * incomingBps));
        return Math.clamp(nanos, MIN_INTERVAL.toNanos(), MAX_INTERVAL.toNanos());
    }

    /// {@return the current feedback interval}
    public Duration interval() {
        lock.lock();
        try {
            return Duration.ofNanos(intervalNanos);
        } finally {
            lock.unlock();
        }
    }

    /// Wakes the thread when it waits for the first arrival to report; the caller holds the lock.
    private void wakeIdleLocked() {
        if (idle) {
            idle = false;
            wake.signal();
        }
    }

    /// {@return whether the next feedback round has an arrival to report} The caller holds the lock.
    private boolean hasPendingLocked() {
        return recorded && (!reportingStarted || nextToReport <= highest);
    }

    /// Records an arrival; the caller holds the lock.
    private void record(int transportSequence, long mediaSsrc, long arrivalNanos) {
        if (!epochSet) {
            epochSet = true;
            epochNanos = arrivalNanos;
            this.mediaSsrc = mediaSsrc;
            lastFeedbackNanos = arrivalNanos;
        }
        var sequence = unwrapper.unwrap(transportSequence & 0xFFFF);
        if (reportingStarted) {
            if (nextToReport - sequence > MAX_SEQUENCE_JUMP) {
                startOver();
                nextToReport = sequence;
            } else if (sequence < nextToReport) {
                if (!has(sequence) && reportAgain(sequence, arrivalNanos)) {
                    store(sequence, arrivalNanos);
                    nextToReport = sequence;
                }
                return;
            } else if (sequence - nextToReport > MAX_SEQUENCE_JUMP) {
                startOver();
                nextToReport = sequence;
            }
        } else if (recorded && (sequence > lowest + MAX_SEQUENCE_JUMP || sequence < highest - MAX_SEQUENCE_JUMP)) {
            startOver();
        }
        if (has(sequence)) {
            return;
        }
        store(sequence, arrivalNanos);
        if (!recorded) {
            recorded = true;
            lowest = sequence;
            highest = sequence;
        } else {
            lowest = Math.min(lowest, sequence);
            highest = Math.max(highest, sequence);
        }
    }

    /// Writes the arrival of an unwrapped sequence number into the ring; the caller holds the lock.
    private void store(long sequence, long arrivalNanos) {
        var slot = (int) (sequence & (RING - 1));
        sequenceAt[slot] = sequence;
        epochAt[slot] = epoch;
        arrivalAt[slot] = arrivalNanos;
    }

    /// {@return whether a packet that arrived after a feedback covered its unwrapped sequence number, which no
    /// feedback reported received, is reported again: when it is at most [#MAX_PACKETS_PER_FEEDBACK] behind the
    /// first sequence number not yet reported and at most [#BACK_WINDOW] later than the first received packet with
    /// a higher sequence number} The caller holds the lock.
    private boolean reportAgain(long sequence, long arrivalNanos) {
        if (nextToReport - sequence > MAX_PACKETS_PER_FEEDBACK) {
            return false;
        }
        for (var later = sequence + 1; later <= highest; later++) {
            if (has(later)) {
                return arrivalNanos - arrivalAt[(int) (later & (RING - 1))] <= BACK_WINDOW_NANOS;
            }
        }
        return false;
    }

    /// Forgets every recorded arrival, after the sender restarted its counter, in constant time: a peer whose
    /// sequence numbers jump on every packet would otherwise have the ring cleared per packet. The caller holds the
    /// lock.
    private void startOver() {
        if (++epoch == 0) {
            // Once every 2^32 restarts the epoch wraps, and only then are the slots cleared, so none written in an
            // earlier epoch with the same number can match
            Arrays.fill(epochAt, 0);
            epoch = 1;
        }
        recorded = false;
    }

    /// {@return whether an arrival is recorded for an unwrapped sequence number}
    private boolean has(long sequence) {
        var slot = (int) (sequence & (RING - 1));
        return epochAt[slot] == epoch && sequenceAt[slot] == sequence;
    }

    /// Sends feedback about every packet received since the last feedback, now; nothing is sent when there is
    /// nothing to report.
    public void sendFeedback() {
        boolean drain;
        lock.lock();
        try {
            drain = delivery.enqueueAll(buildLocked());
            lastFeedbackNanos = clock.nanos();
        } finally {
            lock.unlock();
        }
        if (drain) {
            delivery.drain();
        }
    }

    /// Sends feedback if the feedback interval has elapsed since the last one.
    public void process() {
        boolean drain;
        lock.lock();
        try {
            var now = clock.nanos();
            if (now - lastFeedbackNanos < intervalNanos) {
                return;
            }
            drain = delivery.enqueueAll(buildLocked());
            lastFeedbackNanos = now;
        } finally {
            lock.unlock();
        }
        if (drain) {
            delivery.drain();
        }
    }

    /// Fixes the feedback interval, ending its adaptation to the incoming rate.
    ///
    /// @param interval the interval, positive, at most one day
    /// @throws IllegalArgumentException if `interval` is not positive or longer than one day
    public void setInterval(Duration interval) {
        Objects.requireNonNull(interval, "interval");
        if (interval.isNegative() || interval.isZero()) {
            throw new IllegalArgumentException("interval must be positive: " + interval);
        }
        Timeouts.checkSetting(interval, "interval");
        lock.lock();
        try {
            intervalNanos = interval.toNanos();
            fixedInterval = true;
            wake.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /// Starts a thread of the [ParleyThreadRole#TIMER] role of `runtime` that sends feedback every interval until [#close()].
    ///
    /// @param runtime the runtime the thread comes from
    /// @throws IllegalStateException if the thread was already started, the generator is closed, or the factory
    ///                               refuses to create the thread, which leaves the generator startable again
    public void start(ParleyRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime");
        start(runtime.threads(ParleyThreadRole.TIMER));
    }

    /// Starts a thread that sends feedback every interval until [#close()].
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
            ContextThreads.start(logContext, ParleyRuntime.roleThreads(threadFactory, ParleyThreadRole.TIMER),
                    this::run);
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

    /// Stops the thread, if one runs. Idempotent; packets recorded afterwards are still reported by explicit calls.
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

    /// Sends feedback on a schedule that advances by one interval per message, so the build-and-send time and
    /// spurious wake-ups do not stretch the period; after a stall longer than an interval the schedule restarts from
    /// the current time. While there is no arrival to report the thread waits without a deadline, so a generator
    /// that receives nothing costs no wake-ups; the first arrival after such a wait is reported one interval later.
    private void run() {
        try {
            long next;
            lock.lock();
            try {
                next = clock.nanos() + intervalNanos;
            } finally {
                lock.unlock();
            }
            while (true) {
                lock.lock();
                try {
                    if (!closed && !hasPendingLocked()) {
                        do {
                            idle = true;
                            wake.await();
                        } while (!closed && !hasPendingLocked());
                        idle = false;
                        next = clock.nanos() + intervalNanos;
                    }
                    while (true) {
                        if (closed) {
                            return;
                        }
                        var wait = next - clock.nanos();
                        if (wait <= 0) {
                            break;
                        }
                        wake.awaitNanos(Math.min(wait, intervalNanos));
                    }
                } finally {
                    lock.unlock();
                }
                sendFeedback();
                // a sink may leave its interrupt status set; nothing else interrupts this thread, close() signals it
                Thread.interrupted();
                lock.lock();
                try {
                    next = nextDeadline(next, intervalNanos, clock.nanos());
                } finally {
                    lock.unlock();
                }
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    /// {@return the deadline after `previous`: one interval later, or one interval after `now` when the schedule
    /// fell more than an interval behind}
    static long nextDeadline(long previous, long intervalNanos, long now) {
        var next = previous + intervalNanos;
        return now - next > intervalNanos ? now + intervalNanos : next;
    }

    private List<TransportFeedback> buildLocked() {
        var result = new ArrayList<TransportFeedback>();
        if (!recorded) {
            return result;
        }
        if (!reportingStarted) {
            reportingStarted = true;
            nextToReport = lowest;
        }
        while (nextToReport <= highest) {
            var first = nextToReport;
            while (first <= highest && !has(first)) {
                first++;
            }
            if (first > highest) {
                break;
            }
            var firstMicros = micros(arrivalAt[(int) (first & (RING - 1))]);
            var referenceUnits = Math.floorDiv(firstMicros, REFERENCE_TIME_MICROS);
            var previousTicks = Math.floorDiv(referenceUnits * REFERENCE_TIME_MICROS, TICK_MICROS);
            var base = nextToReport;
            var builder = TransportFeedback.builder(senderSsrc, mediaSsrc, (int) (base & 0xFFFF),
                    referenceUnits & 0xFFFFFF, feedbackCount);
            // Losses are appended only once a received packet follows them, so a feedback never ends in losses; the
            // losses before the first received packet are reported whatever their number (a run-length chunk holds
            // 8191), or a burst of more than a feedback's worth would hold back every later feedback
            var pendingLost = 0;
            var end = base;
            for (var sequence = base; sequence <= highest
                    && (builder.size() == 0 || builder.size() + pendingLost < MAX_PACKETS_PER_FEEDBACK);
                 sequence++) {
                if (!has(sequence)) {
                    pendingLost++;
                    continue;
                }
                var ticks = Math.floorDiv(micros(arrivalAt[(int) (sequence & (RING - 1))]), TICK_MICROS);
                var delta = ticks - previousTicks;
                if (delta < Short.MIN_VALUE || delta > Short.MAX_VALUE) {
                    break;
                }
                previousTicks = ticks;
                builder.lost(pendingLost).received(delta * TICK_MICROS);
                pendingLost = 0;
                end = sequence + 1;
            }
            if (builder.size() == 0) {
                break;
            }
            result.add(builder.build());
            feedbackCount = (feedbackCount + 1) & 0xFF;
            nextToReport = end;
        }
        return result;
    }

    private long micros(long arrivalNanos) {
        return Math.floorDiv(arrivalNanos - epochNanos, 1_000L) + REFERENCE_TIME_MICROS;
    }

    private static void checkSsrc(long ssrc) {
        if (ssrc < 0 || ssrc > 0xFFFF_FFFFL) {
            throw new IllegalArgumentException("ssrc must be an unsigned 32-bit value: " + ssrc);
        }
    }
}
