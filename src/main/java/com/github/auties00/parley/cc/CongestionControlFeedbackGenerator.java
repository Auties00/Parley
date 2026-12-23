package com.github.auties00.parley.cc;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.session.PacketArrival;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/// The receive side of RFC 8888 congestion control feedback, the standard alternative to transport-wide feedback a
/// session uses when `a=rtcp-fb:* ack ccfb` was negotiated: records the arrival time of every RTP packet by SSRC and
/// sequence number and reports them to the sender in [CongestionControlFeedback] messages.
///
/// Each feedback covers, per SSRC, the sequence numbers from the first one not yet reported to the highest one
/// received; missing ones are reported not received, at most [#MAX_LOST_RUN] in a row. A packet that arrives after its
/// sequence number was reported not received, at most [#MAX_REORDER] numbers behind the first one not yet reported, is
/// reported received by the next feedback, whose report for the SSRC then starts at it and repeats the numbers after it
/// with what earlier reports said of them: RFC 8888 section 3.1 calls for such overlapping reports when packets are
/// reordered across a report boundary. A packet further behind is ignored. Arrival times travel as offsets before the
/// report timestamp in units of `1/1024` second; an arrival too old for the 13-bit offset is reported received with the
/// over-range value, and one later than the report timestamp (an arrival time passed in ahead of the generator's clock)
/// with the unavailable value. The report timestamp is the middle 32 bits of the NTP time of the report, rounded up,
/// read from the wall clock the session's sender reports use, while arrival offsets are measured on the monotonic
/// clock, so a step of the wall clock moves the report timestamp but never the offsets. One message reports at most
/// [#MAX_METRICS_PER_FEEDBACK] packets and encodes to at most the length of a message reporting that many packets of
/// one SSRC, however many SSRCs it reports; more go in further messages of the same round.
///
/// The SSRCs tracked are bounded by [#MAX_SSRCS], the sequence numbers each keeps by [#MAX_WINDOW] and the arrival
/// slots of all of them together by [#MAX_RING_SLOTS], so a peer cannot grow the generator's state by inventing
/// sources or jumping its sequence numbers. A new SSRC past the bound takes the place of one that was heard nothing
/// for [#IDLE_TIMEOUT] and has nothing left to report; while there is none, its packets are not reported. An SSRC
/// whose window would need more slots than the budget has left starts its window over at the packet, as it does
/// after a jump past [#MAX_WINDOW].
///
/// Feedback is sent every [#DEFAULT_INTERVAL] once [#start(ThreadFactory)] runs the generator's thread, or whenever
/// the owner calls [#sendFeedback()].
///
/// # Threading
///
/// Every method may be called from any thread. The sink is called without the generator's lock held, serially.
///
/// @implNote This implementation reports every packet as not ECN-capable (`ECN = 00`): the JDK's datagram sockets
/// do not expose the ECN bits of received packets, so the sender's congestion controller works from arrival times
/// and losses alone.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
public final class CongestionControlFeedbackGenerator implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(CongestionControlFeedbackGenerator.class);

    /// The diagnostic context of the generator, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("cc");

    /// The feedback interval: 100 ms, which RFC 8888 section 2 puts within the range of one report per frame to one
    /// per round trip.
    public static final Duration DEFAULT_INTERVAL = Duration.ofMillis(100);

    /// The most packets one feedback message reports, which keeps the encoded message well under a typical MTU.
    public static final int MAX_METRICS_PER_FEEDBACK = 500;

    /// The encoded length of a message without stream reports: the RTCP header, the sender SSRC and the report
    /// timestamp.
    private static final int EMPTY_FEEDBACK_LENGTH = 12;

    /// The encoded length of a stream report header: the SSRC, the begin sequence number and the metric count.
    private static final int STREAM_REPORT_HEADER_LENGTH = 8;

    /// The most bytes one feedback message encodes to: a message reporting [#MAX_METRICS_PER_FEEDBACK] packets of one
    /// SSRC, so a message reporting many SSRCs, each of whose reports costs a header and padding, stays as small.
    private static final int MAX_FEEDBACK_LENGTH = EMPTY_FEEDBACK_LENGTH + STREAM_REPORT_HEADER_LENGTH
            + 2 * MAX_METRICS_PER_FEEDBACK;

    /// The most SSRCs whose arrivals are tracked at once: room for every source of a large conference on one
    /// transport, with their retransmission and FEC streams.
    public static final int MAX_SSRCS = 1024;

    /// How long an SSRC must have been heard nothing before a new SSRC may take its place.
    public static final Duration IDLE_TIMEOUT = Duration.ofSeconds(2);

    /// The most sequence numbers one SSRC keeps from the first one not yet reported to the highest one received; a
    /// packet further ahead, or once a feedback was sent further behind the first number not yet reported, means the
    /// sender restarted its counter or kept sending through a long outage, and that SSRC starts over from it.
    public static final int MAX_WINDOW = 0x4000;

    /// The most arrival slots the rings of all SSRCs hold together beyond the few hundred each starts with: as many as
    /// 64 SSRCs at the full [#MAX_WINDOW].
    public static final int MAX_RING_SLOTS = 64 * MAX_WINDOW;

    /// How far behind the first sequence number not yet reported a packet may arrive and still be reported received:
    /// further reports of an SSRC repeat at most this many numbers.
    public static final int MAX_REORDER = 256;

    /// The most consecutive sequence numbers one feedback reports not received for an SSRC: the rest of a longer run
    /// goes unreported and the report resumes at the next arrival, so the feedback a round sends stays within a few
    /// hundred bytes per packet received whatever the gaps between the sequence numbers.
    public static final int MAX_LOST_RUN = 256;

    /// The ring an SSRC starts with, doubled up to [#MAX_WINDOW] while its window needs more.
    private static final int INITIAL_RING = 256;

    /// The [Stream#lateFrom] of a stream no late packet arrived on since its last report.
    private static final long NO_LATE = Long.MAX_VALUE;

    /// [#IDLE_TIMEOUT] in nanoseconds.
    private static final long IDLE_NANOS = IDLE_TIMEOUT.toNanos();

    /// The arrival time a ring slot holds when its sequence number has not arrived.
    private static final long ABSENT = Long.MIN_VALUE;

    /// The arrival state of one SSRC: the arrival times of the window from [#low] to [#high] in a ring indexed by
    /// unwrapped sequence number, so recording a packet is a store with no allocation. Every slot outside the window
    /// reads [#ABSENT]: a slot holds a value only while its [#epochs] entry is the stream's [#epoch], so restarting
    /// the window empties the ring in constant time.
    private final class Stream {
        /// The index of the stream in [#streams].
        final int index;
        long ssrc;
        SequenceUnwrapper unwrapper = new SequenceUnwrapper(16);
        long[] arrivals = new long[INITIAL_RING];
        /// The [#epoch] in which each slot of [#arrivals] was written, `0` for a slot never written.
        int[] epochs = new int[INITIAL_RING];
        /// The current epoch, never `0`.
        int epoch = 1;
        /// The first sequence number not yet reported once reporting started, before it the lowest one received.
        long low;
        /// The highest sequence number received; below [#low] when nothing waits to be reported.
        long high = -1;
        boolean reportingStarted;
        long lastArrivalNanos;
        /// The arrivals of the reported sequence numbers from [#recentFrom] to [#low], indexed by sequence number
        /// modulo [#MAX_REORDER], so a late packet can be reported again with them.
        final long[] recent = new long[MAX_REORDER];
        /// Whether a feedback reported each sequence number of [#recent] not received the first time it reported it,
        /// indexed like [#recent]: a number past [#MAX_LOST_RUN] in a run was never reported, so its late arrival is
        /// not a recovery.
        final boolean[] recentLost = new boolean[MAX_REORDER];
        /// The first sequence number [#recent] holds, at least [#low] minus [#MAX_REORDER].
        long recentFrom;
        /// The lowest sequence number below [#low] that arrived after it was reported, or [#NO_LATE].
        long lateFrom = NO_LATE;
        /// The sequence numbers of the SSRC a feedback reported not received the first time it reported them.
        long reportedLost;
        /// The sequence numbers among [#reportedLost] a later feedback reported received.
        long reportedRecovered;
        /// The packets recorded by [#recordLate(long, long)] since the last feedback, which the next one reports
        /// received after an earlier one reported them not received.
        long lateRecorded;

        Stream(int index, long ssrc) {
            this.index = index;
            this.ssrc = ssrc;
        }

        /// Starts the stream over for another SSRC, keeping its rings.
        void reuse(long ssrc) {
            this.ssrc = ssrc;
            this.unwrapper = new SequenceUnwrapper(16);
            this.reportingStarted = false;
            this.reportedLost = 0;
            this.reportedRecovered = 0;
            this.lateRecorded = 0;
            restartAt(0);
        }

        boolean isEmpty() {
            return high < low;
        }

        /// {@return whether the next feedback has something to report: a number not yet reported or a late packet}
        boolean hasPending() {
            return high >= low || lateFrom != NO_LATE;
        }

        /// {@return the arrival of a reported or unreported sequence number from [#recentFrom] on, or [#ABSENT]}
        long reportedArrival(long sequence) {
            return sequence < low ? recent[(int) (sequence & (MAX_REORDER - 1))] : arrival(sequence);
        }

        /// Records a packet that arrived after its sequence number, below [#low], was reported or skipped; ignored
        /// when it is older than [#recentFrom] or arrived before. Only a number a feedback reported not received
        /// counts as recovered.
        void recordLate(long sequence, long arrivalNanos) {
            if (sequence < recentFrom) {
                return;
            }
            var slot = (int) (sequence & (MAX_REORDER - 1));
            if (recent[slot] != ABSENT) {
                return;
            }
            recent[slot] = arrivalNanos;
            lateFrom = Math.min(lateFrom, sequence);
            if (recentLost[slot]) {
                lateRecorded++;
            }
        }

        /// Notes whether the first feedback to cover `sequence`, at or above [#low], reported it not received.
        void markReported(long sequence, boolean lost) {
            if (sequence >= low) {
                recentLost[(int) (sequence & (MAX_REORDER - 1))] = lost;
            }
        }

        long arrival(long sequence) {
            var slot = (int) (sequence & (arrivals.length - 1));
            return epochs[slot] == epoch ? arrivals[slot] : ABSENT;
        }

        /// Records an arrival whose window stays within [#MAX_WINDOW]; a repeated sequence number keeps the first
        /// arrival. A window the slot budget cannot hold starts over at `sequence`.
        void record(long sequence, long arrivalNanos) {
            if (isEmpty()) {
                var from = reportingStarted ? low : sequence;
                if (!grow(sequence - from + 1)) {
                    from = sequence;
                }
                low = from;
                high = sequence;
            } else if (sequence < low) {
                if (!grow(high - sequence + 1)) {
                    restartAt(sequence);
                    high = sequence;
                }
                low = sequence;
            } else if (sequence > high) {
                if (!grow(sequence - low + 1)) {
                    restartAt(sequence);
                }
                high = sequence;
            } else if (arrival(sequence) != ABSENT) {
                return;
            }
            var slot = (int) (sequence & (arrivals.length - 1));
            arrivals[slot] = arrivalNanos;
            epochs[slot] = epoch;
        }

        /// Moves the sequence numbers below `next`, which were reported, out of the window, keeping the arrivals of
        /// the last [#MAX_REORDER] of them in [#recent].
        void reported(long next) {
            var recentStart = next - MAX_REORDER;
            for (var sequence = low; sequence < next; sequence++) {
                var slot = (int) (sequence & (arrivals.length - 1));
                if (sequence >= recentStart) {
                    recent[(int) (sequence & (MAX_REORDER - 1))] = arrival(sequence);
                }
                arrivals[slot] = ABSENT;
            }
            recentFrom = Math.max(recentFrom, recentStart);
            low = next;
            lateFrom = NO_LATE;
        }

        /// Forgets every arrival and starts the window at `sequence`, in constant time: a peer whose sequence numbers
        /// jump by the whole window on every packet would otherwise have the ring cleared per packet.
        void restartAt(long sequence) {
            if (++epoch == 0) {
                // Once every 2^32 restarts the epoch wraps, and only then are the slots cleared, so none written in an
                // earlier epoch with the same number can match
                Arrays.fill(epochs, 0);
                epoch = 1;
            }
            low = sequence;
            high = sequence - 1;
            recentFrom = sequence;
            lateFrom = NO_LATE;
            lateRecorded = 0;
        }

        /// Grows the ring to hold a window of `window` sequence numbers, keeping the current one.
        ///
        /// @return whether the ring holds the window: `false` when growing it would pass [#MAX_RING_SLOTS]
        private boolean grow(long window) {
            if (window <= arrivals.length) {
                return true;
            }
            var capacity = arrivals.length;
            while (capacity < window) {
                capacity <<= 1;
            }
            if (ringSlots + capacity - arrivals.length > MAX_RING_SLOTS) {
                return false;
            }
            ringSlots += capacity - arrivals.length;
            var grown = new long[capacity];
            var grownEpochs = new int[capacity];
            for (var sequence = low; sequence <= high; sequence++) {
                var slot = (int) (sequence & (capacity - 1));
                grown[slot] = arrival(sequence);
                grownEpochs[slot] = epoch;
            }
            arrivals = grown;
            epochs = grownEpochs;
            return true;
        }
    }

    private final long senderSsrc;
    private final MonotonicClock clock;
    /// The clock the report timestamp is read from, the one the session's sender reports take NTP times from.
    private final InstantSource wallClock;
    private final ReentrantLock lock;
    private final SerialDelivery<RtcpPacket> delivery;
    private final Condition wake;
    /// The tracked SSRCs, the first [#streamCount] of them allocated.
    private final Stream[] streams;
    private int streamCount;
    /// The index in [#streams] of each tracked SSRC.
    private final SsrcIndex streamIndex;
    /// The arrival slots the rings of [#streams] hold together beyond the [#INITIAL_RING] each starts with, at most
    /// [#MAX_RING_SLOTS].
    private long ringSlots;
    /// The state of the last packet's SSRC, which the next packet usually shares.
    private Stream lastStream;
    /// The arrival time before which no stream can take a new SSRC, learnt by the last search for one that found
    /// none, so an SSRC past the bound does not search again on every packet; reset by each feedback round, which
    /// empties the streams.
    private long noFreeStreamBefore = Long.MIN_VALUE;
    private final long intervalNanos;
    private boolean closed;
    private boolean started;
    /// Whether the thread waits, without a deadline, for the first arrival to report; the next recorded packet wakes
    /// it.
    private boolean idle;

    private CongestionControlFeedbackGenerator(long senderSsrc, MonotonicClock clock, InstantSource wallClock,
                                               Consumer<? super RtcpPacket> sink, Duration interval) {
        this.senderSsrc = senderSsrc;
        this.clock = clock;
        this.wallClock = wallClock;
        this.lock = new ReentrantLock();
        this.delivery = new SerialDelivery<>(sink, LOGGER, "Congestion control feedback sink failed");
        this.wake = lock.newCondition();
        this.streams = new Stream[MAX_SSRCS];
        this.streamIndex = new SsrcIndex(MAX_SSRCS);
        this.intervalNanos = interval.toNanos();
    }

    /// Creates a generator that reports every [#DEFAULT_INTERVAL] and reads its report timestamps from the system
    /// clock, the default wall clock of an RTP session.
    ///
    /// @param senderSsrc the SSRC feedback is sent from (the receiver's RTCP SSRC)
    /// @param clock      the clock arrival times are read on
    /// @param sink       where feedback messages go, typically the RTP session's RTCP sender
    /// @return the generator, with no thread running
    /// @throws IllegalArgumentException if `senderSsrc` is not an unsigned 32-bit value
    public static CongestionControlFeedbackGenerator create(long senderSsrc, MonotonicClock clock,
                                                            Consumer<? super RtcpPacket> sink) {
        return create(senderSsrc, clock, InstantSource.system(), sink, DEFAULT_INTERVAL);
    }

    /// Creates a generator that reads its report timestamps from the system clock, the default wall clock of an RTP
    /// session.
    ///
    /// @param senderSsrc the SSRC feedback is sent from (the receiver's RTCP SSRC)
    /// @param clock      the clock arrival times are read on
    /// @param sink       where feedback messages go
    /// @param interval   the feedback interval, positive, at most one day
    /// @return the generator, with no thread running
    /// @throws IllegalArgumentException if `senderSsrc` is not an unsigned 32-bit value, or `interval` is not positive
    ///                                  or longer than one day
    public static CongestionControlFeedbackGenerator create(long senderSsrc, MonotonicClock clock,
                                                            Consumer<? super RtcpPacket> sink, Duration interval) {
        return create(senderSsrc, clock, InstantSource.system(), sink, interval);
    }

    /// Creates a generator.
    ///
    /// @param senderSsrc the SSRC feedback is sent from (the receiver's RTCP SSRC)
    /// @param clock      the clock arrival times are read on
    /// @param wallClock  the clock report timestamps are read from, which RFC 8888 requires to be the one the NTP
    ///                   timestamps of the receiver's sender reports come from (`RtpSession.wallClock()`)
    /// @param sink       where feedback messages go
    /// @param interval   the feedback interval, positive, at most one day
    /// @return the generator, with no thread running
    /// @throws IllegalArgumentException if `senderSsrc` is not an unsigned 32-bit value, or `interval` is not positive
    ///                                  or longer than one day
    public static CongestionControlFeedbackGenerator create(long senderSsrc, MonotonicClock clock,
                                                            InstantSource wallClock,
                                                            Consumer<? super RtcpPacket> sink, Duration interval) {
        Objects.requireNonNull(clock, "clock");
        Objects.requireNonNull(wallClock, "wallClock");
        Objects.requireNonNull(sink, "sink");
        Objects.requireNonNull(interval, "interval");
        checkSsrc(senderSsrc);
        if (interval.isNegative() || interval.isZero()) {
            throw new IllegalArgumentException("interval must be positive: " + interval);
        }
        Timeouts.checkSetting(interval, "interval");
        return new CongestionControlFeedbackGenerator(senderSsrc, clock, wallClock, sink, interval);
    }

    /// Records the arrival a session reports to its arrival observer, so the generator can be that observer.
    ///
    /// @param arrival the arrival
    /// @throws IllegalArgumentException if the SSRC of `arrival` is not an unsigned 32-bit value
    public void onPacketReceived(PacketArrival arrival) {
        onPacketReceived(arrival.ssrc(), arrival.sequence(), arrival.arrivalNanos());
    }

    /// Records the arrival of an RTP packet.
    ///
    /// @param ssrc         the packet's SSRC
    /// @param sequence     the packet's RTP sequence number
    /// @param arrivalNanos the arrival time, on this generator's clock
    /// @throws IllegalArgumentException if `ssrc` is not an unsigned 32-bit value
    public void onPacketReceived(long ssrc, int sequence, long arrivalNanos) {
        checkSsrc(ssrc);
        lock.lock();
        try {
            var stream = streamOf(ssrc, arrivalNanos);
            if (stream == null) {
                return;
            }
            stream.lastArrivalNanos = arrivalNanos;
            var unwrapped = stream.unwrapper.unwrap(sequence & 0xFFFF);
            if (stream.reportingStarted) {
                if (stream.low - unwrapped >= MAX_WINDOW) {
                    stream.restartAt(unwrapped);
                } else if (unwrapped < stream.low) {
                    stream.recordLate(unwrapped, arrivalNanos);
                    return;
                } else if (unwrapped - stream.low >= MAX_WINDOW) {
                    stream.restartAt(unwrapped);
                }
            } else if (!stream.isEmpty()) {
                if (unwrapped - stream.low >= MAX_WINDOW) {
                    stream.restartAt(unwrapped);
                } else if (stream.high - unwrapped >= MAX_WINDOW) {
                    return;
                }
            }
            stream.record(unwrapped, arrivalNanos);
        } finally {
            if (idle) {
                idle = false;
                wake.signal();
            }
            lock.unlock();
        }
    }

    /// {@return the state of `ssrc`, created when new, or `null` when it is new and every one of the [#MAX_SSRCS]
    /// streams is still in use}. A new SSRC past the bound takes over the stream heard from least recently, once it was
    /// heard nothing for [#IDLE_TIMEOUT] and reported everything it recorded. Called under the lock.
    private Stream streamOf(long ssrc, long arrivalNanos) {
        var last = lastStream;
        if (last != null && last.ssrc == ssrc) {
            return last;
        }
        var index = streamIndex.get(ssrc);
        if (index >= 0) {
            lastStream = streams[index];
            return lastStream;
        }
        Stream stream;
        if (streamCount < MAX_SSRCS) {
            stream = new Stream(streamCount, ssrc);
            streams[streamCount++] = stream;
        } else {
            if (arrivalNanos < noFreeStreamBefore) {
                return null;
            }
            Stream stalest = null;
            var waiting = false;
            var earliest = Long.MAX_VALUE;
            for (var i = 0; i < streamCount; i++) {
                var candidate = streams[i];
                earliest = Math.min(earliest, candidate.lastArrivalNanos);
                if (arrivalNanos - candidate.lastArrivalNanos < IDLE_NANOS) {
                    continue;
                }
                if (candidate.hasPending()) {
                    waiting = true;
                } else if (stalest == null || candidate.lastArrivalNanos < stalest.lastArrivalNanos) {
                    stalest = candidate;
                }
            }
            if (stalest == null) {
                // An idle stream with arrivals to report is free after the next feedback round; otherwise none is
                // before the earliest last arrival is idle
                noFreeStreamBefore = waiting ? Long.MAX_VALUE : earliest + IDLE_NANOS;
                return null;
            }
            streamIndex.remove(stalest.ssrc);
            stalest.reuse(ssrc);
            stream = stalest;
        }
        streamIndex.put(ssrc, stream.index);
        lastStream = stream;
        return stream;
    }

    /// {@return the losses the feedback sent so far reported for `ssrc`, or an empty optional when the generator does
    /// not track it}
    ///
    /// The counts start when the SSRC is first tracked, and again when it takes the place of an idle one past
    /// [#MAX_SSRCS].
    ///
    /// @param ssrc the SSRC
    /// @throws IllegalArgumentException if `ssrc` is not an unsigned 32-bit value
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    public Optional<ReportedLoss> reportedLoss(long ssrc) {
        checkSsrc(ssrc);
        lock.lock();
        try {
            var index = streamIndex.get(ssrc);
            if (index < 0) {
                return Optional.empty();
            }
            var stream = streams[index];
            return Optional.of(new ReportedLoss(stream.reportedLost,
                    Math.min(stream.reportedRecovered, stream.reportedLost)));
        } finally {
            lock.unlock();
        }
    }

    /// {@return the arrival slots the rings of every tracked SSRC hold together beyond the ones each starts with, for
    /// tests}
    long ringSlots() {
        lock.lock();
        try {
            return ringSlots;
        } finally {
            lock.unlock();
        }
    }

    /// Sends feedback about every packet received since the last feedback, now; nothing is sent when there is
    /// nothing to report.
    public void sendFeedback() {
        boolean drain;
        lock.lock();
        try {
            drain = delivery.enqueueAll(buildLocked(clock.nanos()));
        } finally {
            lock.unlock();
        }
        if (drain) {
            delivery.drain();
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

    /// Sends feedback every interval while there are arrivals to report, and waits without a deadline while there
    /// are none, so a generator that receives nothing costs no wake-ups; the first arrival after such a wait is
    /// reported one interval later.
    private void run() {
        try {
            var next = clock.nanos() + intervalNanos;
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
                next = TransportFeedbackGenerator.nextDeadline(next, intervalNanos, clock.nanos());
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    /// {@return whether a stream has an arrival the next feedback round reports} Called under the lock.
    private boolean hasPendingLocked() {
        for (var index = 0; index < streamCount; index++) {
            if (streams[index].hasPending()) {
                return true;
            }
        }
        return false;
    }

    /// Builds the messages of one round. Called under the lock.
    private List<CongestionControlFeedback> buildLocked(long nowNanos) {
        var messages = new ArrayList<CongestionControlFeedback>();
        var ntp = NtpTime.fromInstant(wallClock.instant());
        // The report timestamp has no room for the low 16 bits of the NTP fraction, so it is rounded up to the next
        // compact instant, at most about 15 us after now: every packet recorded by now arrived at or before the time
        // it names and gets a measured offset, counted back from that instant on the monotonic clock
        var dropped = ntp & 0xFFFF;
        var reportTimestamp = (NtpTime.compact(ntp) + (dropped == 0 ? 0 : 1)) & 0xFFFF_FFFFL;
        var reportNanos = nowNanos + ((((0x1_0000 - dropped) & 0xFFFF) * 1_000_000_000L) >>> 32);
        var reports = new ArrayList<CongestionControlFeedback.StreamReport>();
        // The bytes left in the message being built; it stays a multiple of 4, as every report's length is
        var room = MAX_FEEDBACK_LENGTH - EMPTY_FEEDBACK_LENGTH;
        noFreeStreamBefore = Long.MIN_VALUE;
        for (var index = 0; index < streamCount; index++) {
            var stream = streams[index];
            if (!stream.hasPending()) {
                continue;
            }
            if (!stream.reportingStarted) {
                stream.reportingStarted = true;
                stream.recentFrom = stream.low;
            }
            var highest = stream.high;
            var next = Math.min(stream.lateFrom, stream.low);
            var lostRun = 0;
            while (next <= highest) {
                if (room < STREAM_REPORT_HEADER_LENGTH + 4) {
                    messages.add(new CongestionControlFeedback(senderSsrc, List.copyOf(reports), reportTimestamp));
                    reports.clear();
                    room = MAX_FEEDBACK_LENGTH - EMPTY_FEEDBACK_LENGTH;
                }
                var first = next;
                // An even count fits room exactly; an odd one is below it by at least the 2 bytes of padding
                var limit = (int) Math.min((room - STREAM_REPORT_HEADER_LENGTH) / 2, highest - first + 1);
                var metrics = new ArrayList<CongestionControlFeedback.Metric>(limit);
                var count = 0;
                var skip = false;
                for (; count < limit; count++) {
                    var arrival = stream.reportedArrival(first + count);
                    if (arrival == ABSENT) {
                        if (lostRun == MAX_LOST_RUN) {
                            skip = true;
                            break;
                        }
                        lostRun++;
                        if (first + count >= stream.low) {
                            // a number below low repeats what an earlier feedback said of it
                            stream.reportedLost++;
                        }
                        stream.markReported(first + count, true);
                        metrics.add(CongestionControlFeedback.Metric.lost());
                        continue;
                    }
                    lostRun = 0;
                    stream.markReported(first + count, false);
                    var offset = Math.floorDiv((reportNanos - arrival) * 1_024, 1_000_000_000L);
                    // An arrival after the report timestamp, which only an arrival time later than the report can
                    // be, has no offset: RFC 8888 section 3.1 reports it unavailable
                    var value = offset < 0 ? CongestionControlFeedback.Metric.UNAVAILABLE
                            : offset >= CongestionControlFeedback.Metric.OVER_RANGE
                            ? CongestionControlFeedback.Metric.OVER_RANGE : (int) offset;
                    metrics.add(new CongestionControlFeedback.Metric(true, 0, value));
                }
                if (count > 0) {
                    reports.add(new CongestionControlFeedback.StreamReport(stream.ssrc, (int) (first & 0xFFFF),
                            metrics));
                    room -= STREAM_REPORT_HEADER_LENGTH + ((2 * count + 3) & ~3);
                }
                next = first + count;
                if (skip) {
                    // The rest of the run goes unreported, so a peer jumping its sequence numbers cannot draw
                    // feedback out of proportion to the packets it sent; the next block starts at the next arrival
                    while (next <= highest && stream.reportedArrival(next) == ABSENT) {
                        stream.markReported(next, false);
                        next++;
                    }
                    lostRun = 0;
                }
            }
            stream.reportedRecovered += stream.lateRecorded;
            stream.lateRecorded = 0;
            stream.reported(Math.max(stream.low, highest + 1));
        }
        if (!reports.isEmpty()) {
            messages.add(new CongestionControlFeedback(senderSsrc, List.copyOf(reports), reportTimestamp));
        }
        return messages;
    }

    private static void checkSsrc(long ssrc) {
        if (ssrc < 0 || ssrc > 0xFFFF_FFFFL) {
            throw new IllegalArgumentException("ssrc must be an unsigned 32-bit value: " + ssrc);
        }
    }
}
