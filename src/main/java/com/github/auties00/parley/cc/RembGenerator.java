package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.PacketArrivalSink;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.session.PacketArrival;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;

import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.LongConsumer;

/// A receive-side bandwidth estimator that reports its estimate to the sender in [Remb] messages, for senders that
/// do not use transport-wide congestion control.
///
/// It runs the delay-based half of GCC on the receiver: its [SendTimeSource] gives each packet's departure time (the
/// `abs-send-time` header extension by default, or the RTP timestamp for a sender without it), packet groups'
/// inter-arrival delay variation feeds the trendline filter and over-use detector, and an AIMD controller whose
/// decrease is based on the measured incoming rate produces the estimate, every block at the defaults of its
/// `Parameters` record. The estimate is sent at least every [#REPORT_INTERVAL], and at once when it falls by more
/// than [#DECREASE_REPORT_RATIO]. A report lists the SSRCs heard within the last two seconds, at most [#MAX_SSRCS] of
/// them, so a peer cannot grow the generator's state by inventing sources.
///
/// On the RTP timestamp, and on a [CustomSendTimeSource] with a clock per source, the generator keeps the delay state
/// of each SSRC apart, each on its own unwrapped clock, and the most severe of their detector states drives the rate
/// controller. A source counts only while its delay is read: one whose departure times were last read more than two
/// seconds ago, as one that went silent or that moved to a payload type without a clock, no longer drives it. On the
/// RTP timestamp the generator reads the delay of the payload types its source names a clock for; the packets of the
/// others count toward the incoming rate only.
///
/// # Receive-side estimation without REMB
///
/// A generator created with an estimate listener tells it of every new estimate, and one created with `emitRemb`
/// set to `false` sends no REMB at all: the estimate then serves the application's own congestion control, such as a
/// [CustomCongestionController] that fuses it with other inputs, or a receiver that reports it to its sender through
/// its own signaling for the sender's [CongestionSignal#onExternalEstimate(long, long)].
///
/// {@snippet lang = java :
/// // The video of payload type 96 on its 90 kHz clock; audio, retransmissions and FEC count toward the rate only
/// var estimator = RembGenerator.create(localSsrc, clock, _ -> { }, SendTimeSource.rtpTimestamp(96, 90_000),
///         estimateBps -> signaling.reportEstimate(estimateBps), false);
/// var session = RtpSession.builder(transport)
///         .arrivalObserver(estimator.arrivalObserver())
///         .build();
/// }
///
/// # Threading
///
/// Every method may be called from any thread. The sink and the estimate listener are called without the
/// generator's lock held, serially, in the order the reports and estimates were made, on the thread whose packet or
/// timer made them; they must not block.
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

    /// The `abs-send-time` resolution: 6.18 fixed point seconds, so `2^18` ticks a second.
    private static final long ABS_SEND_TIME_TICKS_PER_SECOND = 1L << 18;

    /// The highest tick rate of a [CustomSendTimeSource]: `2^32` a second, the fraction of an NTP timestamp. Below
    /// it, the conversion of a tick count to nanoseconds cannot overflow.
    static final long MAX_TICKS_PER_SECOND = 1L << 32;

    /// The [#mode] of the `abs-send-time` source.
    private static final int MODE_ABS_SEND_TIME = 0;
    /// The [#mode] of the RTP timestamp source.
    private static final int MODE_RTP_TIMESTAMP = 1;
    /// The [#mode] of a [CustomSendTimeSource].
    private static final int MODE_CUSTOM = 2;

    /// The listener told of estimates until the application gives one: it ignores them.
    private static final LongConsumer NO_ESTIMATE_LISTENER = _ -> {
    };

    private final long senderSsrc;
    private final MonotonicClock clock;
    private final ReentrantLock lock;
    private final SerialDelivery<Output> delivery;
    private final Condition wake;
    /// Where departure times come from: [#MODE_ABS_SEND_TIME], [#MODE_RTP_TIMESTAMP] or [#MODE_CUSTOM].
    private final int mode;
    /// The clock rate of each payload type on the RTP timestamp, `0` for one whose delay is not read; `null` for the
    /// other sources.
    private final int[] clockRates;
    /// The source of [#MODE_CUSTOM], or `null`.
    private final CustomSendTimeSource customSource;
    /// The tick rate of the departure times of [#MODE_CUSTOM], read once from [#customSource].
    private final long customTicksPerSecond;
    /// The extension URI of [#MODE_CUSTOM], read once from [#customSource]; `null` for the other sources.
    private final URI customUri;
    private final Consumer<? super RtcpPacket> sink;
    private final LongConsumer estimateListener;
    private final boolean emitRemb;
    /// The delay state of a source whose clock every SSRC shares; `null` for a clock per SSRC.
    private final DelayState sharedDelay;
    /// The delay state of each SSRC slot of [#ssrcs] for a clock per SSRC, created on first use; `null` for a shared
    /// clock.
    private final DelayState[] sourceDelays;
    /// The width of the departure time counter, in bits.
    private final int sendTimeBits;
    /// The arrival observer [#arrivalObserver()] returns.
    private final ArrivalObserver arrivalObserver;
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
    /// The last estimate handed to the estimate listener, or `-1` before the first.
    private long lastToldBps = -1;
    private boolean closed;
    private boolean started;

    /// The delay estimate of one clock of departure times: one the sender's whole session shares, or the clock of one
    /// SSRC.
    private static final class DelayState {
        final SequenceUnwrapper unwrapper;
        final InterArrival interArrival = new InterArrival();
        TrendlineEstimator trendline = new TrendlineEstimator();
        /// The first unwrapped send time, which every later one is measured from so their nanoseconds stay small.
        long base;
        boolean based;
        long lastArrivalNanos;
        boolean heard;
        /// The tick rate of the send times the history holds, `0` before the first.
        long ticksPerSecond;

        DelayState(int bits) {
            this.unwrapper = new SequenceUnwrapper(bits);
        }

        /// Forgets the history, as after a silence, when the slot passes to another SSRC, or when the source's clock
        /// changes rate.
        void reset() {
            unwrapper.reset();
            interArrival.reset();
            trendline = new TrendlineEstimator();
            based = false;
            heard = false;
        }
    }

    /// One delivery to the application: a REMB for the sink, an estimate for the listener, or both.
    ///
    /// @param remb        the report, or `null` for none
    /// @param estimateBps the estimate, or `-1` for none
    private record Output(Remb remb, long estimateBps) {
    }

    private RembGenerator(long senderSsrc, MonotonicClock clock, Consumer<? super RtcpPacket> sink,
                          SendTimeSource source, LongConsumer estimateListener, boolean emitRemb) {
        this.senderSsrc = senderSsrc;
        this.clock = clock;
        this.lock = new ReentrantLock();
        this.sink = sink;
        this.estimateListener = estimateListener;
        this.emitRemb = emitRemb;
        this.delivery = new SerialDelivery<>(this::deliver, LOGGER, "REMB sink or estimate listener failed");
        this.wake = lock.newCondition();
        var perSource = false;
        switch (source) {
            case SendTimeSource.AbsSendTime _ -> {
                this.mode = MODE_ABS_SEND_TIME;
                this.clockRates = null;
                this.customSource = null;
                this.customTicksPerSecond = 0;
                this.customUri = null;
                this.sendTimeBits = 24;
            }
            case SendTimeSource.RtpTimestamp(var rates) -> {
                this.mode = MODE_RTP_TIMESTAMP;
                this.clockRates = new int[128];
                rates.forEach((payloadType, clockRate) -> clockRates[payloadType] = clockRate);
                this.customSource = null;
                this.customTicksPerSecond = 0;
                this.customUri = null;
                this.sendTimeBits = 32;
                perSource = true;
            }
            case CustomSendTimeSource custom -> {
                // Each value is read once, so a source cannot pass the checks with one value and run with another
                var uri = custom.extensionUri();
                var bits = custom.bits();
                var ticksPerSecond = custom.ticksPerSecond();
                if (uri == null) {
                    throw new IllegalArgumentException("the send time source names no extension");
                }
                if (bits < 1 || bits > 62) {
                    throw new IllegalArgumentException("bits must be in 1..62: " + bits);
                }
                if (ticksPerSecond < 1 || ticksPerSecond > MAX_TICKS_PER_SECOND) {
                    throw new IllegalArgumentException("ticksPerSecond must be in 1..2^32: " + ticksPerSecond);
                }
                this.mode = MODE_CUSTOM;
                this.clockRates = null;
                this.customSource = custom;
                this.customTicksPerSecond = ticksPerSecond;
                this.customUri = uri;
                this.sendTimeBits = bits;
                perSource = custom.clockPerSource();
            }
        }
        this.sharedDelay = perSource ? null : new DelayState(sendTimeBits);
        this.sourceDelays = perSource ? new DelayState[MAX_SSRCS] : null;
        this.arrivalObserver = new ArrivalObserver(this);
        this.incomingTimes = new long[64];
        this.incomingSizes = new long[64];
        this.ssrcs = new long[MAX_SSRCS];
        this.ssrcSeen = new long[MAX_SSRCS];
        this.rttNanos = GoogleCongestionController.DEFAULT_RTT_NANOS;
    }

    /// Creates a generator that reads departure times from `abs-send-time` and sends every report to `sink`.
    ///
    /// @param senderSsrc the SSRC REMB messages are sent from (the receiver's RTCP SSRC)
    /// @param clock      the clock arrival times are read on
    /// @param sink       where REMB messages go, typically the RTP session's RTCP sender
    /// @return the generator, with no thread running
    /// @throws IllegalArgumentException if `senderSsrc` is not an unsigned 32-bit value
    public static RembGenerator create(long senderSsrc, MonotonicClock clock, Consumer<? super RtcpPacket> sink) {
        return create(senderSsrc, clock, sink, SendTimeSource.absSendTime(), NO_ESTIMATE_LISTENER, true);
    }

    /// Creates a generator that reads departure times from `sendTimeSource`, tells `estimateListener` of every new
    /// estimate, and sends REMB messages to `sink` when `emitRemb` is set.
    ///
    /// @param senderSsrc       the SSRC REMB messages are sent from (the receiver's RTCP SSRC)
    /// @param clock            the clock arrival times are read on
    /// @param sink             where REMB messages go, typically the RTP session's RTCP sender; never called when
    ///                         `emitRemb` is `false`
    /// @param sendTimeSource   where each packet's departure time is read
    /// @param estimateListener told of the first estimate, once enough data arrived to make one, and of every later
    ///                         one that differs from the last it was told, in bits per second
    /// @param emitRemb         whether the generator sends REMB messages; without them it only estimates
    /// @return the generator, with no thread running
    /// @throws IllegalArgumentException if `senderSsrc` is not an unsigned 32-bit value, or `sendTimeSource` is a
    ///                                  [CustomSendTimeSource] whose URI is `null`, whose width is outside `1..62` or
    ///                                  whose tick rate is outside `1..2^32`
    public static RembGenerator create(long senderSsrc, MonotonicClock clock, Consumer<? super RtcpPacket> sink,
                                       SendTimeSource sendTimeSource, LongConsumer estimateListener,
                                       boolean emitRemb) {
        Objects.requireNonNull(clock, "clock");
        Objects.requireNonNull(sink, "sink");
        Objects.requireNonNull(sendTimeSource, "sendTimeSource");
        Objects.requireNonNull(estimateListener, "estimateListener");
        checkSsrc(senderSsrc);
        return new RembGenerator(senderSsrc, clock, sink, sendTimeSource, estimateListener, emitRemb);
    }

    /// {@return the arrival observer to give an RTP session, which hands every arrival to this generator}
    ///
    /// Unlike a method reference to [#onPacketReceived(PacketArrival)], the session calls this observer with the
    /// arrival's values directly, so the receive path builds no [PacketArrival] per packet, and with the element of a
    /// [CustomSendTimeSource], which only this observer reads. The same instance is returned on every call; its
    /// `accept` behaves as [#onPacketReceived(PacketArrival)].
    public Consumer<PacketArrival> arrivalObserver() {
        return arrivalObserver;
    }

    /// Records the arrival a session reports to its arrival observer, so the generator can be that observer: the
    /// arrival's absolute send time or its RTP timestamp, as the generator's [SendTimeSource] reads. On
    /// `abs-send-time`, an arrival without one is ignored, as the sender stamped none.
    ///
    /// A [CustomSendTimeSource] reads an element the record does not carry, so a generator of one refuses records:
    /// it is given to a session as [#arrivalObserver()], which the session hands the element.
    ///
    /// @param arrival the arrival
    /// @throws IllegalArgumentException if the SSRC of `arrival` is not an unsigned 32-bit value or its size is
    ///                                  negative
    /// @throws IllegalStateException    if the generator reads a [CustomSendTimeSource]
    public void onPacketReceived(PacketArrival arrival) {
        switch (mode) {
            case MODE_RTP_TIMESTAMP -> onPacketReceived(arrival.ssrc(), arrival.payloadType(),
                    arrival.rtpTimestamp(), arrival.sizeBytes(), arrival.arrivalNanos());
            case MODE_ABS_SEND_TIME -> {
                if (arrival.absSendTime().isPresent()) {
                    onPacketReceived(arrival.ssrc(), arrival.absSendTime().getAsInt(), arrival.sizeBytes(),
                            arrival.arrivalNanos());
                }
            }
            default -> throw new IllegalStateException("a custom send time source reads an element an arrival "
                    + "record does not carry; give the session arrivalObserver()");
        }
    }

    /// Records the arrival of a packet whose departure time is on the clock every packet shares, and sends a REMB at
    /// once when the estimate dropped.
    ///
    /// The RTP timestamp is on the clock of the packet's payload type, so a generator that reads it refuses this form:
    /// [#onPacketReceived(long, int, long, int, long)] names the payload type.
    ///
    /// @param ssrc         the SSRC of the packet
    /// @param sendTime     the packet's departure time as the generator's [SendTimeSource] reads it: the 24-bit
    ///                     `abs-send-time` value, seconds in 6.18 fixed point, or the counter of a
    ///                     [CustomSendTimeSource]; only the low bits of the source's width are read
    /// @param sizeBytes    the packet size, header included
    /// @param arrivalNanos the arrival time, on this generator's clock
    /// @throws IllegalArgumentException if `ssrc` is not an unsigned 32-bit value or `sizeBytes` is negative
    /// @throws IllegalStateException    if the generator reads the RTP timestamp
    public void onPacketReceived(long ssrc, long sendTime, int sizeBytes, long arrivalNanos) {
        if (mode == MODE_RTP_TIMESTAMP) {
            throw new IllegalStateException("the RTP timestamp needs the packet's payload type");
        }
        checkArrival(ssrc, sizeBytes);
        receive(ssrc, sendTime, ticksPerSecond(), sizeBytes, arrivalNanos);
    }

    /// Records the arrival of a packet of a payload type, and sends a REMB at once when the estimate dropped.
    ///
    /// On the RTP timestamp the payload type names the clock `sendTime` counts, and a payload type the
    /// [SendTimeSource] names no clock for counts toward the incoming rate only; the other sources ignore it.
    ///
    /// @param ssrc         the SSRC of the packet
    /// @param payloadType  the packet's payload type, `0..127`
    /// @param sendTime     the packet's departure time as the generator's [SendTimeSource] reads it: the 24-bit
    ///                     `abs-send-time` value, seconds in 6.18 fixed point, the 32-bit RTP timestamp, or the
    ///                     counter of a [CustomSendTimeSource]; only the low bits of the source's width are read
    /// @param sizeBytes    the packet size, header included
    /// @param arrivalNanos the arrival time, on this generator's clock
    /// @throws IllegalArgumentException if `ssrc` is not an unsigned 32-bit value, `payloadType` is outside
    ///                                  `0..127` or `sizeBytes` is negative
    public void onPacketReceived(long ssrc, int payloadType, long sendTime, int sizeBytes, long arrivalNanos) {
        checkArrival(ssrc, sizeBytes);
        if (payloadType < 0 || payloadType > 127) {
            throw new IllegalArgumentException("payloadType must be in 0..127: " + payloadType);
        }
        receive(ssrc, sendTime, mode == MODE_RTP_TIMESTAMP ? clockRates[payloadType] : ticksPerSecond(), sizeBytes,
                arrivalNanos);
    }

    /// {@return the tick rate of the departure times of the `abs-send-time` or the custom source}
    private long ticksPerSecond() {
        return mode == MODE_CUSTOM ? customTicksPerSecond : ABS_SEND_TIME_TICKS_PER_SECOND;
    }

    private static void checkArrival(long ssrc, int sizeBytes) {
        checkSsrc(ssrc);
        if (sizeBytes < 0) {
            throw new IllegalArgumentException("sizeBytes must not be negative: " + sizeBytes);
        }
    }

    /// Records a checked arrival.
    ///
    /// @param ticksPerSecond the tick rate of `sendTime`, or `0` for a packet that counts toward the incoming rate
    ///                       only
    private void receive(long ssrc, long sendTime, long ticksPerSecond, int sizeBytes, long arrivalNanos) {
        boolean drain;
        lock.lock();
        try {
            var slot = heard(ssrc, arrivalNanos);
            if (!anyPacket) {
                anyPacket = true;
                firstArrivalNanos = arrivalNanos;
            } else {
                expireIncoming(arrivalNanos);
                if (incomingCount == 0) {
                    // the rate window emptied, so the measurement restarts: dividing the bytes since the resumption
                    // by the full window would understate the rate
                    firstArrivalNanos = arrivalNanos;
                }
            }
            lastArrivalNanos = arrivalNanos;
            addIncoming(arrivalNanos, sizeBytes);
            var sample = false;
            if (ticksPerSecond != 0) {
                var delay = sharedDelay != null ? sharedDelay : sourceDelay(slot);
                if (delay.heard && arrivalNanos - delay.lastArrivalNanos > STREAM_TIMEOUT_NANOS
                        || delay.ticksPerSecond != ticksPerSecond) {
                    // a long silence, or a payload type on another clock
                    delay.reset();
                    delay.ticksPerSecond = ticksPerSecond;
                }
                delay.heard = true;
                delay.lastArrivalNanos = arrivalNanos;
                var sendNanos = sendNanos(delay, sendTime);
                sample = delay.interArrival.onPacket(sendNanos, arrivalNanos, sizeBytes);
                if (sample) {
                    delay.trendline.update(delay.interArrival);
                }
            }
            var usage = sharedDelay != null ? sharedDelay.trendline.state() : mostSevere(arrivalNanos);
            var output = maybeUpdate(usage, arrivalNanos, sample);
            drain = output != null && delivery.enqueue(output);
        } finally {
            lock.unlock();
        }
        if (drain) {
            delivery.drain();
        }
    }

    /// {@return the departure time of a packet, in nanoseconds from the first departure time of its delay state}
    /// Called under the lock.
    ///
    /// @param delay    the delay state of the packet's clock
    /// @param sendTime the raw departure time
    private static long sendNanos(DelayState delay, long sendTime) {
        var unwrapped = delay.unwrapper.unwrap(sendTime);
        if (!delay.based) {
            delay.based = true;
            delay.base = unwrapped;
        }
        // Split so the product cannot overflow however far the time ran from its base
        var ticks = unwrapped - delay.base;
        var rate = delay.ticksPerSecond;
        return Math.floorDiv(ticks, rate) * 1_000_000_000L + Math.floorMod(ticks, rate) * 1_000_000_000L / rate;
    }

    /// {@return the delay state of an SSRC slot for a clock per SSRC, created on first use} Called under the lock.
    private DelayState sourceDelay(int slot) {
        var delay = sourceDelays[slot];
        if (delay == null) {
            delay = new DelayState(sendTimeBits);
            sourceDelays[slot] = delay;
        }
        return delay;
    }

    /// {@return the most severe detector state of the sources whose delay was read within [#STREAM_TIMEOUT_NANOS]}
    /// Called under the lock, for a clock per SSRC.
    ///
    /// A source still heard on a payload type without a clock refreshes [#ssrcSeen] but not its delay state, so the
    /// age of the delay state, not of the SSRC, decides: a state the next delay reading would discard as too old
    /// drives nothing.
    private BandwidthUsage mostSevere(long nowNanos) {
        var usage = BandwidthUsage.NORMAL;
        for (var index = 0; index < ssrcCount; index++) {
            var delay = sourceDelays[index];
            if (delay != null && delay.heard && nowNanos - delay.lastArrivalNanos <= STREAM_TIMEOUT_NANOS) {
                var state = delay.trendline.state();
                if (state.compareTo(usage) > 0) {
                    usage = state;
                }
            }
        }
        return usage;
    }

    /// Sends a REMB if the report interval elapsed since the last one.
    public void process() {
        var drain = false;
        lock.lock();
        try {
            var now = clock.nanos();
            if (emitRemb && controller != null && (!reported || now - lastReportNanos >= REPORT_INTERVAL.toNanos())) {
                drain = delivery.enqueue(new Output(reportLocked(now), -1));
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

    /// {@return what an arrival makes the generator deliver, or `null` for nothing} Called under the lock.
    private Output maybeUpdate(BandwidthUsage usage, long nowNanos, boolean newSample) {
        if (nowNanos - firstArrivalNanos < MIN_RATE_WINDOW_NANOS) {
            return null;
        }
        var incomingBps = incomingBytes * 8 * 1_000_000_000L / Math.min(RATE_WINDOW_NANOS, Math.max(1, nowNanos - firstArrivalNanos));
        if (controller == null) {
            controller = new AimdRateController(MIN_BITRATE_BPS, Math.max(MIN_BITRATE_BPS, incomingBps), MAX_BITRATE_BPS);
            // the thread waits for the first estimate without a deadline
            wake.signalAll();
            lastUpdateNanos = nowNanos;
            updated = true;
            return output(emitRemb ? reportLocked(nowNanos) : null);
        }
        if (!newSample) {
            return null;
        }
        if (usage != BandwidthUsage.OVERUSING && updated && nowNanos - lastUpdateNanos < UPDATE_INTERVAL_NANOS) {
            return null;
        }
        controller.update(usage, incomingBps, rttNanos, nowNanos);
        lastUpdateNanos = nowNanos;
        updated = true;
        var remb = emitRemb && reported && controller.estimate() < DECREASE_REPORT_RATIO * lastReportedBps
                ? reportLocked(nowNanos) : null;
        return output(remb);
    }

    /// {@return the delivery of a report and of the estimate when it changed since the listener was last told, or
    /// `null` when there is neither} Called under the lock.
    ///
    /// @param remb the report, or `null` for none
    private Output output(Remb remb) {
        var estimate = controller.estimate();
        var tell = estimateListener != NO_ESTIMATE_LISTENER && estimate != lastToldBps;
        if (tell) {
            lastToldBps = estimate;
        }
        if (remb == null && !tell) {
            return null;
        }
        return new Output(remb, tell ? estimate : -1);
    }

    /// Hands one delivery to the sink and the listener; called serially by [#delivery], without the lock.
    private void deliver(Output output) {
        if (output.estimateBps() >= 0) {
            estimateListener.accept(output.estimateBps());
        }
        if (output.remb() != null) {
            sink.accept(output.remb());
        }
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
                if (sourceDelays != null && kept != index) {
                    // Swapped rather than copied, so the state of a dropped source is reused, reset, by a new one
                    var moved = sourceDelays[index];
                    sourceDelays[index] = sourceDelays[kept];
                    sourceDelays[kept] = moved;
                }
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

    /// Records when `ssrc` was last heard, without allocating once it is known; a slot that passes to a new SSRC
    /// forgets the delay state of the one it held. Called under the lock.
    ///
    /// @return the slot of `ssrc` in [#ssrcs]
    private int heard(long ssrc, long arrivalNanos) {
        if (lastSsrcIndex < ssrcCount && ssrcs[lastSsrcIndex] == ssrc) {
            ssrcSeen[lastSsrcIndex] = arrivalNanos;
            return lastSsrcIndex;
        }
        var stalest = 0;
        for (var index = 0; index < ssrcCount; index++) {
            if (ssrcs[index] == ssrc) {
                ssrcSeen[index] = arrivalNanos;
                lastSsrcIndex = index;
                return index;
            }
            if (ssrcSeen[index] < ssrcSeen[stalest]) {
                stalest = index;
            }
        }
        var index = ssrcCount < MAX_SSRCS ? ssrcCount++ : stalest;
        ssrcs[index] = ssrc;
        ssrcSeen[index] = arrivalNanos;
        lastSsrcIndex = index;
        if (sourceDelays != null && sourceDelays[index] != null) {
            sourceDelays[index].reset();
        }
        return index;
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

    /// The arrival observer of [#arrivalObserver()]: an RTP session calls it with primitive values, so it builds no
    /// arrival record per packet.
    private static final class ArrivalObserver implements Consumer<PacketArrival>, PacketArrivalSink {
        private final RembGenerator generator;

        ArrivalObserver(RembGenerator generator) {
            this.generator = generator;
        }

        @Override
        public void onArrival(long ssrc, int payloadType, int sequence, int sizeBytes, int transportSequence,
                              int absSendTime, long rtpTimestamp, ByteBuffer buffer, long element,
                              long arrivalNanos) {
            switch (generator.mode) {
                case MODE_RTP_TIMESTAMP -> generator.receive(ssrc, rtpTimestamp, generator.clockRates[payloadType],
                        sizeBytes, arrivalNanos);
                case MODE_ABS_SEND_TIME -> {
                    if (absSendTime != ABSENT) {
                        generator.receive(ssrc, absSendTime, ABS_SEND_TIME_TICKS_PER_SECOND, sizeBytes,
                                arrivalNanos);
                    }
                }
                default -> {
                    if (element != 0) {
                        var sendTime = generator.customSource.sendTime(buffer, (int) (element >>> 32), (int) element);
                        if (sendTime >= 0) {
                            generator.receive(ssrc, sendTime, generator.customTicksPerSecond, sizeBytes,
                                    arrivalNanos);
                        }
                    }
                }
            }
        }

        @Override
        public URI extensionUri() {
            return generator.customUri;
        }

        @Override
        public void accept(PacketArrival arrival) {
            generator.onPacketReceived(arrival);
        }
    }
}
