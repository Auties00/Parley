package com.github.auties00.parley.cc;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.ScheduledTimer;
import com.github.auties00.parley.timeout.TaskScope;
import com.github.auties00.parley.timeout.Timeouts;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.EnumMap;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/// A leaky-bucket packet pacer: holds the RTP packets an RTP session would send and releases them at the pacing
/// rate, highest [OutgoingPacketScheduler.Priority] first, so a key frame does not leave the host as one burst that
/// overflows a bottleneck queue.
///
/// Within the order `AUDIO`, `RETRANSMISSION`, `VIDEO` and `FEC` together, `PADDING`, packets of the same level leave
/// in the order they were scheduled. Video and FEC share a level because ULPFEC travels in RED on the media stream's
/// source and sequence space: a FEC packet queued behind later video would leave a gap the receiver counts as loss
/// and asks to retransmit, and a sender that writes faster than the pacing rate would starve it outright. Audio is
/// sent as soon as it is scheduled unless the configuration paces it.
///
/// # Inline audio
///
/// Unpaced audio that finds no audio queued or being sent ahead of it is sent on the thread that schedules it,
/// before [#schedule(ByteBuffer, Priority, long, PacketSink)] returns, rather than handed to the pacer's thread: an
/// audio stream then costs no thread hand-off per packet. The order is the one the queue would give: an audio packet
/// scheduled while another is queued or being sent waits behind it, so the audio of a source leaves in the order it
/// was scheduled whichever thread sends it, and its bytes count against the pacing budget as a queued packet's do.
///
/// # Queue bounds
///
/// When the queue would take longer than the configured maximum queue time to drain at the pacing rate, the pacer
/// raises its rate until it would not. When the oldest queued packet has still waited longer than twice the maximum
/// queue time (a sink that blocks, such as a stalled TCP or TLS relay, or a rate far below what is scheduled), the
/// pacer drops the oldest queued packets until it has not: retransmissions first, then video, FEC and padding in
/// scheduling order. Audio is never dropped. [#droppedPackets()] counts what was dropped.
///
/// # Congestion window
///
/// While its [CongestionController] reports the congestion window full, the pacer sends only audio; the other
/// packets wait (and age out under the queue bound), and no probe is started, nor any padding sent but the keep-alive
/// below. A probe cluster already under way is finished first, with the queued packets and padding it takes: its
/// rate is measured from the first to the last of its packets, so a cluster held half way would report the pause as
/// the capacity of the path. The controller hands over the state together with the time the window stops applying, the moment its
/// feedback would have timed out, so the window lifts then even when no packet or feedback reaches the controller to
/// say so.
///
/// So that a sender without audio (screen sharing, a muted microphone, a video-only transport) does not stay held for
/// good when its feedback stops, the pacer sends a keep-alive every 500 milliseconds while it holds the window and
/// has sent nothing else: the highest queued packet or, with nothing queued, a padding packet from the
/// padding source. Each one draws feedback, which settles the bytes in flight and reopens the window.
///
/// # Padding and probes
///
/// The pacer also sends the probes of its [CongestionController] and keeps up the padding rate, taking the bytes the
/// media queue cannot supply from the padding source the RTP session installs with
/// [#setPaddingSource(OutgoingPacketScheduler.PaddingSource)].
///
/// # Building one
///
/// [CongestionController#gcc(CongestionConfig)] creates the pacer of its controller. A
/// [CustomCongestionController] builds its own with [#builder(MonotonicClock, ThreadFactory)] or
/// [#builder(ParleyRuntime)] and drives it with [#setRates(long, long)], [#setCongested(boolean, long)] and
/// [#addProbe(ProbeCluster)]:
///
/// {@snippet lang = java :
/// var pacer = Pacer.builder(runtime)
///         .pacingRate(750_000)
///         .failureListener(cause -> connection.fail(cause))
///         .build();
/// // on every new estimate
/// pacer.setRates(estimateBps * 5 / 2, 0);
/// }
///
/// # Threading and failures
///
/// [#schedule(ByteBuffer, Priority, long, PacketSink)] may be called from any thread and never blocks but for the
/// sink call of inline audio, which it makes on the calling thread. The other packets are handed to their
/// [OutgoingPacketScheduler.PacketSink] on the pacer's own thread, started from the configured [ThreadFactory], or on
/// the thread of the [Scheduler] it was [built to run on][Builder#scheduler(Scheduler)]; a sink
/// that throws loses that packet only ([#failedPackets()]). An unexpected exception inside
/// one step of the pacer is logged and counted ([#failures()]) and the pacer goes on with the next step; only
/// [#MAX_CONSECUTIVE_FAILURES] failed steps in a row, or an [Error], stop it: the pacer then closes, drops its queue
/// and reports the cause to its failure listener once. [#close()] stops the thread and drops what is still queued.
///
/// @implNote This implementation follows the debt-based pacing of the libwebrtc pacer rather than a fixed 5 ms
/// interval: each sent byte adds to a debt that drains at the pacing rate. A packet leaves while the debt it leaves
/// behind stays within 20 milliseconds at the pacing rate, so the packets of a frame leave in short bursts and the
/// thread sleeps once per burst rather than once per packet; it wakes when half the burst has drained, before the
/// debt is gone, so a wake-up that comes late (by up to half the burst interval) costs no rate.
public final class Pacer implements OutgoingPacketScheduler, AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(Pacer.class);

    /// The diagnostic context of the pacer, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("pacer");

    /// The failed steps in a row after which the pacer gives up and reports its failure.
    public static final int MAX_CONSECUTIVE_FAILURES = 16;

    /// The probe cluster a packet handed to a sink belongs to, bound while the pacer calls the sink so that the
    /// controller sees which packets are probes when the session reports them sent from inside the sink.
    static final ScopedValue<ProbeCluster> PROBE = ScopedValue.newInstance();

    /// The longest elapsed time one process step accounts for, so a stalled thread does not earn a burst.
    private static final long MAX_ELAPSED_NANOS = 2_000_000_000L;

    /// The most debt the pacer accumulates, in time at the pacing rate: one large frame cannot block the queue for
    /// longer than this.
    private static final long MAX_DEBT_NANOS = 500_000_000L;

    /// The debt packets may leave behind, in time at the pacing rate: 20 ms. A timed wait that oversleeps (by about
    /// 1.5 ms for a millisecond wait on Windows) would otherwise lose the rate the oversleep was worth, and one
    /// wait per packet caps the pacer at a few hundred packets per second.
    static final long BURST_NANOS = 20_000_000L;

    /// The padding requested per step, in time at the padding rate: 5 ms.
    private static final long PADDING_STEP_NANOS = 5_000_000L;

    /// How long the thread sleeps with nothing to do while passing time still changes its state, so the media debt
    /// drains and the ALR detector keeps seeing time pass until it is in an application-limited region.
    private static final long IDLE_NANOS = 250_000_000L;

    /// How long the thread waits after a failed step before the next one.
    private static final long FAILURE_BACKOFF_NANOS = 5_000_000L;

    /// The smallest padding request, in bytes.
    private static final int MIN_PADDING_BYTES = 50;

    /// The largest padding or probe request of one step, in bytes.
    private static final int MAX_PADDING_BYTES = 1200;

    /// The longest the pacer stays silent while the congestion window holds its packets: 500 ms, the interval of
    /// libwebrtc's congested keep-alive (`kCongestedPacketInterval`).
    static final long KEEP_ALIVE_NANOS = 500_000_000L;

    /// A probe cluster is dropped when it has not completed this long after it started.
    private static final long PROBE_TIMEOUT_NANOS = 1_000_000_000L;

    /// The queues the time bound drops from: every one but audio.
    private static final Priority[] DROPPABLE = {Priority.RETRANSMISSION, Priority.VIDEO, Priority.PADDING};

    /// Every priority, highest first; [Priority#values()] would clone the array on every call.
    private static final Priority[] PRIORITIES = Priority.values();

    /// What [#nextAction(long)] returns when it chose an action, which it leaves in the `action` fields, rather
    /// than a wake-up time.
    private static final long ACTION_READY = Long.MIN_VALUE;

    private record Queued(ByteBuffer packet, Priority priority, long ssrc, PacketSink sink, long enqueuedNanos,
                          int size) {
    }

    private static final class ProbeState {
        final ProbeCluster cluster;
        long startNanos = Long.MIN_VALUE;
        long bytesSent;
        int packetsSent;
        /// The size of the first packet of the cluster that was sent, or 0 before one was.
        int firstPacketBytes;

        ProbeState(ProbeCluster cluster) {
            this.cluster = cluster;
        }

        boolean complete() {
            return bytesSent >= cluster.minBytes() && packetsSent >= cluster.minPackets();
        }
    }

    private final MonotonicClock clock;
    /// Whether audio waits for the budget; guarded by [#lock], changed by [#setQueueLimits(long, boolean)].
    private boolean paceAudio;
    /// The queue time bound; guarded by [#lock], changed by [#setQueueLimits(long, boolean)].
    private long maxQueueTimeNanos;
    private final Consumer<? super Throwable> failureListener;
    private final ReentrantLock lock;
    private final Condition wake;

    /// The packet of the action [#nextAction(long)] chose, or `null` for padding; guarded by [#lock] and read by
    /// [#process(long)] before it releases the lock.
    private Queued actionPacket;
    /// The probe cluster of the chosen action, or `null`.
    private ProbeState actionProbe;
    /// The padding bytes of a chosen padding action.
    private int actionPaddingBytes;
    private final EnumMap<Priority, ArrayDeque<Queued>> queues;
    private final ArrayDeque<ProbeState> probes;
    private final AlrDetector alr;
    private long queuedBytes;
    private int queuedPackets;
    private long pacingRateBps;
    private long paddingRateBps;
    private double mediaDebtBytes;
    private double paddingDebtBytes;
    private long lastProcessNanos;
    private boolean processed;
    private boolean mediaSent;
    private boolean signalled;
    private boolean closed;
    private boolean congested;
    /// The time the congestion window stops applying, when [#congested] is set.
    private long congestedUntilNanos;
    /// When the pacer last handed a packet to a sink or the padding source, [Long#MIN_VALUE] before the first.
    private long lastSentNanos = Long.MIN_VALUE;

    /// Whether an audio packet is being handed to its sink, by the pacer's thread or inline by the thread that
    /// scheduled it; while one is, no other audio packet is sent, so audio leaves in scheduling order. Guarded by
    /// [#lock].
    private boolean audioInFlight;

    /// Whether the pacer's thread found audio queued behind an inline send and waits for its end, which signals it;
    /// guarded by [#lock].
    private boolean audioWaiting;

    /// The packets sent inline on the thread that scheduled them.
    private long inlinePackets;
    /// The pacer's tasks on a scheduler, `null` when it runs on a thread of its own or is driven by [#process(long)].
    private final TaskScope timerScope;
    /// The timer on [#timerScope], `null` without one.
    private final ScheduledTimer scheduledTimer;
    /// The failed steps in a row of a pacer on a scheduler, touched only by its tasks, which run one at a time.
    private int scheduledFailures;
    private OutgoingPacketScheduler.PaddingSource paddingSource;
    private long sentPackets;
    private long sentBytes;
    private long failedPackets;
    private long droppedPackets;
    private long failures;

    /// Creates a pacer and, when `threadFactory` is present, starts its thread; [Builder#build()] and the built-in
    /// controller call it, and so do the benchmarks, which drive a pacer without a thread through [#process(long)].
    ///
    /// @param clock             the clock
    /// @param pacingRateBps     the initial pacing rate
    /// @param maxQueueTimeNanos the queue time bound
    /// @param paceAudio         whether audio waits for the budget
    /// @param threadFactory     the factory of the pacer thread, or `null` for a pacer driven by [#process(long)]
    /// @param failureListener   told once when the pacer stops on a failure
    Pacer(MonotonicClock clock, long pacingRateBps, long maxQueueTimeNanos, boolean paceAudio,
          ThreadFactory threadFactory, Consumer<? super Throwable> failureListener) {
        this(clock, pacingRateBps, maxQueueTimeNanos, paceAudio, threadFactory, null, failureListener);
    }

    /// Creates a pacer that runs on `scheduler` when it is present, on a thread of `threadFactory` otherwise, or,
    /// with neither, is driven by [#process(long)].
    ///
    /// @param clock             the clock
    /// @param pacingRateBps     the initial pacing rate
    /// @param maxQueueTimeNanos the queue time bound
    /// @param paceAudio         whether audio waits for the budget
    /// @param threadFactory     the factory of the pacer thread, or `null`
    /// @param scheduler         the scheduler the pacer runs on instead of a thread, or `null`
    /// @param failureListener   told once when the pacer stops on a failure
    Pacer(MonotonicClock clock, long pacingRateBps, long maxQueueTimeNanos, boolean paceAudio,
          ThreadFactory threadFactory, Scheduler scheduler, Consumer<? super Throwable> failureListener) {
        this.clock = clock;
        this.paceAudio = paceAudio;
        this.maxQueueTimeNanos = maxQueueTimeNanos;
        this.failureListener = Objects.requireNonNull(failureListener, "failureListener");
        this.lock = new ReentrantLock();
        this.wake = lock.newCondition();
        this.queues = new EnumMap<>(Priority.class);
        for (var priority : Priority.values()) {
            queues.put(priority, new ArrayDeque<>());
        }
        this.probes = new ArrayDeque<>();
        this.pacingRateBps = pacingRateBps;
        this.alr = new AlrDetector(pacingRateBps);
        if (scheduler != null) {
            this.timerScope = logContext.call(() -> new TaskScope(scheduler));
            this.scheduledTimer = new ScheduledTimer(timerScope, clock, this::runScheduled);
        } else {
            this.timerScope = null;
            this.scheduledTimer = null;
        }
        if (scheduler == null && threadFactory != null) {
            var thread = ContextThreads.newThread(logContext,
                    ParleyRuntime.roleThreads(threadFactory, ParleyThreadRole.PACER), this::run);
            thread.start();
        }
        if (scheduledTimer != null) {
            scheduledTimer.wake();
        }
    }

    /// Queues `plainRtp` for sending, or sends it at once on the calling thread when it is unpaced audio with no
    /// audio queued or being sent ahead of it (see the class documentation); ownership of the buffer passes to the
    /// pacer. A packet scheduled after [#close()] is dropped.
    ///
    /// @param plainRtp the unprotected RTP packet, positioned at its first byte with its limit at its end
    /// @param priority the priority class
    /// @param ssrc     the synchronization source of the packet
    /// @param sink     where the packet is sent when its turn comes
    @Override
    public void schedule(ByteBuffer plainRtp, Priority priority, long ssrc, PacketSink sink) {
        Objects.requireNonNull(plainRtp, "plainRtp");
        Objects.requireNonNull(priority, "priority");
        Objects.requireNonNull(sink, "sink");
        var now = clock.nanos();
        lock.lock();
        try {
            if (closed) {
                return;
            }
            if (priority == Priority.AUDIO && !paceAudio && !audioInFlight && queues.get(Priority.AUDIO).isEmpty()) {
                audioInFlight = true;
                advance(now);
            } else {
                enqueueLocked(plainRtp, priority, ssrc, sink, now);
                return;
            }
        } finally {
            lock.unlock();
        }
        sendInline(plainRtp, sink, now);
    }

    /// Sends one audio packet on the calling thread, which holds the right to send audio ([#audioInFlight]), then
    /// accounts it as the pacer's thread accounts a packet it sent and hands the right back, waking the pacer's
    /// thread when audio queued behind the send waits for it.
    private void sendInline(ByteBuffer plainRtp, PacketSink sink, long nowNanos) {
        var size = plainRtp.remaining();
        var sent = false;
        try {
            sent = send(plainRtp, sink, null);
        } finally {
            account(size, null, sent, nowNanos, true, true);
        }
    }

    /// Queues one packet, waking the pacer's thread when it idles with nothing queued or for audio; the caller holds
    /// [#lock].
    private void enqueueLocked(ByteBuffer plainRtp, Priority priority, long ssrc, PacketSink sink, long now) {
        var wasEmpty = queuedPackets == 0;
        var queued = new Queued(plainRtp, priority, ssrc, sink, now, plainRtp.remaining());
        queues.get(level(priority)).addLast(queued);
        queuedBytes += queued.size();
        queuedPackets++;
        enforceQueueBound(now);
        // A packet behind others leaves the pacer's wake-up, set by the budget, where it is; waking it is only
        // needed when it idles with nothing queued, or for audio, which may leave without waiting for the budget
        if (wasEmpty || priority == Priority.AUDIO) {
            signalLocked();
        }
    }

    /// {@return the queue a priority is held in: FEC shares the video queue}
    ///
    /// @param priority the priority of a scheduled packet
    private static Priority level(Priority priority) {
        return priority == Priority.FEC ? Priority.VIDEO : priority;
    }

    /// Sets the rate media leaves the pacer at; the pacer also takes it as the rate the senders aim for when it
    /// decides whether they are application-limited.
    ///
    /// @param bitsPerSecond the pacing rate, positive
    /// @throws IllegalArgumentException if `bitsPerSecond` is not positive
    public void setPacingRate(long bitsPerSecond) {
        setPacingAndTarget(bitsPerSecond, bitsPerSecond);
    }

    /// Sets the pacing rate and the padding rate together, so the pacer never runs a step with one of an old update
    /// and the other of a new one; as with [#setPacingRate(long)], the pacer takes the pacing rate as the rate the
    /// senders aim for when it decides whether they are application-limited ([#alrStartNanos()]).
    ///
    /// @param pacingBps  the pacing rate, positive
    /// @param paddingBps the padding rate, zero or positive; see [#setPaddingRate(long)]
    /// @throws IllegalArgumentException if `pacingBps` is not positive or `paddingBps` is negative
    public void setRates(long pacingBps, long paddingBps) {
        if (pacingBps <= 0) {
            throw new IllegalArgumentException("pacingBps must be positive: " + pacingBps);
        }
        if (paddingBps < 0) {
            throw new IllegalArgumentException("paddingBps must not be negative: " + paddingBps);
        }
        lock.lock();
        try {
            pacingRateBps = pacingBps;
            paddingRateBps = paddingBps;
            alr.setTargetBitrate(pacingBps);
            signalLocked();
        } finally {
            lock.unlock();
        }
    }

    /// Sets the pacing rate and the target rate the application-limited detection compares the sent rate with.
    ///
    /// @param pacingBps the pacing rate, positive
    /// @param targetBps the senders' target rate, positive
    void setPacingAndTarget(long pacingBps, long targetBps) {
        if (pacingBps <= 0 || targetBps <= 0) {
            throw new IllegalArgumentException("rates must be positive: " + pacingBps + ", " + targetBps);
        }
        lock.lock();
        try {
            pacingRateBps = pacingBps;
            alr.setTargetBitrate(targetBps);
            signalLocked();
        } finally {
            lock.unlock();
        }
    }

    /// Sets the rate the pacer keeps the link busy at with padding when the media queue is empty; zero disables
    /// padding. Padding starts only once some media has been sent.
    ///
    /// @param bitsPerSecond the padding rate, zero or positive
    /// @throws IllegalArgumentException if `bitsPerSecond` is negative
    public void setPaddingRate(long bitsPerSecond) {
        if (bitsPerSecond < 0) {
            throw new IllegalArgumentException("bitsPerSecond must not be negative: " + bitsPerSecond);
        }
        lock.lock();
        try {
            paddingRateBps = bitsPerSecond;
            signalLocked();
        } finally {
            lock.unlock();
        }
    }

    /// Changes the queue time bound and whether audio waits for the budget, as a reconfiguration of the controller
    /// does; packets already queued are drained under the new values.
    ///
    /// @param maxQueueTimeNanos the queue time bound, positive
    /// @param paceAudio         whether audio waits for the budget
    void setQueueLimits(long maxQueueTimeNanos, boolean paceAudio) {
        lock.lock();
        try {
            this.maxQueueTimeNanos = maxQueueTimeNanos;
            this.paceAudio = paceAudio;
            signalLocked();
        } finally {
            lock.unlock();
        }
    }

    /// Holds every packet but audio and the rest of a probe cluster under way while `congested` is `true` and the
    /// clock has not reached `untilNanos`, as the congestion window pushback asks when more bytes are in flight than
    /// the window allows; releasing it, or reaching `untilNanos`, resumes pacing at once.
    ///
    /// While it holds them, the pacer sends a keep-alive every 500 ms, so a sender without audio still draws the
    /// feedback that can release it (see the class documentation). A controller sets the time to when it would stop
    /// trusting the state it based the hold on, so a hold whose release never comes lifts on its own.
    ///
    /// @param congested  whether the congestion window is full
    /// @param untilNanos when the window stops applying, on the pacer's clock, the moment the controller's feedback
    ///                   times out; ignored when `congested` is `false`
    public void setCongested(boolean congested, long untilNanos) {
        lock.lock();
        try {
            if (this.congested != congested || congested && congestedUntilNanos != untilNanos) {
                this.congested = congested;
                this.congestedUntilNanos = untilNanos;
                signalLocked();
            }
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the pacer holds non-audio packets because the congestion window is full}
    public boolean isCongested() {
        var now = clock.nanos();
        lock.lock();
        try {
            return holding(now);
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the congestion window holds the pacer's packets at `nowNanos`}; called under the lock
    private boolean holding(long nowNanos) {
        return congested && nowNanos < congestedUntilNanos;
    }

    /// Installs the padding source of an RTP session, which sends padding and probe bytes through its own send path,
    /// replacing the previous one. Until one is installed, probes carry only queued media and no padding is sent.
    ///
    /// @param source the session's padding source
    @Override
    public void setPaddingSource(OutgoingPacketScheduler.PaddingSource source) {
        Objects.requireNonNull(source, "source");
        lock.lock();
        try {
            paddingSource = source;
            signalLocked();
        } finally {
            lock.unlock();
        }
    }

    /// {@return how long the oldest queued packet has waited; zero when the queue is empty}
    public Duration queueDelay() {
        var now = clock.nanos();
        lock.lock();
        try {
            var oldest = oldestEnqueueNanos();
            return oldest != Long.MAX_VALUE ? Duration.ofNanos(Math.max(0, now - oldest)) : Duration.ZERO;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the bytes waiting in the queue}
    public long queuedBytes() {
        lock.lock();
        try {
            return queuedBytes;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the packets waiting in the queue}
    public int queuedPackets() {
        lock.lock();
        try {
            return queuedPackets;
        } finally {
            lock.unlock();
        }
    }

    /// {@inheritDoc}
    ///
    /// @implNote This implementation scans its queues. The session asks only before it pads, which the pacer
    /// requests when its queues were empty, so the scan almost always finds them empty or nearly so; the packet the
    /// pacer thread is sending is not in a queue, but the padding source runs on that thread after the send.
    @Override
    public boolean holds(long ssrc) {
        lock.lock();
        try {
            if (queuedPackets == 0) {
                return false;
            }
            for (var queue : queues.values()) {
                for (var queued : queue) {
                    if (queued.ssrc() == ssrc) {
                        return true;
                    }
                }
            }
            return false;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the current pacing rate, in bits per second}
    public long pacingRate() {
        lock.lock();
        try {
            return pacingRateBps;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the packets handed to their sink so far, padding included}
    public long sentPackets() {
        lock.lock();
        try {
            return sentPackets;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the bytes handed to their sink so far, padding included}
    public long sentBytes() {
        lock.lock();
        try {
            return sentBytes;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the audio packets sent inline, on the thread that scheduled them, rather than by the pacer's thread;
    /// included in [#sentPackets()]}
    public long inlinePackets() {
        lock.lock();
        try {
            return inlinePackets;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the packets whose sink threw}
    public long failedPackets() {
        lock.lock();
        try {
            return failedPackets;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the packets dropped from the queue because they waited longer than twice the maximum queue time}
    public long droppedPackets() {
        lock.lock();
        try {
            return droppedPackets;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the pacer steps that failed with an unexpected exception and were skipped}
    public long failures() {
        lock.lock();
        try {
            return failures;
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the pacer is closed, by [#close()] or after a failure}
    public boolean isClosed() {
        lock.lock();
        try {
            return closed;
        } finally {
            lock.unlock();
        }
    }

    /// Stops the pacer thread and drops the queued packets. Idempotent.
    @Override
    public void close() {
        lock.lock();
        try {
            closed = true;
            for (var queue : queues.values()) {
                queue.clear();
            }
            probes.clear();
            queuedBytes = 0;
            queuedPackets = 0;
            wake.signalAll();
        } finally {
            lock.unlock();
        }
        if (timerScope != null) {
            timerScope.close();
        }
    }

    /// Wakes the pacer's thread, or arms its task on the scheduler, to look at its queues again; the caller holds
    /// [#lock].
    private void signalLocked() {
        signalled = true;
        wake.signalAll();
        if (scheduledTimer != null) {
            scheduledTimer.wake();
        }
    }

    /// Queues a probe cluster; clusters are sent one after the other, each until it sent its packets and bytes or for
    /// at most one second, with queued media and, when the queue runs dry, padding from the session. A cluster added
    /// after [#close()] is dropped.
    ///
    /// The packets of a cluster leave at its rate whatever the pacing rate, and only a probe already under way passes
    /// a full congestion window ([#setCongested(boolean, long)]). While the pacer hands one of them to the session,
    /// [#currentProbe()] names the cluster on the sending thread.
    ///
    /// @param cluster the cluster
    public void addProbe(ProbeCluster cluster) {
        Objects.requireNonNull(cluster, "cluster");
        lock.lock();
        try {
            if (!closed) {
                probes.addLast(new ProbeState(cluster));
                signalLocked();
            }
        } finally {
            lock.unlock();
        }
    }

    /// {@return the probe cluster the pacer is sending a packet of on the calling thread, or `null` on any other thread
    /// or outside such a send}
    ///
    /// The pacer binds the cluster while it calls the [OutgoingPacketScheduler.PacketSink] of a probe packet or asks
    /// the session's padding source for probe padding, and the RTP session reports the packet to its
    /// [com.github.auties00.parley.rtp.session.TransportFeedbackObserver] from inside that call, so a controller's
    /// [CongestionController#onPacketSent(com.github.auties00.parley.rtp.session.SentPacket)] reads here which
    /// cluster a packet belongs to.
    ///
    /// @apiNote The call allocates nothing, so a controller reads it for every packet it is told of.
    public static ProbeCluster currentProbe() {
        return PROBE.isBound() ? PROBE.get() : null;
    }

    /// {@return when the senders became application-limited, empty when they are not}
    ///
    /// The pacer runs an [AlrDetector] with [AlrDetector.Parameters#DEFAULT] over the bytes it sends, against the
    /// target rate: the pacing rate given to [#setPacingRate(long)] or [#setRates(long, long)], or the target the
    /// built-in controller sets with it. A controller that needs other thresholds runs a detector of its own.
    public OptionalLong alrStartNanos() {
        lock.lock();
        try {
            return alr.alrStartNanos();
        } finally {
            lock.unlock();
        }
    }

    /// Sends every packet due at `nowNanos`.
    ///
    /// @param nowNanos the current time
    /// @return when the pacer next has something to do
    long process(long nowNanos) {
        while (true) {
            Queued packet;
            ProbeState probe;
            int paddingBytes;
            lock.lock();
            try {
                if (closed) {
                    return Long.MAX_VALUE;
                }
                advance(nowNanos);
                enforceQueueBound(nowNanos);
                var next = nextAction(nowNanos);
                if (next != ACTION_READY) {
                    return next;
                }
                packet = actionPacket;
                probe = actionProbe;
                paddingBytes = actionPaddingBytes;
                actionPacket = null;
                actionProbe = null;
            } finally {
                lock.unlock();
            }
            perform(packet, probe, paddingBytes, nowNanos);
        }
    }

    /// {@return the time to wake up at, or [#ACTION_READY] with the chosen action in the `action` fields}
    private long nextAction(long nowNanos) {
        if (audioInFlight && !queues.get(Priority.AUDIO).isEmpty()) {
            // Audio queued behind an inline send leaves after it; the send's end signals this thread
            audioWaiting = true;
            return Long.MAX_VALUE;
        }
        var held = holding(nowNanos);
        if (held && !probeUnderWay(nowNanos)) {
            var audio = queues.get(Priority.AUDIO).peekFirst();
            if (audio != null && (!paceAudio || mediaDebtBytes <= 0)) {
                return media(poll(Priority.AUDIO), null);
            }
            var keepAlive = lastSentNanos == Long.MIN_VALUE ? nowNanos : lastSentNanos + KEEP_ALIVE_NANOS;
            if (keepAlive <= nowNanos) {
                var highest = pollHighest();
                if (highest != null) {
                    return media(highest, null);
                }
                if (paddingSource != null && mediaSent) {
                    // Counted as sent whatever the source produced, so a source with nothing to pad with is asked
                    // again only at the next keep-alive
                    lastSentNanos = nowNanos;
                    return padding(MIN_PADDING_BYTES, null);
                }
                keepAlive = nowNanos + KEEP_ALIVE_NANOS;
            }
            var wake = Math.min(Math.min(keepAlive, congestedUntilNanos), nowNanos + IDLE_NANOS);
            if (audio != null) {
                wake = Math.min(wake, nowNanos + Math.max(1, (long) (mediaDebtBytes * 8e9 / effectiveRate(nowNanos))));
            }
            return wake;
        }
        while (!probes.isEmpty()) {
            var probe = probes.peekFirst();
            if (probe.startNanos == Long.MIN_VALUE) {
                probe.startNanos = nowNanos;
            }
            if (probe.complete() || nowNanos - probe.startNanos > PROBE_TIMEOUT_NANOS) {
                probes.removeFirst();
                continue;
            }
            var dueNanos = probe.startNanos + (long) (probe.bytesSent * 8e9 / probe.cluster.bitrateBps());
            if (dueNanos > nowNanos) {
                var audio = queues.get(Priority.AUDIO).peekFirst();
                if (audio != null && !paceAudio) {
                    return media(poll(Priority.AUDIO), null);
                }
                return dueNanos;
            }
            var packet = pollHighest();
            if (packet != null) {
                return media(packet, probe);
            }
            if (paddingSource == null) {
                probes.removeFirst();
                if (held) {
                    // the full window let the cluster under way through, not the next one
                    return nextAction(nowNanos);
                }
                continue;
            }
            // Every request of a cluster has the same size, at least that of the packet the cluster began with: the
            // probe estimator leaves the last sent packet out of the send rate and the first received one out of the
            // receive rate, so a cluster that began with a large packet (a queued media packet included) and ended
            // with small ones would read as one the path slowed down even when it kept the pace
            var bytes = Math.clamp(Math.max(Math.ceilDiv(probe.cluster.minBytes(), probe.cluster.minPackets()),
                    probe.firstPacketBytes), MIN_PADDING_BYTES, MAX_PADDING_BYTES);
            return padding(bytes, probe);
        }
        var highest = peekHighest();
        if (highest != null) {
            if (highest.priority() == Priority.AUDIO && !paceAudio) {
                return media(poll(highest.priority()), null);
            }
            var rate = effectiveRate(nowNanos);
            var burst = rate * BURST_NANOS / 8e9;
            var allowance = Math.max(0, burst - highest.size());
            if (mediaDebtBytes <= allowance) {
                return media(poll(highest.priority()), null);
            }
            // Sleeps until half the burst drained rather than until the next packet fits, so one wake-up sends half
            // a burst and a late wake-up still finds debt left to drain
            var resume = Math.min(allowance, burst / 2);
            return nowNanos + Math.max(1, (long) ((mediaDebtBytes - resume) * 8e9 / rate));
        }
        if (paddingRateBps > 0 && mediaSent && paddingSource != null) {
            if (paddingDebtBytes <= 0) {
                var bytes = Math.clamp(paddingRateBps * PADDING_STEP_NANOS / 8 / 1_000_000_000L,
                        MIN_PADDING_BYTES, MAX_PADDING_BYTES);
                return padding(bytes, null);
            }
            return nowNanos + Math.max(1, (long) (paddingDebtBytes * 8e9 / paddingRateBps));
        }
        if (mediaDebtBytes <= 0 && alr.inAlr()) {
            // Nothing is queued or due and passing time changes nothing: every change that gives the pacer work
            // signals it
            return Long.MAX_VALUE;
        }
        return nowNanos + IDLE_NANOS;
    }

    /// {@return whether the first probe cluster has started and is neither complete nor timed out} A full congestion
    /// window does not stop such a cluster: its rate is measured from the first to the last of its packets, so one
    /// held half way would report the pause as the capacity of the path. Called under the lock.
    private boolean probeUnderWay(long nowNanos) {
        var probe = probes.peekFirst();
        return probe != null && probe.startNanos != Long.MIN_VALUE && !probe.complete()
                && nowNanos - probe.startNanos <= PROBE_TIMEOUT_NANOS;
    }

    /// Chooses sending `packet` as the next action.
    ///
    /// @return [#ACTION_READY]
    private long media(Queued packet, ProbeState probe) {
        actionPacket = packet;
        actionProbe = probe;
        if (packet.priority() == Priority.AUDIO) {
            audioInFlight = true;
        }
        return ACTION_READY;
    }

    /// Chooses sending `bytes` of padding as the next action.
    ///
    /// @return [#ACTION_READY]
    private long padding(int bytes, ProbeState probe) {
        actionPacket = null;
        actionProbe = probe;
        actionPaddingBytes = bytes;
        return ACTION_READY;
    }

    /// Performs the action [#nextAction(long)] chose: sends `packet`, or asks for `paddingBytes` of padding when it
    /// is `null`.
    private void perform(Queued packet, ProbeState probe, int paddingBytes, long nowNanos) {
        if (packet != null) {
            var sent = false;
            try {
                sent = send(packet.packet(), packet.sink(), probe);
            } finally {
                account(packet.size(), probe, sent, nowNanos, packet.priority() == Priority.AUDIO, false);
            }
            return;
        }
        OutgoingPacketScheduler.PaddingSource source;
        lock.lock();
        try {
            source = paddingSource;
        } finally {
            lock.unlock();
        }
        sendPadding(source, paddingBytes, probe, nowNanos);
    }

    /// Asks the session's padding source for `bytes` of padding inside the probe binding, and accounts what it sent.
    private void sendPadding(OutgoingPacketScheduler.PaddingSource source, int bytes, ProbeState probe,
                             long nowNanos) {
        int sent;
        try {
            if (source == null) {
                sent = 0;
            } else if (probe == null) {
                sent = source.sendPadding(bytes, false);
            } else {
                sent = ScopedValue.where(PROBE, probe.cluster).call(() -> source.sendPadding(bytes, true));
            }
        } catch (IOException | RuntimeException exception) {
            LOGGER.log(System.Logger.Level.DEBUG, "The session's padding source failed", exception);
            sent = 0;
        }
        if (sent <= 0) {
            lock.lock();
            try {
                if (probe != null) {
                    // A source refuses while packets scheduled after the padding was chosen wait, and the probe
                    // then goes on with those packets; with nothing queued it has nothing to pad with
                    if (queuedPackets == 0) {
                        probes.remove(probe);
                    }
                } else {
                    paddingDebtBytes += bytes;
                }
            } finally {
                lock.unlock();
            }
            return;
        }
        account(sent, probe, true, nowNanos, false, false);
    }

    private boolean send(ByteBuffer packet, PacketSink sink, ProbeState probe) {
        try {
            if (probe == null) {
                sink.send(packet);
            } else {
                ScopedValue.where(PROBE, probe.cluster).call(() -> {
                    sink.send(packet);
                    return null;
                });
            }
            return true;
        } catch (IOException | RuntimeException exception) {
            LOGGER.log(System.Logger.Level.DEBUG, "Dropping a packet the sink failed to send", exception);
            return false;
        }
    }

    /// Accounts one packet handed to its sink, or that the sink failed to send.
    ///
    /// @param audio  whether it was an audio packet, whose send held [#audioInFlight], which this hands back
    /// @param inline whether it was sent inline on the thread that scheduled it
    private void account(int size, ProbeState probe, boolean sent, long nowNanos, boolean audio, boolean inline) {
        lock.lock();
        try {
            if (audio) {
                audioInFlight = false;
                if (audioWaiting) {
                    audioWaiting = false;
                    signalLocked();
                }
            }
            if (inline && sent) {
                inlinePackets++;
            }
            if (probe != null) {
                if (sent && probe.firstPacketBytes == 0) {
                    probe.firstPacketBytes = size;
                }
                probe.bytesSent += size;
                probe.packetsSent++;
            }
            // A failed send counts too, so a sink that keeps failing cannot turn the keep-alive into a burst
            lastSentNanos = Math.max(lastSentNanos, nowNanos);
            if (!sent) {
                failedPackets++;
                return;
            }
            sentPackets++;
            sentBytes += size;
            if (inline && !mediaSent && paddingRateBps > 0) {
                // Padding starts once media was sent, and a thread waiting with nothing queued learns it only here
                signalLocked();
            }
            mediaSent = true;
            var maxDebt = pacingRateBps * MAX_DEBT_NANOS / 8e9;
            mediaDebtBytes = Math.min(mediaDebtBytes + size, maxDebt);
            paddingDebtBytes = Math.min(paddingDebtBytes + size, Math.max(paddingRateBps * MAX_DEBT_NANOS / 8e9, size));
            alr.onBytesSent(size, nowNanos);
        } finally {
            lock.unlock();
        }
    }

    private void advance(long nowNanos) {
        if (!processed) {
            processed = true;
            lastProcessNanos = nowNanos;
        }
        var elapsed = Math.clamp(nowNanos - lastProcessNanos, 0, MAX_ELAPSED_NANOS);
        lastProcessNanos = Math.max(lastProcessNanos, nowNanos);
        if (elapsed > 0) {
            mediaDebtBytes = Math.max(0, mediaDebtBytes - effectiveRate(nowNanos) * elapsed / 8e9);
            paddingDebtBytes = Math.max(0, paddingDebtBytes - paddingRateBps * elapsed / 8e9);
            alr.onBytesSent(0, nowNanos);
        }
    }

    /// Drops the oldest droppable packets while the oldest queued packet has waited longer than twice the maximum
    /// queue time: retransmissions first, then the oldest of video, FEC and padding. Audio is never dropped. Called
    /// under the lock.
    private void enforceQueueBound(long nowNanos) {
        var bound = 2 * maxQueueTimeNanos;
        while (true) {
            var oldest = Long.MAX_VALUE;
            for (var priority : DROPPABLE) {
                var first = queues.get(priority).peekFirst();
                if (first != null) {
                    oldest = Math.min(oldest, first.enqueuedNanos());
                }
            }
            if (oldest == Long.MAX_VALUE || nowNanos - oldest <= bound) {
                return;
            }
            Priority victim;
            if (!queues.get(Priority.RETRANSMISSION).isEmpty()) {
                victim = Priority.RETRANSMISSION;
            } else {
                var video = queues.get(Priority.VIDEO).peekFirst();
                var padding = queues.get(Priority.PADDING).peekFirst();
                victim = video != null && (padding == null || video.enqueuedNanos() <= padding.enqueuedNanos())
                        ? Priority.VIDEO : Priority.PADDING;
            }
            poll(victim);
            droppedPackets++;
        }
    }

    private double effectiveRate(long nowNanos) {
        double rate = pacingRateBps;
        if (queuedBytes > 0) {
            var oldest = oldestEnqueueNanos();
            if (oldest != Long.MAX_VALUE) {
                var timeLeft = Math.max(1_000_000L, maxQueueTimeNanos - (nowNanos - oldest));
                rate = Math.max(rate, queuedBytes * 8e9 / timeLeft);
            }
        }
        return rate;
    }

    private long oldestEnqueueNanos() {
        var oldest = Long.MAX_VALUE;
        for (var priority : PRIORITIES) {
            var queue = queues.get(priority);
            var first = queue == null ? null : queue.peekFirst();
            if (first != null && first.enqueuedNanos() < oldest) {
                oldest = first.enqueuedNanos();
            }
        }
        return oldest;
    }

    private Queued peekHighest() {
        for (var priority : PRIORITIES) {
            var first = queues.get(priority).peekFirst();
            if (first != null) {
                return first;
            }
        }
        return null;
    }

    private Queued pollHighest() {
        var highest = peekHighest();
        return highest == null ? null : poll(highest.priority());
    }

    private Queued poll(Priority priority) {
        var packet = queues.get(level(priority)).pollFirst();
        if (packet != null) {
            queuedBytes -= packet.size();
            queuedPackets--;
        }
        return packet;
    }

    /// Runs the pacer: one [#process(long)] step and one wait per iteration, each iteration isolated, so a failure
    /// costs that iteration only.
    private void run() {
        var consecutiveFailures = 0;
        while (true) {
            try {
                var next = process(clock.nanos());
                if (!await(next)) {
                    return;
                }
                consecutiveFailures = 0;
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException exception) {
                consecutiveFailures++;
                lock.lock();
                try {
                    failures++;
                } finally {
                    lock.unlock();
                }
                if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES) {
                    fail(exception);
                    return;
                }
                LOGGER.log(System.Logger.Level.WARNING, "A pacer step failed; skipping it", exception);
                if (!backOff()) {
                    return;
                }
            } catch (Error error) {
                fail(error);
                throw error;
            }
        }
    }

    /// Runs one [#process(long)] step as a task of the scheduler and arms the next, the scheduled counterpart of
    /// [#run()]: a failed step is counted and retried after a back-off, and [#MAX_CONSECUTIVE_FAILURES] in a row, or
    /// an [Error], stop the pacer.
    private void runScheduled() {
        try {
            var next = process(clock.nanos());
            scheduledFailures = 0;
            scheduledTimer.wakeAt(next);
        } catch (RuntimeException exception) {
            scheduledFailures++;
            lock.lock();
            try {
                failures++;
            } finally {
                lock.unlock();
            }
            if (scheduledFailures >= MAX_CONSECUTIVE_FAILURES) {
                fail(exception);
                return;
            }
            LOGGER.log(System.Logger.Level.WARNING, "A pacer step failed; skipping it", exception);
            try {
                scheduledTimer.wakeAt(clock.nanos() + FAILURE_BACKOFF_NANOS);
            } catch (RuntimeException clockFailure) {
                fail(clockFailure);
            }
        } catch (Error error) {
            fail(error);
            throw error;
        }
    }

    /// Waits until `next` or a signal; returns `false` once the pacer is closed.
    private boolean await(long next) throws InterruptedException {
        // a sink may leave its interrupt status set; nothing else interrupts this thread, close() signals it
        Thread.interrupted();
        lock.lock();
        try {
            if (closed) {
                return false;
            }
            if (signalled) {
                signalled = false;
                return true;
            }
            if (next == Long.MAX_VALUE) {
                wake.await();
            } else {
                var wait = next - clock.nanos();
                if (wait > 0) {
                    wake.await(wait, TimeUnit.NANOSECONDS);
                }
            }
            signalled = false;
            return !closed;
        } finally {
            lock.unlock();
        }
    }

    /// Waits a moment after a failed iteration without reading the clock, which may be what failed; returns `false`
    /// once the pacer is closed.
    private boolean backOff() {
        // a sink may leave its interrupt status set; nothing else interrupts this thread, close() signals it
        Thread.interrupted();
        lock.lock();
        try {
            if (!closed) {
                wake.awaitNanos(FAILURE_BACKOFF_NANOS);
            }
            return !closed;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return false;
        } finally {
            lock.unlock();
        }
    }

    /// Closes the pacer after a failure it cannot go on from and reports it.
    private void fail(Throwable cause) {
        LOGGER.log(System.Logger.Level.ERROR, "The pacer stopped after a failure", cause);
        close();
        try {
            failureListener.accept(cause);
        } catch (RuntimeException exception) {
            LOGGER.log(System.Logger.Level.WARNING, "The pacer failure listener failed", exception);
        }
    }

    /// {@return a builder of a pacer that reads time from `clock` and starts its thread from `threadFactory`}
    ///
    /// @param clock         the clock every time of the pacer is read from, the clock of its controller
    /// @param threadFactory the factory of the pacer's thread; one taken from a [ParleyRuntime] starts it from the
    ///                      runtime's [ParleyThreadRole#PACER] role
    public static Builder builder(MonotonicClock clock, ThreadFactory threadFactory) {
        return new Builder(Objects.requireNonNull(clock, "clock"),
                Objects.requireNonNull(threadFactory, "threadFactory"));
    }

    /// {@return a builder of a pacer that reads time from the clock of `runtime` and runs on its
    /// [scheduler][ParleyRuntime#scheduler()] when it has one, on a thread of its [ParleyThreadRole#PACER] role
    /// otherwise}
    ///
    /// @param runtime the runtime
    public static Builder builder(ParleyRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime");
        var builder = new Builder(runtime.clock(), runtime.threads(ParleyThreadRole.PACER));
        runtime.scheduler().ifPresent(builder::scheduler);
        return builder;
    }

    /// Builds a [Pacer]; every setting but the clock and the thread factory has a default.
    ///
    /// A builder is not safe for concurrent use; the pacer it builds is.
    public static final class Builder {
        private final MonotonicClock clock;
        private final ThreadFactory threadFactory;
        private long pacingRateBps = (long) (CongestionConfig.DEFAULT_START_BITRATE_BPS
                * CongestionConfig.DEFAULT_PACING_FACTOR);
        private long paddingRateBps;
        private Duration maxQueueTime = CongestionConfig.DEFAULT_MAX_QUEUE_TIME;
        private boolean paceAudio;
        private Consumer<? super Throwable> failureListener = _ -> {
        };
        private Scheduler scheduler;

        private Builder(MonotonicClock clock, ThreadFactory threadFactory) {
            this.clock = clock;
            this.threadFactory = threadFactory;
        }

        /// Sets the pacing rate the pacer starts at; the default start target times the default pacing factor,
        /// 750 kbit/s, unless set.
        ///
        /// @param bitsPerSecond the initial pacing rate, positive
        /// @return this builder
        /// @throws IllegalArgumentException if `bitsPerSecond` is not positive
        public Builder pacingRate(long bitsPerSecond) {
            if (bitsPerSecond <= 0) {
                throw new IllegalArgumentException("bitsPerSecond must be positive: " + bitsPerSecond);
            }
            this.pacingRateBps = bitsPerSecond;
            return this;
        }

        /// Sets the padding rate the pacer starts at; none unless set.
        ///
        /// @param bitsPerSecond the initial padding rate, zero or positive
        /// @return this builder
        /// @throws IllegalArgumentException if `bitsPerSecond` is negative
        public Builder paddingRate(long bitsPerSecond) {
            if (bitsPerSecond < 0) {
                throw new IllegalArgumentException("bitsPerSecond must not be negative: " + bitsPerSecond);
            }
            this.paddingRateBps = bitsPerSecond;
            return this;
        }

        /// Sets the longest a packet should wait in the pacer (see the class documentation's queue bounds);
        /// [CongestionConfig#DEFAULT_MAX_QUEUE_TIME] unless set.
        ///
        /// @param maxQueueTime the queue time bound, positive, at most one day
        /// @return this builder
        /// @throws IllegalArgumentException if `maxQueueTime` is not positive or longer than one day
        public Builder maxQueueTime(Duration maxQueueTime) {
            Objects.requireNonNull(maxQueueTime, "maxQueueTime");
            if (maxQueueTime.isNegative() || maxQueueTime.isZero()) {
                throw new IllegalArgumentException("maxQueueTime must be positive: " + maxQueueTime);
            }
            Timeouts.checkSetting(maxQueueTime, "maxQueueTime");
            this.maxQueueTime = maxQueueTime;
            return this;
        }

        /// Sets whether audio waits for the pacing budget like the other packets; by default it does not, and leaves
        /// inline (see the class documentation).
        ///
        /// @param paceAudio whether audio is paced
        /// @return this builder
        public Builder paceAudio(boolean paceAudio) {
            this.paceAudio = paceAudio;
            return this;
        }

        /// Sets the listener told once, on the pacer's thread, when the pacer stops after a failure it cannot go on
        /// from; one that ignores it unless set.
        ///
        /// @param failureListener the listener
        /// @return this builder
        public Builder failureListener(Consumer<? super Throwable> failureListener) {
            this.failureListener = Objects.requireNonNull(failureListener, "failureListener");
            return this;
        }

        /// Runs the pacer as tasks on `scheduler` instead of a thread of its own: each step sends what is due and
        /// arms the next one, and the thread factory starts no thread. The scheduler should read the pacer's clock;
        /// the pacer never closes it, and cancels its own task when it closes.
        ///
        /// Every packet the pacer holds back is then handed to its sink on the scheduler's thread, so a sink that
        /// blocks delays every other timer sharing the scheduler.
        ///
        /// @param scheduler the scheduler
        /// @return this builder
        public Builder scheduler(Scheduler scheduler) {
            this.scheduler = Objects.requireNonNull(scheduler, "scheduler");
            return this;
        }

        /// {@return the pacer, its thread started or its first task scheduled}
        ///
        /// @throws IllegalStateException if the thread factory refuses to create the thread
        public Pacer build() {
            var pacer = new Pacer(clock, pacingRateBps, maxQueueTime.toNanos(), paceAudio, threadFactory, scheduler,
                    failureListener);
            if (paddingRateBps > 0) {
                pacer.setPaddingRate(paddingRateBps);
            }
            return pacer;
        }
    }
}
