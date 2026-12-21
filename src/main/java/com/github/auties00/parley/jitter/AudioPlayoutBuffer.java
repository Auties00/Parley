package com.github.auties00.parley.jitter;

import com.github.auties00.parley.collect.SortedLongMap;
import com.github.auties00.parley.diagnostics.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.media.AudioFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.Depacketizer;
import com.github.auties00.parley.payload.ParsedPacket;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.PayloadFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.AudioLevel;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.rtp.session.NtpRtpMapping;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.UnaryOperator;

/// An adaptive playout buffer for one incoming audio stream: it absorbs network jitter and hands out exactly one
/// outcome per frame duration, at the instant that audio should play.
///
/// The receiving thread [inserts][#insert(RtpPacket,long)] packets as they arrive; the playing thread calls
/// [#next()], which blocks until the next playout instant and returns the frame due then, or says the frame is
/// [missing][AudioPlayout.Missing] (lost or late, to conceal) or that the sender is [silent][AudioPlayout.Silence]
/// (discontinuous transmission). The buffer never decodes or time-stretches audio: it tells the application when to
/// conceal and when frames were dropped.
///
/// {@snippet lang = java :
/// var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults());
/// receiveStream.setPacketReceiver(packet -> buffer.insert(packet, clock.nanos()));
/// Thread.ofVirtual().start(() -> {
///     try {
///         while (true) {
///             play(buffer.next());
///         }
///     } catch (NoSuchElementException | InterruptedException end) {
///         // The buffer was closed, or the thread interrupted
///     }
/// });
/// }
///
/// # Delay
///
/// The buffer delays each frame by a target delay, which its [PlayoutDelayPolicy] estimates and the buffer keeps
/// within the bounds the application and the sender set. The rest of this section describes the default policy,
/// [PlayoutDelayPolicy#adaptive()]; another policy replaces the estimate and the decisions to grow or shrink the
/// delay, while the bounds, the talkspurt restarts and the accounting of the delay the buffer added itself stay the
/// buffer's.
///
/// The default target is the 95th percentile of the recent packet delays (each packet's
/// transit time above the fastest recent one) or twice the RFC 3550 interarrival jitter, whichever is larger, kept
/// between the configured minimum and maximum, never below the `jitterBufferTarget`, and within the bounds of the
/// `playout-delay` header extension when the stream carries it. At the start of each
/// talkspurt (a packet with the marker bit after silence or loss) the schedule restarts at the current target,
/// dropping the silence frames still buffered. While
/// audio plays, the buffer keeps the actual delay between the target and two frames above it: below the target it
/// conceals one extra frame to grow the delay ([AudioPlayoutStatistics#insertedSamplesForDeceleration()]), more than
/// two frames above it skips one frame to shrink it ([AudioPlayoutStatistics#removedSamplesForAcceleration()]), at
/// most once per ten frames. The delay the buffer added itself by concealing, to grow the delay or across an
/// underrun, does not count toward the two frames until playout gives it back, so a sender that switches to a
/// shorter frame duration does not have its audio skipped for a frame the buffer concealed at the longer one. The
/// delay never settles below the target, so a packet held back by as much as the target covers still plays. Like
/// the target, the actual delay is counted above the fastest recent transit time
/// (the delay the newest buffered packet would have had, had it arrived that fast), so the jitter of single arrivals
/// does not alternate the two adaptations on a stationary network. A [SyncGroup] the buffer belongs to adds its
/// share of lip-sync delay to the target.
///
/// # Redundancy
///
/// With a [FecLookahead] in its settings, a [missing][AudioPlayout.Missing] outcome whose gap the next buffered frame
/// carries as in-band redundancy names that frame as its [lookahead][AudioPlayout.Missing#lookahead()], so the
/// application rebuilds the missing audio from it, as Opus does from its LBRR frames, instead of concealing it. The
/// buffer only hands the frame over; it decodes nothing, and still plays the frame at its own instant.
///
/// # Reconfiguration
///
/// [#reconfigure(UnaryOperator)] changes the settings of a running buffer from any thread, atomically: the next
/// insert or playout instant sees every new value and none of the old ones. The delay bounds, the preferred delay,
/// the packet limit and the redundancy lookahead may change; the clock, the default frame duration, the depacketizer
/// settings and the delay policy are fixed when the buffer is created, since the buffer's timeline, depacketizer and
/// policy state are built from them. A lower packet limit drops the oldest frames beyond it at once; new delay bounds
/// apply from the next playout instant, and a buffered delay outside them is brought back by the policy's
/// adaptations, never by a jump of the schedule.
///
/// # Discontinuities
///
/// The schedule and the delay estimate assume one source whose timestamps advance with its sampling clock. When the
/// stream breaks that assumption, the buffer re-anchors the timeline at the packet's arrival rather than read the
/// break as seconds of network delay: the packet's timestamp is taken to follow the newest packet by the time
/// between their arrivals, and the packets after it follow on from there. It does so for a packet of a new SSRC (a
/// sender that resolved a collision, or a new source after a `BYE`; a packet of the replaced SSRC that arrives within a
/// second, or is numbered at most 100 behind its newest packet, is a late packet of it and dropped, any other is that
/// source coming back and replaces the new one in turn), for a packet that follows the newest in sequence but whose
/// timestamp goes backward, runs ahead of its arrival by more than a second (or the maximum delay, when smaller), or
/// behind it by more than the maximum delay, and, for a sequence number more than 100 behind or 3000 ahead of the
/// newest, once the next packet in sequence confirms it (RFC 3550 appendix A.1's probation); the first such packet is
/// dropped. The buffered packets of the old timeline still play first, and so does a late one numbered before the
/// packet the timeline was re-anchored at: it is placed on the old timeline, and dropped when it falls at or after that
/// packet.
///
/// # Capture time
///
/// Each frame handed out carries its capture time on the sender's clock ([EncodedFrame#captureTime()]): from the
/// `abs-capture-time` header extension when the stream carries it, else from the RTP to NTP mapping of the latest
/// sender report, which the receiving side passes in with [#setSenderClock(NtpRtpMapping)].
///
/// # Transform
///
/// A [frame transform][#setFrameTransform(FrameTransform)] runs on each packet's payload, which for audio is the
/// frame, as it is inserted, before the payload format or the buffer reads it, such as the decryption of an
/// end-to-end encrypted frame: the format then validates and times the plain frame, the frame played carries the
/// transformed bytes, and a packet the transform drops is discarded and, when its instant comes, concealed as missing.
///
/// # Threading
///
/// All methods are safe to call from any thread. [#next()] is meant for one consumer thread. The frame transform runs
/// on the thread that inserts the packet, so it must not block; it is called for one packet at a time when the
/// packets of the stream are inserted one at a time, as a receive stream hands them over. The delay policy and the
/// redundancy lookahead run under the buffer's lock, as their documentation states.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.1 RFC 3550 appendix A.1: RTP Data Header Validity Checks
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-8.2 RFC 3550 section 8.2: Collision Resolution and Loop Detection
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.8 RFC 3550 appendix A.8: Estimating the Interarrival Jitter
/// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
/// @spec https://www.w3.org/TR/webrtc-extensions/#dom-rtcrtpreceiver-jitterbuffertarget W3C WebRTC Extensions: jitterBufferTarget
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/playout-delay/README.md WebRTC: Playout Delay
public final class AudioPlayoutBuffer implements AutoCloseable {
    /// The number of recent packet delays the fastest transit and the network delay are taken over: about two
    /// seconds of 20 ms frames.
    private static final int HISTORY = AdaptivePlayoutDelayPolicy.HISTORY;

    /// The percentile of the packet delays the network delay of the statistics covers.
    private static final double PERCENTILE = 0.95;

    /// How far behind the newest sequence number a packet may arrive and still be a late packet of the stream: RFC
    /// 3550 appendix A.1's `MAX_MISORDER`.
    private static final int MAX_MISORDER = 100;

    /// How far ahead of the newest sequence number a packet may arrive and still continue the stream after a loss:
    /// RFC 3550 appendix A.1's `MAX_DROPOUT`.
    private static final int MAX_DROPOUT = 3000;

    /// How far a timestamp that follows the newest in sequence may run ahead of its arrival before the timeline is
    /// re-anchored: a path does not get a second faster at once, while a source switched in on the same SSRC moves
    /// its timestamps anywhere.
    private static final long MAX_LEAP_NANOS = 1_000_000_000L;

    /// How long after a new SSRC replaced one a packet of the replaced SSRC is a late packet of it, in nanoseconds:
    /// no path a call runs over reorders packets by longer, so a later one numbered ahead of the replaced source's
    /// newest packet is that source coming back, as a media server or gateway that switches back to it sends.
    private static final long REPLACED_SOURCE_NANOS = 1_000_000_000L;

    /// The longest a blocked [#next()] waits for a scheduled playout instant before checking the clock again, in
    /// nanoseconds: the clock is injectable, so it may run apart from the condition's real-time wait. With no
    /// schedule there is no instant to check for, and the call waits for the packet that starts one, which signals.
    private static final long MAX_WAIT_NANOS = TimeUnit.MILLISECONDS.toNanos(20);

    /// The diagnostic context of the buffer, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("jitter");

    /// The registration of the counters a periodic JFR event reads.
    private final Diagnostics.Registration diagnostics;

    /// The payload format.
    private final PayloadFormat format;

    /// The RTP clock rate, the format's codec's: every timing of the buffer is counted in it.
    private final int clockRate;

    /// The audio samples per channel one RTP clock tick holds, the format's
    /// [PayloadFormat#samplesPerTimestampTick()]. The counters below run in ticks and are reported in samples.
    private final int samplesPerTick;

    /// The clock.
    private final MonotonicClock clock;

    /// The settings, replaced whole by [#reconfigure(UnaryOperator)]; guarded by [#lock].
    private AudioPlayoutConfig config;

    /// The policy that estimates the delay and decides the adaptations; called under [#lock].
    private final PlayoutDelayPolicy delayPolicy;

    /// The fewest frames played between two adaptations, the policy's [PlayoutDelayPolicy#adaptationSpacing()].
    private final int adaptationSpacing;

    /// The depacketizer.
    private final Depacketizer depacketizer;

    /// The transform of each inserted frame.
    private volatile FrameTransform frameTransform = FrameTransform.NONE;

    /// The lock that guards every field below.
    private final ReentrantLock lock = new ReentrantLock();

    /// Signalled when an insert starts the schedule and on close: while the schedule runs, the next playout instant
    /// is fixed and a waiting [#next()] already sleeps until it, so a packet joining the buffer has no reason to wake
    /// it.
    private final Condition changed = lock.newCondition();

    /// The times an insert signalled [#changed], for tests.
    private long insertSignals;

    /// The buffered packets by unwrapped timestamp, without a boxed key or a tree node per packet.
    private final SortedLongMap<Slot> packets;

    /// The recent transit times in nanoseconds, a ring of the last [#HISTORY] starting at [#transitHead].
    private final long[] transits = new long[HISTORY];

    /// The index of the oldest transit time in [#transits].
    private int transitHead;

    /// The number of transit times in [#transits].
    private int transitCount;

    /// The scratch array the network delay is selected in, so taking it allocates nothing.
    private final long[] transitScratch = new long[HISTORY];

    /// The unwrapper of RTP timestamps, replaced when the timeline is re-anchored.
    private Unwrapper timestamps = new Unwrapper(32);

    /// The unwrapper of sequence numbers, replaced when the numbering is re-anchored.
    private Unwrapper sequences = new Unwrapper(16);

    /// What the unwrapped timestamps are shifted by, so the timeline of a re-anchored source follows on.
    private long timestampOffset;

    /// The offset of the timeline before the last re-anchor, for buffered positions that still belong to it.
    private long previousTimestampOffset;

    /// The newest timeline position before the last re-anchor: positions above it belong to the current timeline.
    private long timelineFloor = Long.MIN_VALUE;

    /// The unwrapper of RTP timestamps before the last re-anchor that kept the numbering, or `null`: a late packet
    /// numbered before [#anchorSequence] is placed through it on the old timeline.
    private Unwrapper previousTimestamps;

    /// The shifted sequence number of the packet the last re-anchor that kept the numbering started the current
    /// timeline at: packets numbered below it belong to the old timeline.
    private long anchorSequence = Long.MIN_VALUE;

    /// The timeline position of the packet the last re-anchor started the current timeline at: a packet of the old
    /// timeline placed at or after it is dropped, since the old timeline plays first.
    private long anchorTimestamp;

    /// What the unwrapped sequence numbers are shifted by, so the numbering of a re-anchored source follows on.
    private long sequenceOffset;

    /// The SSRC of the packets inserted last, or `-1` before the first.
    private long ssrc = -1;

    /// The SSRC a new one replaced, whose late packets are dropped, or `-1`.
    private long replacedSsrc = -1;

    /// The arrival time of the first packet of the SSRC that replaced [#replacedSsrc], in clock nanoseconds.
    private long replacedArrival;

    /// The sequence number of the newest packet of [#replacedSsrc], or `-1` when none was kept.
    private int replacedSequence = -1;

    /// Whether a packet set the newest fields below.
    private boolean newestKnown;

    /// The shifted sequence number of the newest packet, the one with the highest.
    private long newestSequence;

    /// The shifted timestamp of the newest packet.
    private long newestTimestamp;

    /// The arrival time of the newest packet, in clock nanoseconds.
    private long newestArrival;

    /// The sequence number of the newest packet as it was sent.
    private int newestRawSequence;

    /// The sequence number the next packet must have to confirm a jump of the numbering, or `-1`.
    private int probation = -1;

    /// The times the timeline was re-anchored, for tests.
    private long reanchors;

    /// The capture clock and playout delay bounds of the stream.
    private final CaptureClock captureClock;

    /// The lip-sync state.
    private final SyncState sync = new SyncState();

    /// The capture time of the last frame played, or `null`.
    private Instant lastCaptureTime;

    /// When the last frame with a capture time played, in clock nanoseconds.
    private long lastCapturePlayoutNanos;

    /// The audio level of the last frame played, `0` to `1`, or `NaN` when unknown.
    private double audioLevel = Double.NaN;

    /// The sum over frames of the squared audio level times their duration in seconds.
    private double totalAudioEnergy;

    /// The RFC 3550 jitter estimate, in timestamp units.
    private double jitter;

    /// The previous transit time in timestamp units, or `NaN` before the first packet.
    private double previousTransit = Double.NaN;

    /// Whether the playout schedule runs.
    private boolean running;

    /// The times a blocked [#next()] woke, for tests.
    private long wakeups;

    /// The unwrapped timestamp of the next outcome.
    private long nextTimestamp;

    /// The playout instant of the next outcome, in clock nanoseconds.
    private long nextPlayoutNanos;

    /// The duration of the last frame, in timestamp units.
    private long frameUnits;

    /// The unwrapped sequence number of the last frame played, or `-1`.
    private long lastPlayedSequence = -1;

    /// Whether the last frame played was a silence frame (DTX or comfort noise).
    private boolean lastPlayedSilent;

    /// The length of the current run of missing outcomes, in timestamp units.
    private long missingRunUnits;

    /// Frames played since the last adaptation.
    private int framesSinceAdaptation;

    /// The delay above the target, in nanoseconds, that the buffer added itself by concealing (to grow the delay, or
    /// across an underrun) and that playout has not given back yet: one concealed frame can be many frames of a
    /// shorter duration the sender switches to, and skipping them would conceal again.
    private long concealedExcessNanos;

    /// Whether the buffer is closed.
    private boolean closed;

    /// The packets inserted.
    private long packetsReceived;

    /// The packets that arrived after their playout instant.
    private long packetsLate;

    /// The packets dropped.
    private long packetsDiscarded;

    /// The time from arrival to playout summed over every emitted sample, in microseconds: a frame adds its delay
    /// once per sample, as `webrtc-stats` defines the total, and microseconds keep the sum from overflowing for
    /// years of 48 kHz playout where nanoseconds would after about three weeks.
    private long jitterBufferDelayMicros;

    /// The target delay at playout summed over every emitted sample, in microseconds.
    private long jitterBufferTargetDelayMicros;

    /// The network delay at playout summed over every emitted sample, in microseconds.
    private long jitterBufferMinimumDelayMicros;

    /// The playout delay reported through [#reportPlayoutDelay(AudioPlayout, Duration)], summed over the samples of
    /// the outcomes it was reported for, in microseconds: the time after the buffer handed them out, which the buffer
    /// itself never adds to, since the jitter buffer delay already ends where it hands a sample out.
    private long totalPlayoutDelayMicros;

    /// The samples emitted from buffered frames, in timestamp units (as are the sample counters below).
    private long emittedCount;

    /// The samples emitted or concealed.
    private long totalSamples;

    /// The samples concealed or filled with silence.
    private long concealedSamples;

    /// The samples filled with silence.
    private long silentConcealedSamples;

    /// The runs of missing outcomes.
    private long concealmentEvents;

    /// The samples concealed to grow the delay.
    private long insertedSamples;

    /// The samples skipped to shrink the delay.
    private long removedSamples;

    /// One buffered packet, kept as the frame its payload assembles into.
    ///
    /// The frame is assembled as the packet is inserted, so the depacketizer's copy is the only copy of the payload
    /// the buffer makes; the RTP header is not kept.
    ///
    /// @param frame    the frame, owning its bytes, without a capture time
    /// @param sequence the unwrapped sequence number
    /// @param arrival  the arrival time in clock nanoseconds
    private record Slot(EncodedFrame frame, long sequence, long arrival) {
        /// {@return the bytes of the frame, which the slot keeps}
        int length() {
            return frame.data().remaining();
        }
    }

    /// The bytes of the frames in [#packets].
    private long heldBytes;

    /// Creates a buffer.
    private AudioPlayoutBuffer(PayloadFormat format, AudioPlayoutConfig config) {
        this.format = format;
        this.clockRate = format.codec().clockRate();
        this.samplesPerTick = format.samplesPerTimestampTick();
        this.clock = config.clock();
        this.config = config;
        this.depacketizer = format.depacketizer(config.depacketizer());
        this.delayPolicy = Objects.requireNonNull(config.delayPolicy().create(clockRate),
                "the delay policy factory returned null");
        this.adaptationSpacing = Math.max(1, delayPolicy.adaptationSpacing());
        this.framesSinceAdaptation = adaptationSpacing;
        this.frameUnits = Math.max(1, toUnits(config.defaultFrameDuration().toNanos()));
        this.packets = new SortedLongMap<>(Math.min(config.maxPackets() + 1, 64));
        this.captureClock = new CaptureClock(clockRate, config.depacketizer().absCaptureTimeExtensionId(),
                config.depacketizer().playoutDelayExtensionId());
        this.diagnostics = Diagnostics.audioPlayout(this, logContext, AudioPlayoutBuffer::readCounters);
    }

    /// Creates a playout buffer for one incoming audio stream, timed by the RTP clock rate of the format's codec.
    ///
    /// @param format the stream's payload format, an audio format
    /// @param config the settings
    /// @return the buffer
    /// @throws IllegalArgumentException if `format` is not an audio format
    public static AudioPlayoutBuffer create(PayloadFormat format, AudioPlayoutConfig config) {
        Objects.requireNonNull(format, "format cannot be null");
        Objects.requireNonNull(config, "config cannot be null");
        if (format.kind() != MediaKind.AUDIO) {
            throw new IllegalArgumentException("not an audio format: " + format);
        }
        return new AudioPlayoutBuffer(format, config);
    }

    /// Inserts a packet of the stream.
    ///
    /// The buffer keeps a copy, so the packet's buffer may be reused once this returns. A malformed, duplicate or
    /// late packet, or one beyond the packet limit, is counted and dropped.
    ///
    /// @param packet       the packet
    /// @param arrivalNanos the arrival time, from the buffer's clock
    public void insert(RtpPacket packet, long arrivalNanos) {
        Objects.requireNonNull(packet, "packet cannot be null");
        var transform = frameTransform;
        if (transform != FrameTransform.NONE) {
            packet = FrameTransforms.apply(transform, packet);
            if (packet == null) {
                lock.lock();
                try {
                    packetsReceived++;
                    packetsDiscarded++;
                } finally {
                    lock.unlock();
                }
                return;
            }
        }
        ParsedPacket parsed;
        try {
            parsed = depacketizer.parse(packet);
        } catch (PayloadFormatException exception) {
            lock.lock();
            try {
                packetsReceived++;
                packetsDiscarded++;
            } finally {
                lock.unlock();
            }
            return;
        }
        lock.lock();
        try {
            if (closed) {
                return;
            }
            packetsReceived++;
            if (!followTimeline(packet, arrivalNanos)) {
                packetsDiscarded++;
                return;
            }
            captureClock.observe(packet);
            var sequence = sequences.unwrap(packet.sequence()) + sequenceOffset;
            long timestamp;
            if (sequence < anchorSequence) {
                // A straggler of the old timeline follows the old timestamps, never the new ones it may be far from
                timestamp = previousTimestamps.unwrap(packet.timestamp()) + previousTimestampOffset;
                if (timestamp >= anchorTimestamp) {
                    packetsDiscarded++;
                    return;
                }
            } else {
                timestamp = timestamps.unwrap(packet.timestamp()) + timestampOffset;
            }
            var fresh = !newestKnown || sequence > newestSequence;
            if (fresh) {
                newestKnown = true;
                newestSequence = sequence;
                newestTimestamp = timestamp;
                newestArrival = arrivalNanos;
                newestRawSequence = packet.sequence();
            }
            updateJitter(timestamp, arrivalNanos, packet.marker());
            if (running && timestamp < nextTimestamp) {
                packetsLate++;
                if (!underrunRecovery(timestamp, sequence)) {
                    packetsDiscarded++;
                    return;
                }
            } else if (!running && !fresh && lastPlayedSequence >= 0 && timestamp < nextTimestamp) {
                // A schedule an outage stopped keeps its position: an older packet arriving now was played or lost
                packetsLate++;
                packetsDiscarded++;
                return;
            }
            if (packets.containsKey(timestamp)) {
                packetsDiscarded++;
                return;
            }
            // Only a packet the buffer keeps is assembled: a late or duplicate one is dropped as it is
            var frame = assemble(parsed);
            if (frame.isEmpty()) {
                packetsDiscarded++;
                return;
            }
            if (running && packet.marker() && (packets.isEmpty() ? lastPlayedSilent || missingRunUnits > 0
                    : onlySilenceBefore(timestamp))) {
                // The silence frames still waiting for their instants would hold the talkspurt at the old delay
                while (!packets.isEmpty()) {
                    heldBytes -= packets.removeFirst().length();
                    packetsDiscarded++;
                }
                running = false;
            }
            if (running && timestamp - nextTimestamp > toUnits(config.maximumDelay().toNanos()) + frameUnits
                    && packets.isEmpty()) {
                running = false;
            }
            var slot = new Slot(frame.get(), sequence, arrivalNanos);
            packets.put(timestamp, slot);
            heldBytes += slot.length();
            trimToLimit();
            if (!running) {
                start(arrivalNanos);
                insertSignals++;
                changed.signalAll();
            }
        } finally {
            lock.unlock();
        }
    }

    /// Drops the oldest buffered frames beyond the packet limit and its byte budget, counting them as discarded.
    /// Called under the lock.
    private void trimToLimit() {
        var limit = config.maxPackets();
        var maxBytes = (long) limit * AudioPlayoutConfig.BYTES_PER_PACKET;
        while (packets.size() > limit || heldBytes > maxBytes && packets.size() > 1) {
            heldBytes -= packets.removeFirst().length();
            packetsDiscarded++;
        }
    }

    /// {@return whether every buffered packet is a silence frame (DTX or comfort noise) placed before `timestamp`}
    /// Called under the lock with packets buffered.
    private boolean onlySilenceBefore(long timestamp) {
        if (packets.keyAt(packets.size() - 1) >= timestamp) {
            return false;
        }
        for (var i = 0; i < packets.size(); i++) {
            if (!isSilence(packets.valueAt(i).frame())) {
                return false;
            }
        }
        return true;
    }

    /// Re-anchors the timeline when a packet breaks it: a new SSRC, a timestamp that disagrees with its arrival, or a
    /// confirmed jump of the numbering, as the class documentation's Discontinuities section describes.
    /// Called under the lock.
    ///
    /// @return whether the packet is kept: `false` for a late packet of the replaced SSRC and for the first packet of
    ///         a numbering jump, which waits for the next to confirm it
    private boolean followTimeline(RtpPacket packet, long arrivalNanos) {
        if (ssrc != packet.ssrc()) {
            if (ssrc < 0) {
                ssrc = packet.ssrc();
            } else if (packet.ssrc() == replacedSsrc && isReplacedLate(packet, arrivalNanos)) {
                return false;
            } else {
                replacedSsrc = ssrc;
                replacedArrival = arrivalNanos;
                replacedSequence = newestKnown ? newestRawSequence : -1;
                ssrc = packet.ssrc();
                captureClock.forgetSource();
                reanchor(packet, arrivalNanos, true);
                return true;
            }
        }
        if (!newestKnown) {
            return true;
        }
        var step = sequences.peek(packet.sequence()) + sequenceOffset - newestSequence;
        if (step > MAX_DROPOUT || step < -MAX_MISORDER) {
            if (packet.sequence() != probation) {
                probation = (packet.sequence() + 1) & 0xFFFF;
                return false;
            }
            reanchor(packet, arrivalNanos, true);
            return true;
        }
        probation = -1;
        if (step >= 1 && leaps(packet, arrivalNanos)) {
            reanchor(packet, arrivalNanos, false);
        }
        return true;
    }

    /// {@return whether a packet of [#replacedSsrc] is a late packet of it}: it arrives within
    /// [#REPLACED_SOURCE_NANOS] of the switch, or is numbered at most [#MAX_MISORDER] behind the replaced source's
    /// newest packet.
    private boolean isReplacedLate(RtpPacket packet, long arrivalNanos) {
        return arrivalNanos - replacedArrival < REPLACED_SOURCE_NANOS
                || replacedSequence >= 0 && ((replacedSequence - packet.sequence()) & 0xFFFF) <= MAX_MISORDER;
    }

    /// {@return whether the timestamp of a packet that follows the newest in sequence breaks the timeline}: it goes
    /// backward, or runs ahead of or behind the arrival by more than the buffer could hold.
    private boolean leaps(RtpPacket packet, long arrivalNanos) {
        var units = timestamps.peek(packet.timestamp()) + timestampOffset - newestTimestamp;
        if (units < 0) {
            return true;
        }
        var maximum = config.maximumDelay().toNanos();
        var disagreement = toNanos(units) - (arrivalNanos - newestArrival);
        return disagreement > Math.min(MAX_LEAP_NANOS, maximum) || -disagreement > maximum;
    }

    /// Re-anchors the timeline at a packet: its timestamp follows the newest packet's by the time between their
    /// arrivals (at least a frame), and, when `numbering` is set, its sequence number follows the newest one.
    private void reanchor(RtpPacket packet, long arrivalNanos, boolean numbering) {
        probation = -1;
        reanchors++;
        if (!newestKnown) {
            return;
        }
        previousTimestamps = timestamps;
        timestamps = new Unwrapper(32);
        previousTimestampOffset = timestampOffset;
        timelineFloor = newestTimestamp;
        anchorTimestamp = newestTimestamp + Math.max(frameUnits, toUnits(arrivalNanos - newestArrival));
        timestampOffset = anchorTimestamp - timestamps.unwrap(packet.timestamp());
        if (numbering) {
            sequences = new Unwrapper(16);
            sequenceOffset = newestSequence + 1 - sequences.unwrap(packet.sequence());
            anchorSequence = Long.MIN_VALUE;
        } else {
            anchorSequence = sequences.peek(packet.sequence()) + sequenceOffset;
        }
    }

    /// {@return the times the timeline was re-anchored, for tests}
    long reanchors() {
        lock.lock();
        try {
            return reanchors;
        } finally {
            lock.unlock();
        }
    }

    /// Blocks until the next playout instant and returns its outcome.
    ///
    /// Before the first packet, and after an outage longer than the maximum delay, the buffer has no schedule; the
    /// call then waits for a packet.
    ///
    /// @return the outcome due at the playout instant
    /// @throws InterruptedException  if the thread is interrupted while waiting
    /// @throws NoSuchElementException if the buffer is closed, following
    ///                                the [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading]
    public AudioPlayout next() throws InterruptedException {
        AudioPlayout result;
        lock.lockInterruptibly();
        try {
            while (true) {
                var outcome = due();
                if (outcome.isPresent()) {
                    result = outcome.get();
                    break;
                }
                if (running) {
                    changed.awaitNanos(waitNanos(MAX_WAIT_NANOS));
                } else {
                    changed.await();
                }
                wakeups++;
            }
        } finally {
            lock.unlock();
        }
        return played(result);
    }

    /// Waits up to a timeout for the next playout instant and returns its outcome.
    ///
    /// @param timeout the longest to wait
    /// @return the outcome, or an empty optional when none was due within the timeout
    /// @throws InterruptedException  if the thread is interrupted while waiting
    /// @throws NoSuchElementException if the buffer is closed, following
    ///                                the [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading]
    public Optional<AudioPlayout> next(Duration timeout) throws InterruptedException {
        var deadline = Timeouts.deadline(System.nanoTime(), timeout);
        Optional<AudioPlayout> result;
        lock.lockInterruptibly();
        try {
            while (true) {
                var outcome = due();
                if (outcome.isPresent()) {
                    result = outcome;
                    break;
                }
                var remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    return Optional.empty();
                }
                changed.awaitNanos(running ? waitNanos(Math.min(remaining, MAX_WAIT_NANOS)) : remaining);
                wakeups++;
            }
        } finally {
            lock.unlock();
        }
        return result.map(this::played);
    }

    /// {@return the outcome whose playout instant has come by the buffer's clock, without waiting, or an empty
    /// optional when none is due yet}
    ///
    /// @throws NoSuchElementException if the buffer is closed, following
    ///                                the [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading]
    public Optional<AudioPlayout> poll() {
        Optional<AudioPlayout> result;
        lock.lock();
        try {
            result = due();
        } finally {
            lock.unlock();
        }
        return result.map(this::played);
    }

    /// {@return an outcome, after telling the synchronization group a frame played}
    private AudioPlayout played(AudioPlayout outcome) {
        if (outcome instanceof AudioPlayout.Frame) {
            sync.notifyPlayout();
        }
        return outcome;
    }

    /// Reports the delay of the playout path after the buffer handed an outcome out, from [#next()] or [#poll()]
    /// returning it to its audio playing on the device, which only the application knows (an output device's
    /// latency, a mixer's queue); [AudioPlayoutStatistics#totalPlayoutDelay()] sums it over the outcome's samples.
    ///
    /// The buffer adds nothing to that total by itself: the time a sample spent in the buffer is the jitter buffer
    /// delay, and webrtc-stats counts the playout delay from the sample's emission on, so the two add up to the
    /// receive-side delay.
    ///
    /// @param outcome the outcome the buffer handed out, of any kind, since synthesized samples are played too
    /// @param delay   its delay after emission, zero or positive
    /// @throws IllegalArgumentException if `delay` is negative
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    public void reportPlayoutDelay(AudioPlayout outcome, Duration delay) {
        Objects.requireNonNull(outcome, "outcome cannot be null");
        Objects.requireNonNull(delay, "delay cannot be null");
        if (delay.isNegative()) {
            throw new IllegalArgumentException("delay cannot be negative: " + delay);
        }
        var delayMicros = delay.toNanos() / 1_000;
        lock.lock();
        try {
            totalPlayoutDelayMicros += delayMicros * toUnits(outcome.duration().toNanos());
        } finally {
            lock.unlock();
        }
    }

    /// Makes every frame the buffer plays go through a transform first, replacing the previous one;
    /// [FrameTransform#NONE] removes it.
    ///
    /// The transform gets the payload of each packet as it is inserted, with the room it declares around it, and the
    /// frame played owns the result. It applies to the packets inserted from then on.
    ///
    /// @param transform the transform; see the class documentation for its thread
    public void setFrameTransform(FrameTransform transform) {
        frameTransform = Objects.requireNonNull(transform, "transform cannot be null");
    }

    /// {@return the transform of the frames the buffer plays, [FrameTransform#NONE] when there is none}
    public FrameTransform frameTransform() {
        return frameTransform;
    }

    /// Sets the application's preferred delay, the W3C `jitterBufferTarget`; it applies from the next adaptation.
    ///
    /// @param target the preferred delay, `0..4000` ms
    /// @throws IllegalArgumentException if `target` is out of range
    public void setJitterBufferTarget(Duration target) {
        AudioPlayoutConfig.checkTarget(Optional.of(target));
        lock.lock();
        try {
            config = config.withJitterBufferTarget(target);
        } finally {
            lock.unlock();
        }
    }

    /// Removes the application's preferred delay, letting the buffer decide; it applies from the next adaptation.
    public void clearJitterBufferTarget() {
        lock.lock();
        try {
            config = config.withoutJitterBufferTarget();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the settings in force, which [#reconfigure(UnaryOperator)] and the jitter buffer target setters
    /// change}
    public AudioPlayoutConfig config() {
        lock.lock();
        try {
            return config;
        } finally {
            lock.unlock();
        }
    }

    /// Changes the settings of the running buffer: applies `update` to the settings in force and installs the result
    /// at once, as one change, so a concurrent insert or playout instant sees either every old value or every new one.
    ///
    /// The minimum and maximum delay, the `jitterBufferTarget`, the packet limit and the [FecLookahead] may change.
    /// The clock, the default frame duration, the depacketizer settings and the delay policy factory are fixed when
    /// the buffer is created. A lower packet limit drops the oldest buffered frames beyond it at once, counting them
    /// as discarded; new delay bounds apply from the next playout instant. Calls from several threads are applied one
    /// after the other, each to the settings the previous one installed, so none is lost.
    ///
    /// @param update computes the new settings from the ones in force; called once, holding the buffer's lock, so it
    ///               must be quick and must not call back into the buffer
    /// @return the settings installed
    /// @throws IllegalArgumentException if the new settings change a fixed setting; nothing changes then
    public AudioPlayoutConfig reconfigure(UnaryOperator<AudioPlayoutConfig> update) {
        Objects.requireNonNull(update, "update cannot be null");
        lock.lock();
        try {
            var current = config;
            var next = Objects.requireNonNull(update.apply(current), "update returned null");
            if (next.clock() != current.clock()) {
                throw new IllegalArgumentException("the clock of a playout buffer is fixed");
            }
            if (!next.defaultFrameDuration().equals(current.defaultFrameDuration())) {
                throw new IllegalArgumentException("the default frame duration of a playout buffer is fixed");
            }
            if (!next.depacketizer().equals(current.depacketizer())) {
                throw new IllegalArgumentException("the depacketizer settings of a playout buffer are fixed");
            }
            if (next.delayPolicy() != current.delayPolicy()) {
                throw new IllegalArgumentException("the delay policy of a playout buffer is fixed");
            }
            config = next;
            trimToLimit();
            return next;
        } finally {
            lock.unlock();
        }
    }

    /// Sets the RTP to NTP mapping of the stream's latest RTCP sender report, which dates the frames that carry no
    /// `abs-capture-time`; call it on every sender report.
    ///
    /// @param mapping the mapping
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1 RFC 3550 section 6.4.1: SR: Sender Report RTCP Packet
    public void setSenderClock(NtpRtpMapping mapping) {
        Objects.requireNonNull(mapping, "mapping cannot be null");
        lock.lock();
        try {
            captureClock.setSenderClock(mapping);
        } finally {
            lock.unlock();
        }
    }

    /// {@return the bytes of the frames held, for tests}
    long heldBytes() {
        lock.lock();
        try {
            return heldBytes;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the times an insert woke the playout thread, for tests}
    long insertSignals() {
        lock.lock();
        try {
            return insertSignals;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the synchronization state, for [SyncGroup]}
    SyncState syncMember() {
        return sync;
    }

    /// {@return whether the buffer holds a frame it has not played yet}
    ///
    /// A [AudioPlayout.Missing] or [AudioPlayout.Silence] outcome does not show that the buffer ran dry: it also
    /// stands in for a late packet, or stretches the delay toward the target, while later frames wait. A buffer that
    /// gets no more packets has played everything it held once this returns `false`.
    public boolean hasBufferedFrames() {
        lock.lock();
        try {
            return !packets.isEmpty();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the current target delay}
    public Duration targetDelay() {
        lock.lock();
        try {
            return Duration.ofNanos(targetNanos());
        } finally {
            lock.unlock();
        }
    }

    /// {@return a snapshot of the buffer's counters}
    public AudioPlayoutStatistics statistics() {
        lock.lock();
        try {
            var estimated = lastCaptureTime == null ? Optional.<Instant>empty()
                    : Optional.of(lastCaptureTime.plusNanos(Math.max(0, clock.nanos() - lastCapturePlayoutNanos)));
            // The sums over samples and the sample counts are kept per clock tick; webrtc-stats counts audio samples
            var k = samplesPerTick;
            return new AudioPlayoutStatistics(packetsReceived, packetsLate, packetsDiscarded,
                    Duration.ofNanos(toNanos((long) jitter)),
                    Duration.of(jitterBufferDelayMicros * k, ChronoUnit.MICROS),
                    Duration.of(jitterBufferTargetDelayMicros * k, ChronoUnit.MICROS),
                    Duration.of(jitterBufferMinimumDelayMicros * k, ChronoUnit.MICROS),
                    emittedCount * k, totalSamples * k, Duration.of(totalPlayoutDelayMicros * k, ChronoUnit.MICROS),
                    concealedSamples * k, silentConcealedSamples * k, concealmentEvents,
                    insertedSamples * k, removedSamples * k, Duration.ofNanos(targetNanos()), clockRate * k, estimated,
                    Double.isNaN(audioLevel) ? OptionalDouble.empty() : OptionalDouble.of(audioLevel),
                    totalAudioEnergy, Duration.ofNanos(sync.syncDelayNanos()));
        } finally {
            lock.unlock();
        }
    }

    /// Reads the playout counters of `buffer` for the `parley.AudioPlayout` event.
    private static void readCounters(AudioPlayoutBuffer buffer, long[] counters) {
        var statistics = buffer.statistics();
        counters[0] = statistics.packetsLate();
        counters[1] = statistics.packetsDiscarded();
        counters[2] = statistics.concealmentEvents();
        counters[3] = statistics.concealedSamples();
    }

    /// Closes the buffer: buffered packets are dropped, later inserts are ignored, and a later pull, such as a
    /// [#next()] blocked in another thread, throws [NoSuchElementException]. Closing twice has no effect.
    @Override
    public void close() {
        diagnostics.close();
        lock.lock();
        try {
            closed = true;
            packets.clear();
            heldBytes = 0;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        sync.leave();
    }

    /// Rewinds the schedule to a late packet that the buffer concealed because it ran dry, so it plays next.
    ///
    /// An empty buffer concealing a run of frames means the delay was too short for the packets now arriving: each
    /// would come after its playout instant, and discarding them would conceal the stream until the run reached the
    /// maximum delay. Playing the late packet instead grows the delay by the concealed time, as an adaptive buffer
    /// grows it after an underrun. A packet older than the run, or one that arrives while later packets are buffered
    /// (a loss, not an underrun), is still discarded.
    ///
    /// An empty buffer filling the silence after a silence frame is the same case: the filler runs on the receiver's
    /// clock, so a sender whose clock is slightly slower falls further behind the schedule with every silent frame,
    /// and discarding its packets would mute the stream for good. A late packet newer than the last frame played
    /// therefore plays next, however long the silence; it never replays a frame.
    ///
    /// @param sequence the packet's unwrapped sequence number
    /// @return whether the schedule now starts at `timestamp`
    private boolean underrunRecovery(long timestamp, long sequence) {
        if (!packets.isEmpty()) {
            return false;
        }
        var afterSilence = lastPlayedSilent && sequence > lastPlayedSequence;
        if (!afterSilence && (missingRunUnits <= 0 || nextTimestamp - timestamp > missingRunUnits)) {
            return false;
        }
        if (missingRunUnits > 0 && nextTimestamp - timestamp <= missingRunUnits) {
            concealedExcessNanos += toNanos(nextTimestamp - timestamp);
        }
        nextTimestamp = timestamp;
        return true;
    }

    /// Starts the schedule at a packet arriving now.
    private void start(long arrivalNanos) {
        nextTimestamp = packets.keyAt(0);
        nextPlayoutNanos = Math.max(arrivalNanos, clock.nanos()) + targetNanos();
        running = true;
        missingRunUnits = 0;
        framesSinceAdaptation = adaptationSpacing;
        concealedExcessNanos = 0;
    }

    /// {@return the times a blocked [#next()] woke, for tests}
    long wakeups() {
        lock.lock();
        try {
            return wakeups;
        } finally {
            lock.unlock();
        }
    }

    /// {@return how long to wait for the next playout instant, at most `cap`}
    private long waitNanos(long cap) {
        if (!running) {
            return cap;
        }
        return Math.max(1, Math.min(cap, nextPlayoutNanos - clock.nanos()));
    }

    /// {@return the outcome due now, advancing the schedule}
    private Optional<AudioPlayout> due() {
        if (closed) {
            throw new NoSuchElementException("the audio playout buffer is closed");
        }
        if (!running) {
            return Optional.empty();
        }
        var now = clock.nanos();
        if (now < nextPlayoutNanos) {
            return Optional.empty();
        }
        var estimate = delayPolicy.targetDelayNanos();
        var target = boundedTarget(estimate, sync.syncDelayNanos());
        var slot = packets.get(nextTimestamp);
        if (slot != null && framesSinceAdaptation >= adaptationSpacing && !packets.isEmpty()) {
            var buffered = bufferedDelayNanos();
            var excess = buffered - target;
            concealedExcessNanos = Math.min(concealedExcessNanos, Math.max(0, excess));
            var frameNanos = toNanos(frameUnits);
            var action = delayPolicy.decide(buffered - concealedExcessNanos, target, frameNanos);
            if (action == PlayoutDelayPolicy.Decision.ACCELERATE && packets.size() > 1) {
                var units = durationOf(nextTimestamp, slot);
                heldBytes -= packets.remove(nextTimestamp).length();
                // the skipped frame counts as played, so a DTX gap after it is still filled with silence
                lastPlayedSequence = slot.sequence();
                lastPlayedSilent = isSilence(slot.frame());
                removedSamples += units;
                packetsDiscarded++;
                nextTimestamp += units;
                dropPassed();
                framesSinceAdaptation = 0;
                slot = packets.get(nextTimestamp);
            } else if (action == PlayoutDelayPolicy.Decision.DECELERATE && !lastPlayedSilent) {
                framesSinceAdaptation = 0;
                insertedSamples += frameUnits;
                // The frame concealed now is delay the buffer added itself, on top of what it added before
                concealedExcessNanos = Math.min(Math.max(0, excess + frameNanos), concealedExcessNanos + frameNanos);
                return Optional.of(conceal(frameUnits, false, null));
            }
        }
        if (slot != null) {
            var units = durationOf(nextTimestamp, slot);
            heldBytes -= packets.remove(nextTimestamp).length();
            return Optional.of(play(slot, units, now, target, boundedTarget(estimate, 0)));
        }
        var later = packets.ceiling(nextTimestamp);
        if (later >= 0) {
            var laterTimestamp = packets.keyAt(later);
            var gap = laterTimestamp - nextTimestamp;
            if (lastPlayedSequence >= 0 && packets.valueAt(later).sequence() == lastPlayedSequence + 1) {
                nextTimestamp = laterTimestamp;
                nextPlayoutNanos += toNanos(gap);
                return Optional.of(silence(gap));
            }
            return Optional.of(conceal(Math.min(gap, frameUnits), true, lookahead(later, gap)));
        }
        if (lastPlayedSilent) {
            nextTimestamp += frameUnits;
            nextPlayoutNanos += toNanos(frameUnits);
            return Optional.of(silence(frameUnits));
        }
        if (missingRunUnits >= toUnits(config.maximumDelay().toNanos())) {
            running = false;
            return Optional.empty();
        }
        return Optional.of(conceal(frameUnits, true, null));
    }

    /// {@return the buffered frame at index `later` when it carries the `gap` units before it as redundancy, as the
    /// [FecLookahead] tells, or `null`}
    private EncodedFrame lookahead(int later, long gap) {
        var fecLookahead = config.fecLookahead();
        if (fecLookahead == FecLookahead.NONE) {
            return null;
        }
        var frame = packets.valueAt(later).frame();
        var data = frame.data();
        return fecLookahead.redundantTicks(data, data.position(), data.remaining()) >= gap ? frame : null;
    }

    /// {@return the outcome of a buffered frame played now}
    ///
    /// @param target     the target delay, lip-sync delay included
    /// @param baseTarget the target delay without the lip-sync delay
    private AudioPlayout play(Slot slot, long units, long now, long target, long baseTarget) {
        frameUnits = units;
        var played = slot.frame();
        lastPlayedSequence = slot.sequence();
        lastPlayedSilent = isSilence(played);
        missingRunUnits = 0;
        framesSinceAdaptation++;
        emittedCount += units;
        totalSamples += units;
        var scheduledDelay = nextPlayoutNanos - toNanos(nextTimestamp)
                - Math.min(minimumTransitNanos(), slot.arrival() - toNanos(nextTimestamp));
        var absorbed = Math.clamp(scheduledDelay - baseTarget, 0, Math.max(0, target - baseTarget));
        var delayMicros = Math.max(0, now - slot.arrival()) / 1_000;
        jitterBufferDelayMicros += delayMicros * units;
        jitterBufferTargetDelayMicros += target / 1_000 * units;
        jitterBufferMinimumDelayMicros += networkDelayNanos() / 1_000 * units;
        nextTimestamp += units;
        nextPlayoutNanos += toNanos(units);
        dropPassed();
        if (played.captureTime().isEmpty()) {
            var capture = captureClock.captureTimeOf(played.rtpTimestamp());
            if (capture.isPresent()) {
                played = played.withCaptureTime(capture.get());
            }
        }
        if (played.captureTime().isPresent()) {
            lastCaptureTime = played.captureTime().get();
            lastCapturePlayoutNanos = now;
            sync.record(now, lastCaptureTime, absorbed);
        }
        if (played.metadata() instanceof AudioFrameMetadata audio && audio.audioLevelDbov().isPresent()) {
            audioLevel = AudioLevel.linear(audio.audioLevelDbov().getAsInt());
            totalAudioEnergy += audioLevel * audioLevel * units / clockRate;
        }
        return new AudioPlayout.Frame(played, Duration.ofNanos(toNanos(units)));
    }

    /// Discards the buffered packets whose timestamps the schedule moved past, which it would never play.
    ///
    /// A frame whose payload says it lasts longer than the step to the next buffered timestamp, as a buggy or hostile
    /// peer may send, moves the schedule past that packet; kept, it would hold the buffer non-empty for good and
    /// disable every rule that applies to an empty buffer.
    private void dropPassed() {
        while (!packets.isEmpty() && packets.keyAt(0) < nextTimestamp) {
            heldBytes -= packets.removeFirst().length();
            packetsDiscarded++;
        }
    }

    /// {@return a missing outcome; `advance` false keeps the timestamp to grow the delay}
    ///
    /// @param lookahead the frame that carries the missing audio as redundancy, or `null`
    private AudioPlayout conceal(long units, boolean advance, EncodedFrame lookahead) {
        if (missingRunUnits == 0) {
            concealmentEvents++;
        }
        missingRunUnits += units;
        concealedSamples += units;
        totalSamples += units;
        var offset = nextTimestamp > timelineFloor ? timestampOffset : previousTimestampOffset;
        var timestamp = (nextTimestamp - offset) & 0xFFFFFFFFL;
        if (advance) {
            nextTimestamp += units;
        }
        nextPlayoutNanos += toNanos(units);
        return new AudioPlayout.Missing(timestamp, Duration.ofNanos(toNanos(units)), Optional.ofNullable(lookahead));
    }

    /// {@return whether a frame is silence (DTX or comfort noise), as the format's
    /// [PayloadFormat#isSilence(java.nio.ByteBuffer, int, int)] tells}
    private boolean isSilence(EncodedFrame frame) {
        var data = frame.data();
        return format.isSilence(data, data.position(), data.remaining());
    }

    /// {@return a silence outcome, counting it; the caller moves the schedule}
    private AudioPlayout silence(long units) {
        missingRunUnits = 0;
        silentConcealedSamples += units;
        concealedSamples += units;
        totalSamples += units;
        return new AudioPlayout.Silence(Duration.ofNanos(toNanos(units)));
    }

    /// {@return the frame a packet assembles into, owning a copy of its payload, or empty when the payload does not
    /// parse}
    private Optional<EncodedFrame> assemble(ParsedPacket packet) {
        try {
            return Optional.of(depacketizer.assemble(List.of(packet)));
        } catch (PayloadFormatException exception) {
            return Optional.empty();
        }
    }

    /// {@return the duration of a buffered packet in timestamp units: what its payload says, else the gap to the next
    /// buffered packet when that is plausible, else the last frame duration}
    private long durationOf(long timestamp, Slot slot) {
        var duration = format.timestampDuration(slot.frame().data());
        if (duration.isPresent() && duration.getAsInt() > 0) {
            return duration.getAsInt();
        }
        var higher = packets.ceiling(timestamp + 1);
        if (higher >= 0) {
            var gap = packets.keyAt(higher) - timestamp;
            if (gap <= 4 * frameUnits) {
                return gap;
            }
        }
        return frameUnits;
    }

    /// {@return how long the buffered audio delays playout now: from the newest buffered packet's arrival, had it
    /// taken the fastest recent transit time, to its scheduled playout}
    ///
    /// Measuring from the packet's own arrival would carry its jitter into the delay, so a stationary network would
    /// keep crossing both edges of the band; the fastest transit is what the target is counted above.
    private long bufferedDelayNanos() {
        if (packets.isEmpty()) {
            return 0;
        }
        var last = packets.size() - 1;
        var timestamp = packets.keyAt(last);
        var scheduled = nextPlayoutNanos + toNanos(timestamp - nextTimestamp);
        var fastest = Math.min(minimumTransitNanos(), packets.valueAt(last).arrival() - toNanos(timestamp));
        return scheduled - toNanos(timestamp) - fastest;
    }

    /// {@return the fastest of the recent transit times, or `Long.MAX_VALUE` when none is known}
    private long minimumTransitNanos() {
        var minimum = Long.MAX_VALUE;
        for (var i = 0; i < transitCount; i++) {
            minimum = Math.min(minimum, transits[i]);
        }
        return minimum;
    }

    /// {@return the target delay in nanoseconds: the policy's estimate within the configured bounds, the playout delay
    /// bounds the stream carries and the `jitterBufferTarget`, plus the lip-sync delay, never above the maximum}
    private long targetNanos() {
        return boundedTarget(delayPolicy.targetDelayNanos(), sync.syncDelayNanos());
    }

    /// {@return the target delay in nanoseconds for a policy estimate and a lip-sync delay}
    ///
    /// @param estimate       the policy's estimate
    /// @param syncDelayNanos the lip-sync delay, `0` for the target without it
    private long boundedTarget(long estimate, long syncDelayNanos) {
        var maximum = config.maximumDelay().toNanos();
        if (captureClock.maximumDelayNanos() >= 0) {
            maximum = Math.min(maximum, captureClock.maximumDelayNanos());
        }
        var minimum = Math.max(config.minimumDelay().toNanos(), captureClock.minimumDelayNanos());
        var preferred = config.jitterBufferTarget();
        if (preferred.isPresent()) {
            minimum = Math.max(minimum, preferred.get().toNanos());
        }
        minimum = Math.min(minimum, maximum);
        return Math.min(Math.clamp(estimate, minimum, maximum) + syncDelayNanos, maximum);
    }

    /// {@return the delay the network required for the recent packets: their transit range}
    private long networkDelayNanos() {
        return percentileNanos();
    }

    /// {@return the 95th percentile of the recent transit times above the fastest one, the delay the network alone
    /// required}
    private long percentileNanos() {
        var count = transitCount;
        if (count < 2) {
            return 0;
        }
        var values = transitScratch;
        var minimum = Long.MAX_VALUE;
        for (var i = 0; i < count; i++) {
            var transit = transits[i];
            values[i] = transit;
            minimum = Math.min(minimum, transit);
        }
        var index = (int) Math.ceil(PERCENTILE * count) - 1;
        return AdaptivePlayoutDelayPolicy.select(values, count, Math.max(0, Math.min(index, count - 1))) - minimum;
    }

    /// Feeds the jitter estimators and the delay policy with one packet.
    private void updateJitter(long timestamp, long arrivalNanos, boolean marker) {
        var transitNanos = arrivalNanos - toNanos(timestamp);
        delayPolicy.onPacket(transitNanos, arrivalNanos, marker);
        if (transitCount < HISTORY) {
            transits[(transitHead + transitCount) % HISTORY] = transitNanos;
            transitCount++;
        } else {
            transits[transitHead] = transitNanos;
            transitHead = (transitHead + 1) % HISTORY;
        }
        var transit = (double) arrivalNanos * clockRate / 1_000_000_000.0 - timestamp;
        if (!Double.isNaN(previousTransit)) {
            var difference = Math.abs(transit - previousTransit);
            jitter += (difference - jitter) / 16;
        }
        previousTransit = transit;
    }

    /// {@return a span in timestamp units as nanoseconds}
    ///
    /// Whole seconds and the remainder are converted apart, so an unwrapped timestamp (up to `2^33` from the start
    /// and growing) never overflows: `units * 10^9` would after about four hours at 48 kHz.
    private long toNanos(long units) {
        return units / clockRate * 1_000_000_000L + units % clockRate * 1_000_000_000L / clockRate;
    }

    /// {@return a span in nanoseconds as timestamp units}
    private long toUnits(long nanos) {
        return nanos / 1_000_000_000L * clockRate + nanos % 1_000_000_000L * clockRate / 1_000_000_000L;
    }
}
