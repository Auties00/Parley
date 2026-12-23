package com.github.auties00.parley.jitter;

import com.github.auties00.parley.collect.LongRing;
import com.github.auties00.parley.collect.SortedLongMap;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.media.AudioFrameMetadata;
import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.CustomFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.FrameMetadata;
import com.github.auties00.parley.media.GenericFrameMetadata;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.Deinterleaver;
import com.github.auties00.parley.payload.Depacketizer;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.ParsedPacket;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.PayloadFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.rtp.session.NtpRtpMapping;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/// Assembles the packets of one incoming video stream into frames and releases them, in decode order, once they are
/// decodable.
///
/// The receiving thread [inserts][#insert(RtpPacket,long)] packets as they arrive, in any order; the decoding thread
/// calls [#next()], which blocks until a frame is ready. Each released frame's metadata carries its frame id and the
/// ids of the frames it references, all of which were released before it.
///
/// {@snippet lang = java :
/// var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults(),
///         feedbackSink);
/// receiveStream.setPacketReceiver(packet -> assembler.insert(packet, clock.nanos()));
/// receiveStream.setEmptyPacketReceiver(assembler::insertEmpty);
/// Thread.ofVirtual().start(() -> {
///     try {
///         while (true) {
///             decoder.decode(assembler.next());
///         }
///     } catch (NoSuchElementException | InterruptedException end) {
///         // The assembler was closed, or the thread interrupted
///     }
/// });
/// }
///
/// # Frames
///
/// Packets are grouped into frames by RTP timestamp, the start and end bits of the payload format (or of the
/// dependency descriptor) and the marker bit. A format whose packets interleave the units of several frames (H.265
/// with decoding order numbers across access units, [PayloadFormat#deinterleaver(DepacketizerConfig)]) is cut into
/// frames by its deinterleaver instead: packets are handed to it in sequence number order once every earlier one
/// arrived or was given up (the first one after the minimum wait, so a packet overtaken at the start is not lost),
/// and the units it still buffers are flushed when no packet came for the wait budget. The references of each frame are found per format (see the frame ids
/// in [com.github.auties00.parley.media.FrameMetadata]): a frame is decodable once it is a key frame or every frame it
/// references was released. Frames are released in increasing frame id; a decodable frame waits while an older frame
/// or an older missing packet may still arrive, for at most the wait budget, and a frame older than one already
/// released is dropped.
///
/// # Loss
///
/// When a sequence number is skipped, the missing packets are requested with NACKs through the [FeedbackSink] (when
/// the configuration enables retransmissions), again every round-trip time, up to the configured limit. The wait
/// budget is three round-trip times, within the configured bounds; a packet still missing after it is given up, and
/// a frame that still cannot be decoded after it is dropped, unless every frame it references was released or is
/// complete and held behind an older frame (the key frame that ends a loss, held while the frames of the loss wait
/// their budget out), whose release or drop decides it. A dropped frame, a malformed one, or too many buffered
/// packets trigger a key frame request, at most one per configured interval.
///
/// A sequence number whose packet carries no media (a padding-only packet, or an FEC packet sharing the media
/// sequence space) is not a loss once it is [reported][#insertEmpty(int)]: it is not requested, and the frame after
/// it completes and references the frame before it. A format whose frame start is inferred (H.264, H.265, AV1
/// without a dependency descriptor) needs these reports: without one such a frame waits for the number to be given
/// up and is then dropped as undecodable. Such a format takes the lowest packet seen since the stream started as the
/// start of its first frame; a frame starting there that is not a key frame (an IDR slice whose parameter sets travel
/// in an earlier packet) waits until that packet has waited the minimum wait, so the packets sent before it but
/// overtaken still join it.
///
/// # Timing
///
/// Each released frame carries its capture time on the sender's clock ([EncodedFrame#captureTime()]): from the
/// `abs-capture-time` header extension when the stream carries it, else from the RTP to NTP mapping of the latest
/// sender report ([#setSenderClock(NtpRtpMapping)]). When the stream carries the `playout-delay` header extension, a
/// frame is handed out no earlier than its minimum after its first packet arrived, the minimum capped by
/// [VideoAssemblerConfig#maximumPlayoutDelay()], and missing packets are awaited no longer than its maximum. A [SyncGroup] the assembler belongs to holds each frame back by its share of lip-sync
/// delay.
///
/// # Transform
///
/// A [frame transform][#setFrameTransform(FrameTransform)] runs on each frame once it is assembled, before the frame
/// is held for its references, such as the decryption of an end-to-end encrypted frame: the frame handed out carries
/// the transformed bytes, and a frame the transform drops counts as dropped and makes the assembler ask for a key
/// frame, as a frame that does not assemble does.
///
/// # Threading
///
/// All methods are safe to call from any thread; [#next()] is meant for one consumer thread. Feedback is sent
/// outside the assembler's lock, on the thread that inserted a packet or asked for a frame. The frame transform runs
/// on the thread that inserted the frame's last packet, holding the assembler's lock, so it must not block.
///
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc5104.html RFC 5104: Codec Control Messages in the RTP Audio-Visual Profile with Feedback (AVPF)
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/playout-delay/README.md WebRTC: Playout Delay
public final class VideoFrameAssembler implements AutoCloseable {
    /// The longest a blocked [#next()] waits before checking timers again while one runs, in nanoseconds: the clock
    /// is injectable, so it may run apart from the condition's real-time wait. With no timer running (no missing
    /// packet, no frame waiting for release, no key frame request held back, nothing in the deinterleaver) the call
    /// waits for the insert or request that starts one, which signals.
    private static final long MAX_WAIT_NANOS = TimeUnit.MILLISECONDS.toNanos(10);

    /// The longest sequence number gap treated as loss rather than a stream restart.
    private static final int MAX_GAP = 1000;

    /// How far behind the newest sequence number a packet may arrive before it may start a restart of the numbers:
    /// RFC 3550 appendix A.1's `MAX_MISORDER`.
    private static final int MAX_MISORDER = 100;

    /// How long after a new SSRC replaced one a packet of the replaced SSRC is a late packet of it, in nanoseconds:
    /// no path a call runs over reorders packets by longer, so a later one numbered ahead of the replaced source's
    /// newest packet is that source coming back, as a media server or gateway that switches back to it sends.
    private static final long REPLACED_SOURCE_NANOS = TimeUnit.SECONDS.toNanos(1);

    /// The most missing sequence numbers awaited at once: a gap that would pass it restarts the stream and asks for
    /// a key frame, as a loss too large to repair with retransmissions, so a peer jumping its sequence numbers cannot
    /// grow the state or the NACKs without bound.
    static final int MAX_MISSING = 1000;

    /// The widest span of sequence numbers the buffered packets may cover: beyond it the oldest are dropped and a key
    /// frame is requested, as when too many are held. A peer whose sparse packets never end a frame would otherwise
    /// grow the packet window by up to [#MAX_GAP] numbers a packet, to millions of slots; a real stream holds far
    /// fewer, since at most [#MAX_MISSING] are awaited.
    static final int MAX_SPAN = 1 << 14;

    /// The frame end sequence numbers remembered for frame start detection.
    private static final int REMEMBERED_ENDS = 256;

    /// The released frame ids remembered for reference checks.
    private static final int REMEMBERED_RELEASES = 1024;

    /// The sequence numbers without media remembered: more than the padding a sender puts between two frames.
    private static final int REMEMBERED_EMPTY = 1024;

    /// The window the frame rate is measured over, in nanoseconds.
    private static final long FRAME_RATE_WINDOW_NANOS = TimeUnit.SECONDS.toNanos(1);

    /// The gap between two frames handed out from which it is a pause rather than a freeze: 5 s, as webrtc-stats
    /// defines `pauseCount`.
    private static final long PAUSE_NANOS = TimeUnit.SECONDS.toNanos(5);

    /// The gaps the freeze threshold averages, as webrtc-stats defines `freezeCount`.
    private static final int FREEZE_AVERAGE_FRAMES = 30;

    /// The gaps averaged before a freeze can be detected.
    private static final int MIN_FREEZE_SAMPLES = 3;

    /// The least a freeze exceeds the average gap by: 150 ms.
    private static final long FREEZE_MARGIN_NANOS = TimeUnit.MILLISECONDS.toNanos(150);

    /// The RTP clock rate of every video format.
    private static final int VIDEO_CLOCK_RATE = 90000;

    /// The diagnostic context of the buffer, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("jitter");

    /// The registration of the counters a periodic JFR event reads.
    private final Diagnostics.Registration diagnostics;

    /// The settings.
    private final VideoAssemblerConfig config;

    /// The clock.
    private final MonotonicClock clock;

    /// The depacketizer.
    private final Depacketizer depacketizer;

    /// The deinterleaver of a format whose packets interleave frames, or `null` to cut frames from packet runs.
    private final Deinterleaver deinterleaver;

    /// The feedback sink.
    private final FeedbackSink feedback;

    /// The reference finder.
    private final ReferenceFinder references;

    /// The SSRC of the packets inserted last, or `-1` before the first.
    private long mediaSsrc = -1;

    /// The SSRC a new one replaced, whose late packets are dropped, or `-1`.
    private long replacedSsrc = -1;

    /// The arrival time of the first packet of the SSRC that replaced [#replacedSsrc], in clock nanoseconds.
    private long replacedArrival;

    /// The sequence number of the newest packet of [#replacedSsrc], or `-1` when none was kept.
    private int replacedSequence = -1;

    /// The newest RTP timestamp of the packets kept, valid when [#timestampSeen].
    private long highestTimestamp;

    /// Whether a packet was kept, so [#highestTimestamp] holds one.
    private boolean timestampSeen;

    /// The RTP timestamp of the last frame released, valid once [#lastReleasedId] holds one.
    private long lastReleasedTimestamp;

    /// The unwrapped sequence number of the first packet of the last frame released, valid once [#lastReleasedId]
    /// holds one.
    private long lastReleasedSequence;

    /// Whether the stream restarted since the last frame was released, so a key frame numbered below the released
    /// frames starts the new numbering whatever its timestamp.
    private boolean restarted;

    /// The times the picture ids or frame numbers restarted below the released frames.
    private long idRestarts;

    /// The transform of each assembled frame.
    private volatile FrameTransform frameTransform = FrameTransform.NONE;

    /// The lock that guards every field below.
    private final ReentrantLock lock = new ReentrantLock();

    /// Signalled when the first ready frame changes and on close: a consumer waits for the first ready frame's time,
    /// so a packet that completes nothing, or a frame queued behind another, has no reason to wake it.
    private final Condition changed = lock.newCondition();

    /// The times [#changed] was signalled for a new first ready frame.
    private long readySignals;

    /// The feedback decided under [#lock] and not yet sent, in the order it was decided; drained by
    /// [#runFeedback(List)] under [#feedbackLock].
    private final ArrayDeque<Runnable> feedbackQueue = new ArrayDeque<>();

    /// Held while the feedback sink is called, so the sink sees one call at a time per assembler; never taken while
    /// [#lock] is held, and taken before it.
    private final ReentrantLock feedbackLock = new ReentrantLock();

    /// The consumers waiting on [#changed] with no timer running, which an insert or request that starts one must
    /// wake.
    private int idleWaiters;

    /// The times a blocked [#next()] woke, for tests.
    private long wakeups;

    /// The buffered packets by unwrapped sequence number.
    private final SequenceWindow<Slot> packets = new SequenceWindow<>(Slot::length);

    /// The missing sequence numbers and their request state, at most [#MAX_MISSING].
    private final TreeMap<Long, Missing> missing = new TreeMap<>();

    /// The earliest time a missing packet is given up or due for another request, or [Long#MIN_VALUE] when new
    /// ones must be requested: until then the timers skip the missing packets instead of visiting each one on every
    /// packet.
    private long missingDeadline = Long.MIN_VALUE;

    /// The wait budget and round-trip time [#missingDeadline] was computed with; a change of either recomputes it.
    private long deadlineBudget;
    private long deadlineRtt;

    /// The missing packets the timers visited, for tests.
    private long missingVisits;

    /// The buffered packets the searches for a frame's first packet visited, for tests.
    private long startSearchSteps;

    /// How many times the packet window was trimmed from its oldest packet, which invalidates every recorded frame
    /// start.
    private long windowTrims;

    /// The sequence numbers the assembler gave up waiting for.
    private final BoundedLongSet lost = new BoundedLongSet(REMEMBERED_ENDS);

    /// The sequence numbers that ended an assembled frame.
    private final BoundedLongSet frameEnds = new BoundedLongSet(REMEMBERED_ENDS);

    /// The sequence numbers whose packet carried no media, [reported][#insertEmpty(int)] by the receive stream.
    private final BoundedLongSet empty = new BoundedLongSet(REMEMBERED_EMPTY);

    /// The complete frames waiting for release, by frame id.
    private final SortedLongMap<Pending> pending = new SortedLongMap<>(16);

    /// The frames of [#pending] in the order they completed, which is the order they time out in, so the timers stop
    /// at the first frame still within its wait; an entry whose frame left [#pending] stays until the timers reach it
    /// or the queue is compacted.
    private final ArrayDeque<Pending> pendingOrder = new ArrayDeque<>();

    /// The ids of released frames.
    private final BoundedLongSet released = new BoundedLongSet(REMEMBERED_RELEASES);

    /// The bitrate a stream held for a `jitterBufferTarget` or a `playout-delay` minimum may reach before the released
    /// frames the hold accumulates are dropped, in bits per second: 50 Mbit/s, above a high-quality 4K stream, which
    /// bounds a hold of at most 4 s, the longest `jitterBufferTarget`, to 25 MB.
    private static final long HELD_BITS_PER_SECOND = 50_000_000L;

    /// The frames ready for [#next()], each with the clock time it may be handed out at.
    private final ArrayDeque<Ready> ready = new ArrayDeque<>();

    /// The bytes of the frames in [#ready].
    private long readyBytes;

    /// The capture clock and playout delay bounds of the stream.
    private final CaptureClock captureClock;

    /// The lip-sync state.
    private final SyncState sync = new SyncState();

    /// When the frames of the last second were handed out, oldest first, in clock nanoseconds.
    private final LongRing handedOut = new LongRing(64);

    /// The capture time of the last frame handed out with one, or `null`.
    private Instant lastCaptureTime;

    /// When that frame was handed out, in clock nanoseconds.
    private long lastCapturePlayoutNanos;

    /// The size of the last frame released whose metadata carries one, or `null`.
    private Resolution lastResolution;

    /// The unwrapper of sequence numbers.
    private final Unwrapper sequences = new Unwrapper(16);

    /// The current round-trip time in nanoseconds.
    private long rttNanos;
    /// The application's preferred delay, the W3C `jitterBufferTarget`, in nanoseconds, or `0` for none; guarded by
    /// [#lock].
    private long jitterBufferTargetNanos;

    /// The highest unwrapped sequence number seen, or `-1`.
    private long highestSequence = -1;

    /// The 16-bit sequence number that, arriving next, confirms a restart of the sender's numbers: the one after the
    /// last packet far behind [#highestSequence], or `-1` when the last packet was not.
    private int restartCandidate = -1;

    /// The first unwrapped sequence number, in the numbering of a confirmed restart, at which the live packets of the
    /// numbering it replaced fall, or `-1` when none fall ahead of the newest number.
    private long staleFrom = -1;

    /// The last unwrapped sequence number of [#staleFrom]'s range, or `-1`.
    private long staleTo = -1;

    /// The RTP timestamp of the packet at [#highestSequence].
    private long newestTimestamp;

    /// The first sequence number of the last released frame, below which packets are obsolete, or `-1`.
    private long floorSequence = -1;

    /// The last sequence number of the newest released frame, at or below which a packet is a duplicate of a released
    /// one, or `-1`.
    private long releasedEndSequence = -1;

    /// The lowest sequence number seen since the stream started, the start of the stream's first frame.
    private long lowestSequence = Long.MAX_VALUE;

    /// When the packet at [#lowestSequence] has waited the minimum wait, for a frame starting there that is not a
    /// key frame and is held back until then, or `Long.MIN_VALUE` when none is.
    private long lowestSettlesAt = Long.MIN_VALUE;

    /// The id of the last released frame, or `Long.MIN_VALUE`.
    private long lastReleasedId = Long.MIN_VALUE;

    /// Whether a key frame request is due.
    private boolean keyFrameNeeded;

    /// When the last key frame request was sent, or `Long.MIN_VALUE`.
    private long lastKeyFrameRequest = Long.MIN_VALUE;

    /// Whether a packet was kept since the stream started or last restarted; a number reported without media does
    /// not count.
    private boolean keptSinceRestart;

    /// When the first packet the depacketizer rejected since the last packet kept arrived, or `Long.MIN_VALUE` when
    /// none was rejected since.
    private long rejectingSince = Long.MIN_VALUE;

    /// When the last frame was handed out, or `Long.MIN_VALUE`.
    private long lastHandOutNanos = Long.MIN_VALUE;

    /// The last [#FREEZE_AVERAGE_FRAMES] gaps between frames handed out that were not pauses, oldest first.
    private final LongRing recentGaps = new LongRing(FREEZE_AVERAGE_FRAMES + 1);

    /// The sum of [#recentGaps].
    private long recentGapsNanos;

    /// Whether the assembler is closed.
    private boolean closed;

    /// The unwrapped sequence number of the next packet the deinterleaver takes, or `-1` before the first.
    private long nextFeed = -1;

    /// When the deinterleaver last took a packet, in clock nanoseconds.
    private long lastFeedNanos;

    /// The frames the deinterleaver had dropped when last checked.
    private long deinterleaverDrops;

    /// The packets inserted.
    private long packetsReceived;

    /// The packets dropped.
    private long packetsDiscarded;

    /// The packets that arrived after the assembler had requested them.
    private long packetsRecovered;

    /// The packets given up.
    private long packetsLost;

    /// The NACK requests sent.
    private long nackCount;

    /// The key frame requests sent.
    private long keyFrameRequests;

    /// The frames assembled.
    private long framesReceived;

    /// The frames dropped.
    private long framesDropped;

    /// The key frames released.
    private long keyFramesReleased;
    /// The 16-bit sequence number of the first packet of the newest key frame released and not yet reported to the
    /// [FeedbackSink], or `-1`.
    private int releasedKeyFrameSequence = -1;

    /// The sum, over frames handed out, of the time from their first packet's arrival to their hand-out, in
    /// nanoseconds; guarded by [#lock].
    private long jitterBufferDelayNanos;
    /// The sum, over frames handed out, of the delay aimed at for each, lip sync included (webrtc-stats keeps A/V sync
    /// out of the minimum delay, not out of the target), in nanoseconds; guarded by [#lock].
    private long jitterBufferTargetDelayNanos;
    /// The sum, over frames handed out, of the delay the network required of each, in nanoseconds; guarded by
    /// [#lock].
    private long jitterBufferMinimumDelayNanos;

    /// The frames handed out.
    private long emittedCount;

    /// The freezes.
    private long freezeCount;

    /// The summed freeze durations.
    private long freezeNanos;

    /// The frames assembled from more than one packet.
    private long multiPacketFrames;

    /// The summed first-to-last packet arrival spans of those frames.
    private long assemblyNanos;

    /// The summed gaps between frames handed out.
    private long interFrameNanos;

    /// The summed squares of those gaps, in seconds squared.
    private double squaredInterFrameSeconds;

    /// The pauses.
    private long pauseCount;

    /// The summed pause durations.
    private long pauseNanos;

    /// One buffered packet.
    private static final class Slot {
        /// The packet, over a copy that owns its bytes, with what it says about its frame.
        private final ParsedPacket parsed;

        /// The arrival time.
        private final long arrival;

        /// The unwrapped sequence number of the first packet of this packet's frame, the last time a search for it
        /// passed through this slot, or `-1`; when that search stopped at a missing packet or at a packet that cannot
        /// start the frame, the lowest packet it reached, whose boundary a later search checks again. Every packet
        /// between that start and this one was buffered and continuous with it then, and they leave the window only
        /// together with this one (a frame is removed whole) or when the window is trimmed, which [#frameStartTrims]
        /// detects; so while the start is buffered and no trim happened, a search reaching this slot resumes from
        /// there instead of walking the frame back one packet at a time, and a frame missing a packet costs each
        /// later packet a constant number of steps, not a walk back to the hole.
        private long frameStart = -1;

        /// The value of [VideoFrameAssembler#windowTrims] when [#frameStart] was recorded.
        private long frameStartTrims;

        /// Creates the slot.
        Slot(ParsedPacket parsed, long arrival) {
            this.parsed = parsed;
            this.arrival = arrival;
        }

        /// {@return the packet}
        RtpPacket packet() {
            return parsed.packet();
        }

        /// {@return the bytes of the packet, which the slot keeps}
        int length() {
            return parsed.packet().length();
        }

        /// {@return the packet with what it says about its frame}
        ParsedPacket parsed() {
            return parsed;
        }

        /// {@return the arrival time}
        long arrival() {
            return arrival;
        }
    }

    /// The request state of one missing packet.
    private static final class Missing {
        /// When the packet was found missing.
        private final long since;

        /// When it was last requested, or `Long.MIN_VALUE`.
        private long lastRequest = Long.MIN_VALUE;

        /// How many times it was requested.
        private int requests;

        /// Creates the state.
        Missing(long since) {
            this.since = since;
        }
    }

    /// A released frame and when it may be handed out.
    ///
    /// @param frame         the frame
    /// @param readyAt       the clock time it may be handed out at
    /// @param firstArrival  the arrival time of its first packet
    /// @param targetDelay   the delay aimed at for it, in nanoseconds
    /// @param minimumDelay  the delay the network required of it, in nanoseconds
    /// @param syncDelay     how much later than without its lip-sync delay it may be handed out, in nanoseconds
    private record Ready(EncodedFrame frame, long readyAt, long firstArrival, long targetDelay, long minimumDelay,
                         long syncDelay) {
    }

    /// One complete frame waiting for release.
    ///
    /// @param frame         the frame
    /// @param identity      its id and reference rule
    /// @param firstSequence the unwrapped sequence number of its first packet
    /// @param lastSequence  the unwrapped sequence number of its last packet
    /// @param firstArrival  the arrival time of its first packet
    /// @param completed     when it was assembled
    private record Pending(EncodedFrame frame, ReferenceFinder.Identity identity, long firstSequence,
                           long lastSequence, long firstArrival, long completed) {
    }

    /// Creates an assembler.
    private VideoFrameAssembler(PayloadFormat format, VideoAssemblerConfig config, FeedbackSink feedback) {
        this.config = config;
        this.clock = config.clock();
        this.depacketizer = format.depacketizer(config.depacketizer());
        this.deinterleaver = format.deinterleaver(config.depacketizer()).orElse(null);
        this.feedback = feedback;
        this.references = new ReferenceFinder(format, empty::contains);
        this.rttNanos = config.initialRtt().toNanos();
        this.captureClock = new CaptureClock(VIDEO_CLOCK_RATE, config.depacketizer().absCaptureTimeExtensionId(),
                config.depacketizer().playoutDelayExtensionId());
        this.diagnostics = Diagnostics.videoAssembly(this, logContext, VideoFrameAssembler::readCounters);
    }

    /// Creates an assembler for one incoming video stream.
    ///
    /// @param format   the stream's payload format, a video format
    /// @param config   the settings
    /// @param feedback where key frame and retransmission requests go
    /// @return the assembler
    /// @throws IllegalArgumentException if `format` is not a video format
    public static VideoFrameAssembler create(PayloadFormat format, VideoAssemblerConfig config, FeedbackSink feedback) {
        Objects.requireNonNull(format, "format cannot be null");
        Objects.requireNonNull(config, "config cannot be null");
        Objects.requireNonNull(feedback, "feedback cannot be null");
        if (format.kind() != MediaKind.VIDEO) {
            throw new IllegalArgumentException("not a video format: " + format);
        }
        return new VideoFrameAssembler(format, config, feedback);
    }

    /// Inserts a packet of the stream.
    ///
    /// The assembler keeps a copy, so the packet's buffer may be reused once this returns. When it holds more packets
    /// than [VideoAssemblerConfig#maxPackets()], or their bytes pass that many times
    /// [VideoAssemblerConfig#BYTES_PER_PACKET], it drops the oldest down to half and asks for a key frame, and so it
    /// does with the complete frames waiting for release, and with the released frames waiting for their hand-out
    /// time, when they pass that many (the bytes of the released frames may also reach those of a 50 Mbit/s stream
    /// held as long as the newest frame is, up to 4 s). A malformed or duplicate packet, or one older than the last
    /// released frame, is counted and dropped; a malformed packet that arrives before any packet was kept since the
    /// stream started or restarted, or after every packet for [VideoAssemblerConfig#keyFrameRequestInterval()] was
    /// malformed, also asks for a key frame, at most once per that interval. A
    /// packet more than 100 sequence numbers behind the newest one that cannot be a late packet of the stream (it is
    /// more than 1000 behind, or it falls below the released frames with a timestamp newer than any kept) is dropped
    /// too, unless
    /// the packet before it was and it follows that one: two such packets in sequence are a sender that restarted its
    /// numbers, and the assembler restarts and asks for a key frame, as after a forward jump of more than 1000. A late
    /// packet of the replaced numbering, which would fall ahead of the new numbers with an older timestamp, is dropped
    /// after such a restart instead of being awaited as a gap.
    ///
    /// A packet of another SSRC than the packets before it is a new source on the stream, whose numbers and frame ids
    /// start anywhere: the assembler restarts and asks for a key frame. A packet of the source it replaced that arrives
    /// within a second, or is numbered at most 100 behind that source's newest packet, is a late packet of it and
    /// dropped; any other is that source coming back, a new source in turn. A key frame whose picture id or descriptor
    /// frame number falls to or below the frames released, with a newer timestamp than theirs or after a restart,
    /// starts a new numbering above them; a delta frame numbered so asks for a key frame. Feedback the packet triggers
    /// (a NACK for a gap it reveals, a key frame request) is sent before this returns.
    ///
    /// @param packet       the packet
    /// @param arrivalNanos the arrival time, from the assembler's clock
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.1 RFC 3550 appendix A.1: RTP Data Header Validity Checks
    public void insert(RtpPacket packet, long arrivalNanos) {
        Objects.requireNonNull(packet, "packet cannot be null");
        List<Runnable> actions = null;
        lock.lock();
        try {
            if (closed) {
                return;
            }
            packetsReceived++;
            if (packet.ssrc() != mediaSsrc && !followSource(packet, arrivalNanos)) {
                packetsDiscarded++;
                return;
            }
            captureClock.observe(packet);
            var head = ready.peekFirst();
            var sequence = sequences.peek(packet.sequence());
            if (restartsNumbers(sequence, packet.timestamp(), packet.sequence() == restartCandidate)) {
                // A straggler, or the first packet of a sender that restarted its numbers lower; the next number
                // arriving next confirms the restart, which then counts as a forward jump past every number seen
                if (packet.sequence() != restartCandidate) {
                    restartCandidate = (packet.sequence() + 1) & 0xFFFF;
                    packetsDiscarded++;
                    return;
                }
                var oldestLive = Math.max(floorSequence, highestSequence - MAX_GAP);
                var newestOld = highestSequence;
                sequences.jumpPast(packet.sequence(), highestSequence + MAX_GAP);
                sequence = sequences.peek(packet.sequence());
                // A late packet of the replaced numbering would unwrap ahead of the new one and open a gap of numbers
                // the sender never sent
                staleTo = sequences.peek(newestOld & 0xFFFF);
                staleFrom = staleTo - (newestOld - oldestLive);
                if (staleTo <= sequence) {
                    staleTo = staleFrom = -1;
                }
            }
            restartCandidate = -1;
            if (sequence <= releasedEndSequence || sequence < floorSequence || packets.containsKey(sequence)
                    || frameEnds.contains(sequence)
                    || isStale(sequence) && (int) (packet.timestamp() - newestTimestamp) < 0
                    || deinterleaver != null && nextFeed >= 0 && sequence < nextFeed) {
                packetsDiscarded++;
                return;
            }
            // The copy is parsed, so the payload header is read once, and the parsed packet is what the slot keeps
            ParsedPacket parsed;
            try {
                parsed = depacketizer.parse(packet.copy());
            } catch (PayloadFormatException exception) {
                packetsDiscarded++;
                // A packet kept later reveals this one as a gap to retransmit, but before the first one since a
                // restart nothing would: a stream joined after the key frame that attached its descriptor structure
                // needs another. Nor would anything once every packet is rejected, as after the loss of a key frame
                // attaching a new structure; both ask again each request interval while every packet is rejected
                var now = clock.nanos();
                if (rejectingSince == Long.MIN_VALUE) {
                    rejectingSince = now;
                }
                var interval = config.keyFrameRequestInterval().toNanos();
                if ((!keptSinceRestart || now - rejectingSince >= interval)
                        && (lastKeyFrameRequest == Long.MIN_VALUE || now - lastKeyFrameRequest >= interval)) {
                    keyFrameNeeded = true;
                    actions = evaluate(now);
                }
                return;
            }
            sequences.unwrap(packet.sequence());
            if (!timestampSeen || (int) (packet.timestamp() - highestTimestamp) > 0) {
                highestTimestamp = packet.timestamp();
                timestampSeen = true;
            }
            var now = clock.nanos();
            // The missing packets are looked up only when some are missing, so the in-order path boxes no sequence
            // number
            var state = missing.isEmpty() ? null : missing.remove(sequence);
            if (state != null) {
                // A packet that only arrived out of order was never asked for, so it is no recovery
                if (state.requests > 0) {
                    packetsRecovered++;
                }
            } else {
                awaitGap(sequence, now);
                awaitBelow(sequence, now);
            }
            lost.remove(sequence);
            if (sequence > highestSequence) {
                highestSequence = sequence;
                newestTimestamp = packet.timestamp();
            }
            lowestSequence = Math.min(lowestSequence, sequence);
            packets.put(sequence, new Slot(parsed, arrivalNanos));
            keptSinceRestart = true;
            rejectingSince = Long.MIN_VALUE;
            var maxBytes = (long) config.maxPackets() * VideoAssemblerConfig.BYTES_PER_PACKET;
            if (packets.size() > config.maxPackets() || packets.span() > MAX_SPAN || packets.weight() > maxBytes) {
                windowTrims++;
                while (packets.size() > config.maxPackets() / 2 || packets.span() > MAX_SPAN / 2
                        || packets.weight() > maxBytes / 2 && packets.size() > 1) {
                    packets.removeFirst();
                    packetsDiscarded++;
                }
                keyFrameNeeded = true;
                if (deinterleaver != null) {
                    deinterleaver.reset();
                    nextFeed = packets.firstKey();
                    missing.headMap(nextFeed, false).clear();
                }
            }
            if (deinterleaver != null) {
                feed(now);
            } else {
                complete(sequence, now);
            }
            actions = evaluate(now);
            if (ready.peekFirst() != head) {
                readySignals++;
                changed.signalAll();
            } else {
                wakeIdleWaiters();
            }
        } finally {
            lock.unlock();
            // the actions run outside the lock, also after a rejected first packet, whose key frame request would
            // otherwise wait for a packet that may never be kept
            if (actions != null) {
                runFeedback(actions);
            }
        }
    }

    /// {@return whether a packet whose SSRC is not [#mediaSsrc] is kept}: the first packet names the source; a packet
    /// of a new source restarts the stream above every sequence number seen, and one of the source it replaced is
    /// not kept when it arrives within [#REPLACED_SOURCE_NANOS] of the switch or is numbered at most [#MAX_MISORDER]
    /// behind that source's newest packet; any other is that source coming back, a new source in turn. Called under
    /// the lock.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-8.2 RFC 3550 section 8.2: Collision Resolution and Loop Detection
    private boolean followSource(RtpPacket packet, long arrivalNanos) {
        if (mediaSsrc < 0) {
            mediaSsrc = packet.ssrc();
            return true;
        }
        if (packet.ssrc() == replacedSsrc && (arrivalNanos - replacedArrival < REPLACED_SOURCE_NANOS
                || replacedSequence >= 0 && ((replacedSequence - packet.sequence()) & 0xFFFF) <= MAX_MISORDER)) {
            return false;
        }
        replacedSsrc = mediaSsrc;
        replacedArrival = arrivalNanos;
        replacedSequence = highestSequence >= 0 ? (int) (highestSequence & 0xFFFF) : -1;
        mediaSsrc = packet.ssrc();
        captureClock.forgetSource();
        restartCandidate = -1;
        staleTo = staleFrom = -1;
        timestampSeen = false;
        if (highestSequence >= 0) {
            sequences.jumpPast(packet.sequence(), highestSequence + MAX_GAP);
        }
        restart();
        return true;
    }

    /// {@return whether a packet at an unwrapped sequence number with an RTP timestamp may be the first of a sender
    /// that restarted its numbers lower}: at least [#MAX_MISORDER] behind the newest number (anywhere behind it for
    /// the packet that confirms a candidate, which follows the first one), and either more than [#MAX_GAP] behind,
    /// or below the released frames with a timestamp newer than any packet kept, which no late packet of the stream
    /// has. Called under the lock.
    ///
    /// @param confirming whether the packet has the number that confirms the last candidate
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.1 RFC 3550 appendix A.1: RTP Data Header Validity Checks
    private boolean restartsNumbers(long sequence, long timestamp, boolean confirming) {
        if (highestSequence < 0) {
            return false;
        }
        var behind = highestSequence - sequence;
        if (behind < (confirming ? 1 : MAX_MISORDER)) {
            return false;
        }
        return behind > MAX_GAP
                || sequence < floorSequence && timestampSeen && (int) (timestamp - highestTimestamp) > 0;
    }

    /// {@return whether an unwrapped sequence number ahead of the newest one may be a late packet of the numbering a
    /// confirmed restart replaced}: it falls where that numbering's live packets unwrap in the new one, which the new
    /// numbering has not reached. A packet of the new numbering that reaches the range comes after the newest packet,
    /// with a timestamp no older than its own and few numbers ahead; a late packet of the replaced numbering, sent
    /// before the restart, has neither. Called under the lock.
    private boolean isStale(long sequence) {
        if (staleTo < 0) {
            return false;
        }
        if (highestSequence >= staleTo) {
            staleTo = staleFrom = -1;
            return false;
        }
        return sequence > highestSequence && sequence >= staleFrom && sequence <= staleTo;
    }

    /// Reports a sequence number of the stream whose packet carries no media: a padding-only packet, or an FEC
    /// packet that shares the media sequence space (ULPFEC carried in RED). The number is a frame boundary, not a
    /// loss: it is no longer requested, and the frame after it completes and references the frame before it. A
    /// number reported twice, older than the last released frame, or far ahead of the newest number where the late
    /// numbers of a numbering a sequence number restart replaced fall, is ignored.
    ///
    /// @param sequence the RTP sequence number, of which the low 16 bits are read
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1 RFC 3550 section 5.1: RTP Fixed Header Fields
    /// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
    public void insertEmpty(int sequence) {
        List<Runnable> actions;
        lock.lock();
        try {
            if (closed) {
                return;
            }
            var unwrapped = sequences.peek(sequence & 0xFFFF);
            if (unwrapped < floorSequence || packets.containsKey(unwrapped) || empty.contains(unwrapped)
                    || highestSequence >= 0 && highestSequence - unwrapped > MAX_GAP
                    || isStale(unwrapped) && unwrapped - highestSequence > MAX_MISORDER) {
                return;
            }
            var head = ready.peekFirst();
            sequences.unwrap(sequence & 0xFFFF);
            var now = clock.nanos();
            if (missing.isEmpty() || missing.remove(unwrapped) == null) {
                awaitGap(unwrapped, now);
                awaitBelow(unwrapped, now);
            }
            lost.remove(unwrapped);
            highestSequence = Math.max(highestSequence, unwrapped);
            empty.add(unwrapped);
            if (deinterleaver != null) {
                feed(now);
            } else if (packets.containsKey(unwrapped + 1)) {
                complete(unwrapped + 1, now);
            }
            actions = evaluate(now);
            if (ready.peekFirst() != head) {
                readySignals++;
                changed.signalAll();
            } else {
                wakeIdleWaiters();
            }
        } finally {
            lock.unlock();
        }
        runFeedback(actions);
    }

    /// Starts awaiting the sequence numbers between the highest one seen and `sequence`, which just arrived above
    /// it, or restarts the stream when the gap is too large to repair.
    private void awaitGap(long sequence, long now) {
        if (highestSequence < 0 || sequence <= highestSequence + 1) {
            return;
        }
        if (sequence - highestSequence > MAX_GAP || missing.size() + (sequence - highestSequence - 1) > MAX_MISSING) {
            restart();
        } else {
            for (var gap = highestSequence + 1; gap < sequence; gap++) {
                missing.put(gap, new Missing(now));
            }
            missingDeadline = Long.MIN_VALUE;
        }
    }

    /// Starts awaiting the sequence numbers between `sequence`, which just arrived below the lowest one seen since
    /// the stream started, and that lowest one: the first packets of a stream may arrive reordered, and a number
    /// skipped below the first one received is a loss like any other. Numbers already awaited, given up or reported
    /// empty are left as they are; a packet more than [#MAX_MISORDER] below, or a gap that would pass
    /// [#MAX_MISSING], awaits nothing.
    private void awaitBelow(long sequence, long now) {
        if (lowestSequence == Long.MAX_VALUE || sequence >= lowestSequence - 1
                || lowestSequence - sequence > MAX_MISORDER
                || missing.size() + (lowestSequence - sequence - 1) > MAX_MISSING) {
            return;
        }
        var added = false;
        for (var gap = sequence + 1; gap < lowestSequence; gap++) {
            if (!missing.containsKey(gap) && !lost.contains(gap) && !empty.contains(gap)
                    && !packets.containsKey(gap)) {
                missing.put(gap, new Missing(now));
                added = true;
            }
        }
        if (added) {
            missingDeadline = Long.MIN_VALUE;
        }
    }

    /// Blocks until a frame is decodable and returns it.
    ///
    /// @return the next frame in decode order
    /// @throws InterruptedException  if the thread is interrupted while waiting
    /// @throws NoSuchElementException if the assembler is closed, following
    ///                                the [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading]
    public EncodedFrame next() throws InterruptedException {
        while (true) {
            var frame = step(Long.MAX_VALUE, true);
            if (frame.isPresent()) {
                return frame.get();
            }
        }
    }

    /// Waits up to a timeout for a decodable frame.
    ///
    /// @param timeout the longest to wait
    /// @return the next frame in decode order, or an empty optional when none became decodable in time
    /// @throws InterruptedException  if the thread is interrupted while waiting
    /// @throws NoSuchElementException if the assembler is closed, following
    ///                                the [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading]
    public Optional<EncodedFrame> next(Duration timeout) throws InterruptedException {
        var deadline = Timeouts.deadline(System.nanoTime(), timeout);
        while (true) {
            var remaining = deadline - System.nanoTime();
            var frame = step(Math.max(0, remaining), true);
            if (frame.isPresent() || remaining <= 0) {
                return frame;
            }
        }
    }

    /// Returns the next decodable frame without waiting, after running the timers that are due by the assembler's
    /// clock (NACK retries, give-ups, key frame requests).
    ///
    /// @return the next frame in decode order, or an empty optional when none is decodable yet
    /// @throws NoSuchElementException if the assembler is closed, following
    ///                                the [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading]
    public Optional<EncodedFrame> poll() {
        try {
            return step(0, false);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }

    /// Updates the round-trip time the retransmission timers and the wait budget follow.
    ///
    /// @param rtt the measured round-trip time, positive, at most one day
    /// @throws IllegalArgumentException if `rtt` is not positive or longer than one day
    public void updateRtt(Duration rtt) {
        if (!rtt.isPositive()) {
            throw new IllegalArgumentException("round-trip time must be positive: " + rtt);
        }
        Timeouts.checkSetting(rtt, "rtt");
        lock.lock();
        try {
            rttNanos = rtt.toNanos();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the missing packets awaited, for tests}
    int missingCount() {
        lock.lock();
        try {
            return missing.size();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the bytes of the packets held, for tests}
    long heldBytes() {
        lock.lock();
        try {
            return packets.weight();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the slots of the packet window, for tests}
    int packetWindowCapacity() {
        lock.lock();
        try {
            return packets.capacity();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the buffered packets the searches for a frame's first packet visited, for tests}
    long startSearchSteps() {
        lock.lock();
        try {
            return startSearchSteps;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the missing packets the timers visited, for tests}
    long missingVisits() {
        lock.lock();
        try {
            return missingVisits;
        } finally {
            lock.unlock();
        }
    }

    /// Makes every frame the assembler hands out go through a transform first, replacing the previous one;
    /// [FrameTransform#NONE] removes it.
    ///
    /// The transform gets the bytes of each frame once it is assembled, with the room it declares around them, and
    /// the frame handed out owns the result. It applies to the frames assembled from then on.
    ///
    /// @param transform the transform; see the class documentation for its thread
    public void setFrameTransform(FrameTransform transform) {
        frameTransform = Objects.requireNonNull(transform, "transform cannot be null");
    }

    /// {@return the transform of the frames the assembler hands out, [FrameTransform#NONE] when there is none}
    public FrameTransform frameTransform() {
        return frameTransform;
    }

    /// Sets the application's preferred delay, the W3C `jitterBufferTarget`: from the next frame, a frame is released
    /// no earlier than that long after its first packet arrived, as a `playout-delay` minimum is, the larger of the
    /// two applying.
    ///
    /// @param target the preferred delay, `0..4000` ms
    /// @throws IllegalArgumentException if `target` is out of range
    /// @spec https://www.w3.org/TR/webrtc-extensions/#dom-rtcrtpreceiver-jitterbuffertarget W3C WebRTC Extensions: jitterBufferTarget
    public void setJitterBufferTarget(Duration target) {
        AudioPlayoutConfig.checkTarget(Optional.of(target));
        lock.lock();
        try {
            jitterBufferTargetNanos = target.toNanos();
        } finally {
            lock.unlock();
        }
    }

    /// Removes the application's preferred delay, letting the stream's own timing decide from the next frame.
    public void clearJitterBufferTarget() {
        lock.lock();
        try {
            jitterBufferTargetNanos = 0;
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

    /// {@return the times a consumer blocked in [#next()] was woken for a new first ready frame}
    long readySignals() {
        lock.lock();
        try {
            return readySignals;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the synchronization state, for [SyncGroup]}
    SyncState syncMember() {
        return sync;
    }

    /// Asks the sender for a key frame now, unless one was asked for within the configured interval: for an
    /// application whose decoder failed on a released frame.
    public void requestKeyFrame() {
        List<Runnable> actions;
        lock.lock();
        try {
            keyFrameNeeded = true;
            var head = ready.peekFirst();
            actions = evaluate(clock.nanos());
            if (ready.peekFirst() != head) {
                readySignals++;
                changed.signalAll();
            } else {
                wakeIdleWaiters();
            }
        } finally {
            lock.unlock();
        }
        runFeedback(actions);
    }

    /// {@return a snapshot of the assembler's counters}
    public VideoAssemblerStatistics statistics() {
        lock.lock();
        try {
            var now = clock.nanos();
            trimWindow(now);
            var estimated = lastCaptureTime == null ? Optional.<Instant>empty()
                    : Optional.of(lastCaptureTime.plusNanos(Math.max(0, now - lastCapturePlayoutNanos)));
            return new VideoAssemblerStatistics(packetsReceived, packetsDiscarded, packetsRecovered, packetsLost,
                    nackCount, keyFrameRequests, framesReceived, framesDropped, keyFramesReleased,
                    Duration.ofNanos(jitterBufferDelayNanos), Duration.ofNanos(jitterBufferTargetDelayNanos),
                    Duration.ofNanos(jitterBufferMinimumDelayNanos), emittedCount, freezeCount,
                    Duration.ofNanos(freezeNanos),
                    lastResolution == null ? OptionalInt.empty() : OptionalInt.of(lastResolution.width()),
                    lastResolution == null ? OptionalInt.empty() : OptionalInt.of(lastResolution.height()),
                    emittedCount == 0 ? OptionalDouble.empty() : OptionalDouble.of(handedOut.size()), estimated,
                    Duration.ofNanos(sync.syncDelayNanos()), multiPacketFrames, Duration.ofNanos(assemblyNanos),
                    Duration.ofNanos(interFrameNanos), squaredInterFrameSeconds, pauseCount,
                    Duration.ofNanos(pauseNanos));
        } finally {
            lock.unlock();
        }
    }

    /// Reads the assembly counters of `assembler` for the `parley.VideoAssembly` event.
    private static void readCounters(VideoFrameAssembler assembler, long[] counters) {
        var statistics = assembler.statistics();
        counters[0] = statistics.packetsLost();
        counters[1] = statistics.packetsDiscarded();
        counters[2] = statistics.framesDropped();
        counters[3] = statistics.freezeCount();
        counters[4] = statistics.keyFrameRequests();
    }

    /// Closes the assembler: buffered packets and frames are dropped, later inserts are ignored, and a later pull,
    /// such as a [#next()] blocked in another thread, throws [NoSuchElementException]. Closing twice has no effect.
    @Override
    public void close() {
        diagnostics.close();
        lock.lock();
        try {
            closed = true;
            packets.clear();
            pending.clear();
            pendingOrder.clear();
            ready.clear();
            readyBytes = 0;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        sync.leave();
    }

    /// Runs the timers, takes a ready frame, and waits up to `waitNanos` for one when none is ready.
    ///
    /// @param interruptible whether the lock is taken interruptibly; [#poll()] passes `false` so that the interrupt
    ///                      status of a thread that never waits hides neither a ready frame nor the end of the stream
    private Optional<EncodedFrame> step(long waitNanos, boolean interruptible) throws InterruptedException {
        List<Runnable> actions;
        EncodedFrame frame;
        if (interruptible) {
            lock.lockInterruptibly();
        } else {
            lock.lock();
        }
        try {
            checkOpen();
            actions = evaluate(clock.nanos());
            frame = takeReady(clock.nanos());
            if (frame == null && actions.isEmpty() && waitNanos > 0) {
                var head = ready.peekFirst();
                if (idle()) {
                    idleWaiters++;
                    try {
                        changed.awaitNanos(waitNanos);
                    } finally {
                        idleWaiters--;
                    }
                } else {
                    var cap = Math.min(waitNanos, MAX_WAIT_NANOS);
                    changed.awaitNanos(head == null ? cap : Math.max(1, Math.min(cap, head.readyAt() - clock.nanos())));
                }
                wakeups++;
                checkOpen();
                actions = evaluate(clock.nanos());
                frame = takeReady(clock.nanos());
            }
        } finally {
            lock.unlock();
        }
        runFeedback(actions);
        if (frame != null) {
            sync.notifyPlayout();
        }
        return Optional.ofNullable(frame);
    }

    /// {@return whether no timer runs: nothing is missing, waiting for release or ready, no key frame request is
    /// held back, no frame waits for the packets before the lowest one, and the deinterleaver holds nothing}
    private boolean idle() {
        return missing.isEmpty() && pending.isEmpty() && ready.isEmpty() && !keyFrameNeeded
                && lowestSettlesAt == Long.MIN_VALUE
                && (deinterleaver == null || packets.isEmpty() && deinterleaver.isEmpty());
    }

    /// Wakes the consumers waiting with no timer running once one runs.
    private void wakeIdleWaiters() {
        if (idleWaiters > 0 && !idle()) {
            changed.signalAll();
        }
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

    /// {@return the first ready frame whose hand-out time has come, or `null`, recording its timing}
    private EncodedFrame takeReady(long now) {
        var head = ready.peekFirst();
        if (head == null || head.readyAt() > now) {
            return null;
        }
        ready.pollFirst();
        var frame = head.frame();
        readyBytes -= frame.size();
        emittedCount++;
        jitterBufferDelayNanos += Math.max(0, now - head.firstArrival());
        jitterBufferTargetDelayNanos += head.targetDelay();
        jitterBufferMinimumDelayNanos += head.minimumDelay();
        recordGap(now);
        handedOut.addLast(now);
        trimWindow(now);
        if (frame.captureTime().isPresent()) {
            lastCaptureTime = frame.captureTime().get();
            lastCapturePlayoutNanos = now;
            sync.record(now, lastCaptureTime, head.syncDelay());
        }
        return frame;
    }

    /// Records the gap since the last frame handed out: its sum and square, and whether it was a pause or a freeze.
    private void recordGap(long now) {
        if (lastHandOutNanos != Long.MIN_VALUE) {
            var gap = Math.max(0, now - lastHandOutNanos);
            interFrameNanos += gap;
            var seconds = gap / 1e9;
            squaredInterFrameSeconds += seconds * seconds;
            if (gap >= PAUSE_NANOS) {
                pauseCount++;
                pauseNanos += gap;
            } else {
                if (recentGaps.size() >= MIN_FREEZE_SAMPLES) {
                    var average = recentGapsNanos / recentGaps.size();
                    if (gap >= Math.max(3 * average, average + FREEZE_MARGIN_NANOS)) {
                        freezeCount++;
                        freezeNanos += gap;
                    }
                }
                recentGaps.addLast(gap);
                recentGapsNanos += gap;
                if (recentGaps.size() > FREEZE_AVERAGE_FRAMES) {
                    recentGapsNanos -= recentGaps.pollFirst();
                }
            }
        }
        lastHandOutNanos = now;
    }

    /// Drops the hand-out times older than the frame rate window.
    private void trimWindow(long now) {
        while (!handedOut.isEmpty() && now - handedOut.peekFirst() > FRAME_RATE_WINDOW_NANOS) {
            handedOut.pollFirst();
        }
    }

    /// Throws if the assembler is closed.
    private void checkOpen() {
        if (closed) {
            throw new NoSuchElementException("the video frame assembler is closed");
        }
    }

    /// Sends the queued feedback outside [#lock], one sink call at a time and in the order it was decided, when
    /// `actions`, which [#evaluate(long)] just queued, is not empty.
    ///
    /// Another thread may be sending the feedback already: this one then waits for it and sends what is left, so
    /// every action queued is sent before the thread that queued it returns.
    private void runFeedback(List<Runnable> actions) {
        if (actions.isEmpty()) {
            return;
        }
        feedbackLock.lock();
        try {
            while (true) {
                Runnable action;
                lock.lock();
                try {
                    action = feedbackQueue.pollFirst();
                } finally {
                    lock.unlock();
                }
                if (action == null) {
                    return;
                }
                action.run();
            }
        } finally {
            feedbackLock.unlock();
        }
    }

    /// Forgets everything after a sequence number jump or a new source: the stream restarted.
    private void restart() {
        restarted = true;
        packets.clear();
        missing.clear();
        missingDeadline = Long.MIN_VALUE;
        lost.clear();
        frameEnds.clear();
        empty.clear();
        pending.clear();
        pendingOrder.clear();
        floorSequence = -1;
        releasedEndSequence = -1;
        lowestSequence = Long.MAX_VALUE;
        lowestSettlesAt = Long.MIN_VALUE;
        keyFrameNeeded = true;
        keptSinceRestart = false;
        rejectingSince = Long.MIN_VALUE;
        if (deinterleaver != null) {
            deinterleaver.reset();
            nextFeed = -1;
        }
    }

    /// Hands the deinterleaver every packet it can take in sequence number order, reporting the ones given up as
    /// lost, and queues the frames it completes.
    private void feed(long now) {
        if (nextFeed < 0) {
            // The first packet waits the minimum wait, so one sent before it but overtaken is not lost
            if (packets.isEmpty()
                    || now - packets.get(packets.firstKey()).arrival() < config.minimumWait().toNanos()) {
                return;
            }
            nextFeed = packets.firstKey();
        }
        while (nextFeed <= highestSequence) {
            var slot = packets.remove(nextFeed);
            if (slot != null) {
                accept(deinterleaver.add(slot.parsed()), nextFeed, slot.arrival(), now);
                lastFeedNanos = now;
            } else if (!missing.isEmpty() && missing.containsKey(nextFeed)) {
                return;
            } else if (!empty.contains(nextFeed)) {
                deinterleaver.skip();
            }
            nextFeed++;
        }
    }

    /// Queues the frames the deinterleaver completed; their ids and dependencies come from it.
    ///
    /// @param sequence the unwrapped sequence number of the packet that completed them
    /// @param arrival  that packet's arrival time
    private void accept(List<EncodedFrame> frames, long sequence, long arrival, long now) {
        for (var frame : frames) {
            framesReceived++;
            hold(new Pending(frame, identify(frame, sequence, sequence), sequence, sequence, arrival, now));
        }
        var drops = deinterleaver.statistics().framesDropped();
        if (drops > deinterleaverDrops) {
            framesDropped += drops - deinterleaverDrops;
            deinterleaverDrops = drops;
            keyFrameNeeded = true;
        }
    }

    /// Assembles the frame a new packet completes, and the frames that completion unblocks.
    private void complete(long sequence, long now) {
        var candidate = sequence;
        while (candidate >= 0) {
            var end = tryComplete(candidate, now);
            if (end < 0 || !packets.containsKey(end + 1)) {
                return;
            }
            candidate = end + 1;
        }
    }

    /// Assembles the frame containing a packet if all of its packets are present.
    ///
    /// @return the sequence number of the frame's last packet, or `-1` when the frame is incomplete
    private long tryComplete(long sequence, long now) {
        var slot = packets.get(sequence);
        if (slot == null) {
            return -1;
        }
        var timestamp = slot.packet().timestamp();
        var start = sequence;
        // Whether the frame starts at the lowest packet seen, with nothing else marking that boundary
        var startsAtLowest = false;
        while (true) {
            var current = packets.get(start);
            startSearchSteps++;
            if (start != sequence && current.frameStart >= 0 && current.frameStart < start
                    && current.frameStartTrims == windowTrims && packets.containsKey(current.frameStart)) {
                // The run from that start to this slot is unchanged, so only the start's own boundary is checked
                // again: the packet before it may have arrived since
                start = current.frameStart;
                continue;
            }
            var parsed = current.parsed();
            if (parsed.explicitStart() && parsed.frameStart()) {
                break;
            }
            var previous = packets.get(start - 1);
            if (previous == null) {
                var boundary = frameEnds.contains(start - 1)
                        || (start - 1 < floorSequence || lost.contains(start - 1) || empty.contains(start - 1))
                        && parsed.frameStart();
                if (!boundary && start == lowestSequence && parsed.frameStart()) {
                    boundary = true;
                    startsAtLowest = true;
                }
                if (boundary && !parsed.explicitStart()) {
                    break;
                }
                // The run back to here is still continuous, so a later packet of the frame resumes from its start
                // instead of walking the run again to the same hole
                slot.frameStart = start;
                slot.frameStartTrims = windowTrims;
                return -1;
            }
            if (previous.packet().timestamp() != timestamp || previous.parsed().frameEnd()) {
                if (parsed.explicitStart()) {
                    slot.frameStart = start;
                    slot.frameStartTrims = windowTrims;
                    return -1;
                }
                break;
            }
            start--;
        }
        slot.frameStart = start;
        slot.frameStartTrims = windowTrims;
        var end = sequence;
        while (!packets.get(end).parsed().frameEnd()) {
            var following = packets.get(end + 1);
            if (following == null || following.packet().timestamp() != timestamp) {
                return -1;
            }
            end++;
        }
        // A frame taken to start at the lowest packet, while that packet has not waited the minimum wait, may be the
        // rest of a frame whose first packets were overtaken: unless it is a key frame, which needs nothing before
        // it, it stays buffered until the wait ends, as no other frame can be decoded before a key frame anyway
        var settleAt = startsAtLowest ? packets.get(start).arrival() + config.minimumWait().toNanos() : Long.MIN_VALUE;
        var settled = now >= settleAt;
        var run = new ArrayList<ParsedPacket>((int) (end - start + 1));
        var firstArrival = Long.MAX_VALUE;
        var lastArrival = Long.MIN_VALUE;
        for (var s = start; s <= end; s++) {
            var removed = settled ? packets.remove(s) : packets.get(s);
            run.add(removed.parsed());
            firstArrival = Math.min(firstArrival, removed.arrival());
            lastArrival = Math.max(lastArrival, removed.arrival());
        }
        EncodedFrame trial = null;
        if (!settled) {
            try {
                trial = depacketizer.assemble(run);
            } catch (PayloadFormatException | IllegalArgumentException exception) {
                trial = null;
            }
            if (trial == null || !trial.keyFrame()) {
                lowestSettlesAt = settleAt;
                return -1;
            }
            for (var s = start; s <= end; s++) {
                packets.remove(s);
            }
        }
        frameEnds.add(end);
        try {
            var frame = trial != null ? trial : depacketizer.assemble(run);
            var transform = frameTransform;
            if (transform != FrameTransform.NONE) {
                frame = FrameTransforms.apply(transform, run.getFirst().packet().ssrc(), frame);
                if (frame == null) {
                    framesDropped++;
                    keyFrameNeeded = true;
                    return end;
                }
            }
            framesReceived++;
            if (run.size() > 1) {
                multiPacketFrames++;
                assemblyNanos += lastArrival - firstArrival;
            }
            hold(new Pending(frame, identify(frame, start, end), start, end, firstArrival, now));
        } catch (PayloadFormatException | IllegalArgumentException exception) {
            framesDropped++;
            keyFrameNeeded = true;
        }
        return end;
    }

    /// Holds a complete frame until it is released, or drops it when its id was released or is held already.
    ///
    /// Past [VideoAssemblerConfig#maxPackets()] held frames, the frames with the lowest ids are dropped down to half
    /// and a key frame is requested: every frame holds at least one packet, so a stream within the packet limit stays
    /// within it, and a peer whose frames never become decodable cannot grow the set the timers walk on every packet.
    private void hold(Pending frame) {
        var id = frame.identity().id();
        if (id <= lastReleasedId || pending.containsKey(id)) {
            framesDropped++;
            return;
        }
        pending.put(id, frame);
        pendingOrder.add(frame);
        if (pending.size() > config.maxPackets()) {
            while (pending.size() > Math.max(1, config.maxPackets() / 2)) {
                pending.removeFirst();
                framesDropped++;
            }
            keyFrameNeeded = true;
        }
        if (pendingOrder.size() > 2 * pending.size() + 64) {
            pendingOrder.removeIf(this::left);
        }
    }

    /// {@return whether a frame of [#pendingOrder] left [#pending]}
    private boolean left(Pending frame) {
        return pending.get(frame.identity().id()) != frame;
    }

    /// {@return the identity of an assembled frame, starting a new numbering when the frame is a key frame the sender
    /// numbered at or below the released frames}
    ///
    /// A picture id or descriptor frame number at or below the newest released one, on a frame with a newer timestamp,
    /// sent after the newest released frame or the first after a restart, means the sender restarted its numbering (a
    /// new encoder starts its picture ids at a random value, and its timestamps may restart lower too); left as it is,
    /// every frame would be dropped until the numbers passed the old ones. A key frame starts the new numbering above
    /// the released frames and drops the frames of the old one still pending; a delta frame cannot, so it asks for a
    /// key frame. Called under the lock.
    private ReferenceFinder.Identity identify(EncodedFrame frame, long firstSequence, long lastSequence) {
        var identity = references.identify(frame, firstSequence, lastSequence);
        if (identity.id() > lastReleasedId || identity.numberedBySequence() || lastReleasedId == Long.MIN_VALUE
                || !restarted && (int) (frame.rtpTimestamp() - lastReleasedTimestamp) <= 0
                && firstSequence <= lastReleasedSequence) {
            return identity;
        }
        if (!identity.keyFrame()) {
            keyFrameNeeded = true;
            return identity;
        }
        framesDropped += pending.size();
        pending.clear();
        pendingOrder.clear();
        idRestarts++;
        return references.rebase(frame, firstSequence, lastSequence, lastReleasedId);
    }

    /// {@return the times the picture ids or frame numbers restarted below the released frames, for tests}
    long idRestarts() {
        lock.lock();
        try {
            return idRestarts;
        } finally {
            lock.unlock();
        }
    }

    /// Runs the timers and releases the decodable frames.
    ///
    /// @return the feedback decided, also queued in [#feedbackQueue], to send outside the lock through
    ///         [#runFeedback(List)]
    private List<Runnable> evaluate(long now) {
        // Most packets produce no action and no request, so both lists are created only when needed
        List<Runnable> actions = null;
        var budget = waitBudgetNanos();
        List<Integer> retransmit = null;
        List<Long> givenUp = null;
        if (missingDeadline == Long.MIN_VALUE || now >= missingDeadline || budget != deadlineBudget
                || rttNanos != deadlineRtt) {
            var interval = Math.max(rttNanos, TimeUnit.MILLISECONDS.toNanos(5));
            var deadline = Long.MAX_VALUE;
            for (var iterator = missing.entrySet().iterator(); iterator.hasNext(); ) {
                var entry = iterator.next();
                var state = entry.getValue();
                missingVisits++;
                if (now - state.since > budget || state.requests >= config.maxRetransmissionRequests()
                        && now - state.lastRequest > rttNanos) {
                    iterator.remove();
                    lost.add(entry.getKey());
                    packetsLost++;
                    if (deinterleaver == null && packets.containsKey(entry.getKey() + 1)) {
                        if (givenUp == null) {
                            givenUp = new ArrayList<>(2);
                        }
                        givenUp.add(entry.getKey());
                    }
                    continue;
                }
                var requestable = config.retransmissions()
                        && state.requests < config.maxRetransmissionRequests();
                if (requestable && (state.lastRequest == Long.MIN_VALUE || now - state.lastRequest >= interval)) {
                    state.lastRequest = now;
                    state.requests++;
                    if (retransmit == null) {
                        retransmit = new ArrayList<>();
                    }
                    retransmit.add((int) (entry.getKey() & 0xFFFF));
                    requestable = state.requests < config.maxRetransmissionRequests();
                }
                deadline = Math.min(deadline, state.since + budget + 1);
                if (requestable) {
                    deadline = Math.min(deadline, state.lastRequest + interval);
                } else if (state.requests >= config.maxRetransmissionRequests()) {
                    deadline = Math.min(deadline, state.lastRequest + rttNanos + 1);
                }
            }
            missingDeadline = deadline;
            deadlineBudget = budget;
            deadlineRtt = rttNanos;
        }
        if (lowestSettlesAt != Long.MIN_VALUE && now >= lowestSettlesAt) {
            lowestSettlesAt = Long.MIN_VALUE;
            if (packets.containsKey(lowestSequence)) {
                complete(lowestSequence, now);
            }
        }
        if (givenUp != null) {
            // The packet after a given-up number may start a frame, whose boundary is known only now
            for (var sequence : givenUp) {
                if (packets.containsKey(sequence + 1)) {
                    complete(sequence + 1, now);
                }
            }
        }
        if (deinterleaver != null) {
            feed(now);
            if (!deinterleaver.isEmpty() && now - lastFeedNanos > budget) {
                accept(deinterleaver.flush(), nextFeed - 1, lastFeedNanos, now);
            }
        }
        if (retransmit != null) {
            nackCount += retransmit.size();
            var sequenceNumbers = List.copyOf(retransmit);
            actions = new ArrayList<>(2);
            actions.add(() -> feedback.requestRetransmission(sequenceNumbers));
        }
        release(now);
        var expired = false;
        // Id of the newest pending frame that supersedes a frame of one layer, looked up at the first expiry of that
        // layer that would ask for a key frame: a frame of the layer older than it asks for no key frame, like the
        // frames release() drops behind a decodable candidate. While a request is already due the lookup is skipped,
        // and the frames that expire in one pass are mostly of one layer, so it rarely runs more than once per request
        var supersedingLayer = -1;
        var superseding = 0L;
        for (var iterator = pendingOrder.iterator(); iterator.hasNext(); ) {
            var frame = iterator.next();
            if (left(frame)) {
                iterator.remove();
            } else if (now - frame.completed() <= budget) {
                break;
            } else if (!decodable(frame) && !references.awaitable(frame.identity(), released, pending)) {
                // A frame whose references are all released or held is not dropped: an older frame that has not
                // waited its budget out may hold a reference back, such as the key frame that recovers from a loss,
                // completed before the frames of the loss whose start was known only once the gap was given up
                var id = frame.identity().id();
                pending.remove(id);
                iterator.remove();
                framesDropped++;
                if (!keyFrameNeeded) {
                    var layer = layer(frame);
                    if (layer != supersedingLayer) {
                        supersedingLayer = layer;
                        superseding = newestSuperseding(layer);
                    }
                    if (superseding == Long.MIN_VALUE || id > superseding) {
                        keyFrameNeeded = true;
                    }
                }
                expired = true;
            }
        }
        if (expired) {
            release(now);
        }
        if (keyFrameNeeded && (lastKeyFrameRequest == Long.MIN_VALUE
                || now - lastKeyFrameRequest >= config.keyFrameRequestInterval().toNanos())) {
            keyFrameNeeded = false;
            lastKeyFrameRequest = now;
            keyFrameRequests++;
            if (actions == null) {
                actions = new ArrayList<>(1);
            }
            actions.add(feedback::requestKeyFrame);
        }
        if (releasedKeyFrameSequence >= 0) {
            var sequence = releasedKeyFrameSequence;
            releasedKeyFrameSequence = -1;
            if (actions == null) {
                actions = new ArrayList<>(1);
            }
            actions.add(() -> feedback.keyFrameReceived(sequence));
        }
        if (actions == null) {
            return List.of();
        }
        for (var index = 0; index < actions.size(); index++) {
            feedbackQueue.addLast(actions.get(index));
        }
        return actions;
    }

    /// Releases the decodable frames that nothing older still holds back.
    ///
    /// The common case, the oldest pending frame decodable with no packet missing before it, is decided from the
    /// first keys of the two maps, so a steady stream releases its frames without a map view, an iterator or a boxed
    /// key; the missing packets' view is built only when a missing packet may hold the candidate back. The search
    /// for a decodable frame stops at the first frame neither decodable nor timed out, which holds every later one
    /// back, so the frames waiting for a reference are not all tested again on every packet.
    private void release(long now) {
        var budget = waitBudgetNanos();
        while (!pending.isEmpty()) {
            Pending candidate = null;
            var position = 0;
            for (; position < pending.size(); position++) {
                var frame = pending.valueAt(position);
                if (decodable(frame)) {
                    candidate = frame;
                    break;
                }
                if (now - frame.completed() <= budget) {
                    return;
                }
            }
            if (candidate == null) {
                return;
            }
            if (!missing.isEmpty() && missing.firstKey() < candidate.firstSequence()) {
                for (var state : missing.headMap(candidate.firstSequence(), false).values()) {
                    if (now - state.since <= budget) {
                        return;
                    }
                }
            }
            // The frames older than the candidate waited their budget out: dropped with it released. One of another
            // layer is superseded only by a newer frame of its own layer, or a key frame: otherwise its layer's chain
            // of references is broken and stays so until a key frame
            if (!keyFrameNeeded && !candidate.identity().keyFrame()) {
                var layer = layer(candidate);
                for (var older = 0; older < position; older++) {
                    var dropped = pending.valueAt(older);
                    var droppedLayer = layer(dropped);
                    if (droppedLayer != layer && newestSuperseding(droppedLayer) == Long.MIN_VALUE) {
                        keyFrameNeeded = true;
                        break;
                    }
                }
            }
            framesDropped += position;
            for (var older = 0; older <= position; older++) {
                pending.removeFirst();
            }
            emit(candidate, now);
        }
    }

    /// Hands a frame to the consumer and updates the counters, or drops it and asks for a key frame when its id or a
    /// reference is out of the range a frame's metadata takes.
    private void emit(Pending candidate, long now) {
        var identity = candidate.identity();
        var dependencies = references.references(identity).orElse(List.of());
        var frame = candidate.frame();
        try {
            frame = frame.withMetadata(frame.metadata().withDependencies(identity.id(), dependencies));
        } catch (IllegalArgumentException exception) {
            framesDropped++;
            keyFrameNeeded = true;
            return;
        }
        if (frame.captureTime().isEmpty()) {
            var capture = captureClock.captureTimeOf(frame.rtpTimestamp());
            if (capture.isPresent()) {
                frame = frame.withCaptureTime(capture.get());
            }
        }
        resolution(frame.metadata()).ifPresent(size -> lastResolution = size);
        var syncDelay = sync.syncDelayNanos();
        var readyAt = now + syncDelay;
        var unsyncedAt = now;
        var minimumDelay = Math.max(Math.min(captureClock.minimumDelayNanos(), config.maximumPlayoutDelay().toNanos()),
                jitterBufferTargetNanos);
        if (minimumDelay > 0) {
            readyAt = Math.max(readyAt, candidate.firstArrival() + minimumDelay);
            unsyncedAt = Math.max(unsyncedAt, candidate.firstArrival() + minimumDelay);
        }
        if (!ready.isEmpty()) {
            readyAt = Math.max(readyAt, ready.peekLast().readyAt());
            unsyncedAt = Math.max(unsyncedAt, ready.peekLast().readyAt() - ready.peekLast().syncDelay());
        }
        var networkDelay = Math.max(0, now - candidate.firstArrival());
        ready.add(new Ready(frame, readyAt, candidate.firstArrival(), Math.max(networkDelay + syncDelay, minimumDelay),
                networkDelay, Math.min(syncDelay, readyAt - unsyncedAt)));
        readyBytes += frame.size();
        trimReady(readyAt - now);
        released.add(identity.id());
        lastReleasedId = identity.id();
        lastReleasedTimestamp = frame.rtpTimestamp();
        lastReleasedSequence = candidate.firstSequence();
        restarted = false;
        floorSequence = Math.max(floorSequence, candidate.firstSequence());
        releasedEndSequence = Math.max(releasedEndSequence, candidate.lastSequence());
        packets.removeBelow(floorSequence);
        while (!missing.isEmpty() && missing.firstKey() < floorSequence) {
            missing.remove(missing.firstKey());
        }
        if (frame.keyFrame()) {
            keyFramesReleased++;
            releasedKeyFrameSequence = (int) (candidate.firstSequence() & 0xFFFF);
        }
    }

    /// Bounds the released frames waiting for their hand-out time: past [VideoAssemblerConfig#maxPackets()] frames,
    /// or past the larger of that many times [VideoAssemblerConfig#BYTES_PER_PACKET] bytes and the bytes the hold
    /// accumulates at [#HELD_BITS_PER_SECOND], the oldest are dropped down to half and a key frame is requested, since
    /// the frames left may reference them.
    ///
    /// A peer's `playout-delay` minimum holds every frame it sends for up to the maximum playout delay, so without the
    /// bound the frames held at once would grow with the rate the peer sends at, as they would for a consumer that
    /// takes frames slower than they are released. The newest frame is always kept.
    ///
    /// @param heldNanos how long the newest frame is held before its hand-out time, the longest hold of the frames
    ///                  waiting, since their hand-out times never decrease
    private void trimReady(long heldNanos) {
        var heldBytes = Math.min(heldNanos, AudioPlayoutConfig.MAX_JITTER_BUFFER_TARGET.toNanos())
                * HELD_BITS_PER_SECOND / 8_000_000_000L;
        var maxBytes = Math.max((long) config.maxPackets() * VideoAssemblerConfig.BYTES_PER_PACKET, heldBytes);
        if (ready.size() <= config.maxPackets() && readyBytes <= maxBytes) {
            return;
        }
        while (ready.size() > 1 && (ready.size() > config.maxPackets() / 2 || readyBytes > maxBytes / 2)) {
            readyBytes -= ready.pollFirst().frame().size();
            framesDropped++;
        }
        keyFrameNeeded = true;
    }

    /// {@return the id of the newest pending frame that supersedes the older frames of a layer, or
    /// `Long.MIN_VALUE` if none does}
    ///
    /// A decodable key frame supersedes every older frame, and any other decodable frame only those of its own
    /// spatial and temporal layer: in a layered stream a frame of another layer references nothing of the dropped
    /// frame's layer, so it stays decodable while that layer's chain of references is broken.
    ///
    /// @param layer the layer, as [#layer(Pending)] packs it
    private long newestSuperseding(int layer) {
        for (var newer = pending.size() - 1; newer >= 0; newer--) {
            var frame = pending.valueAt(newer);
            if ((frame.identity().keyFrame() || layer(frame) == layer) && decodable(frame)) {
                return pending.keyAt(newer);
            }
        }
        return Long.MIN_VALUE;
    }

    /// {@return the spatial layer of a frame in the high half and its temporal layer in the low half, `0` for a
    /// frame whose metadata carries no layer}
    private static int layer(Pending frame) {
        return switch (frame.frame().metadata()) {
            case Vp8FrameMetadata vp8 -> vp8.temporalId().orElse(0);
            case Vp9FrameMetadata vp9 -> vp9.spatialId().orElse(0) << 16 | vp9.temporalId().orElse(0);
            case Av1FrameMetadata av1 -> av1.spatialId() << 16 | av1.temporalId();
            case H265FrameMetadata h265 -> h265.temporalId();
            case GenericFrameMetadata generic -> generic.spatialId() << 16 | generic.temporalId();
            case CustomFrameMetadata custom -> custom.spatialId() << 16 | custom.temporalId();
            case H264FrameMetadata ignored -> 0;
            case AudioFrameMetadata ignored -> 0;
        };
    }

    /// {@return whether a frame's references were all released}
    private boolean decodable(Pending frame) {
        return references.resolved(frame.identity(), released);
    }

    /// {@return how long a frame or packet may wait: three round trips within the configured bounds, and no longer
    /// than the maximum playout delay the stream carries}
    private long waitBudgetNanos() {
        var budget = 3 * rttNanos;
        var result = Math.min(Math.max(budget, config.minimumWait().toNanos()), config.maximumWait().toNanos());
        if (captureClock.maximumDelayNanos() >= 0) {
            result = Math.min(result, captureClock.maximumDelayNanos());
        }
        return result;
    }

    /// {@return the picture size a video frame's metadata carries, if any}
    private static Optional<Resolution> resolution(FrameMetadata metadata) {
        return switch (metadata) {
            case Vp8FrameMetadata vp8 -> vp8.resolution();
            case Vp9FrameMetadata vp9 -> vp9.resolution();
            case H264FrameMetadata h264 -> h264.resolution();
            case H265FrameMetadata h265 -> h265.resolution();
            case Av1FrameMetadata av1 -> av1.resolution();
            case GenericFrameMetadata generic -> generic.resolution();
            case CustomFrameMetadata custom -> custom.resolution();
            case AudioFrameMetadata ignored -> Optional.empty();
        };
    }
}
