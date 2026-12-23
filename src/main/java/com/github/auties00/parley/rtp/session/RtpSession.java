package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketArrivalSink;
import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionController;
import com.github.auties00.parley.cc.CongestionControllerFactory;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.ScheduledTimer;
import com.github.auties00.parley.timeout.TaskScope;
import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.AbsSendTime;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.TransportSequenceNumber;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.CustomRtcp;
import com.github.auties00.parley.rtp.rtcp.ExtendedReport;
import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpCodecRegistry;
import com.github.auties00.parley.rtp.rtcp.RtcpFormatException;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.rtcp.UnknownRtcp;
import com.github.auties00.parley.transport.RtpTransport;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.InstantSource;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.SplittableRandom;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.function.UnaryOperator;
import java.util.random.RandomGenerator;

/// The RTP session of one BUNDLE group: every RTP and RTCP packet that crosses one [RtpTransport].
///
/// The session owns the send and receive streams of the group, routes incoming packets to receive streams
/// ([RtpDemuxer]), serves and generates feedback, and runs the RTCP timer: sender and receiver reports with full
/// reception statistics, source descriptions with the CNAME, extended reports for receive-only round-trip times,
/// and early or reduced-size feedback as the [RtcpConfig] allows.
///
/// {@snippet lang = java :
/// var session = RtpSession.builder(transport)
///         .cname("parley")
///         .extensions(bundleExtensions)
///         .rtcpListener(packet -> log(packet))
///         .build();
/// var audio = session.createSendStream(SendStreamConfig.builder("0", 0x1234, 111, 48_000)
///         .extensions(bundleExtensions)
///         .build());
/// audio.send(List.of(PacketizedPayload.of(opusFrame, false)), timestamp,
///         OutgoingPacketScheduler.Priority.AUDIO);
/// }
///
/// # Members and collisions
///
/// The session keeps one table of remote members (RFC 3550 section 6.2.1): every remote SSRC heard in RTP or RTCP,
/// with its CNAME and the receiver reference time it asked to be answered. SSRCs are the peer's to choose, so the
/// table is bounded (4,096 members, the least recently heard dropped first) and forgets a member silent for 30
/// seconds. A CNAME is recorded only for a member heard in RTP, bound to a receive stream or that sent a sender
/// report, and the first CNAME of a member wins: a later different one is a third-party SSRC
/// collision, counted and remembered for a while (RFC 3550 section 8.2).
///
/// A remote packet carrying one of the session's own SSRCs is a collision, or a loop of the session's own traffic
/// when it comes with the session's own CNAME. A loop is dropped and counted. A collision moves the local stream to
/// a new random SSRC: the old one is announced in a receiver report, a source description and a BYE, and the
/// configuration's SSRC change listener is told ([SsrcChange]). A stream changes SSRC at most once every 5 seconds,
/// the session at most [#MAX_COLLISION_CHANGES] times a minute and [#MAX_LIFETIME_COLLISION_CHANGES] times in all;
/// collisions beyond those limits are dropped and counted, so a peer cannot make the session renumber its streams at
/// line rate. The SSRC a collision made a stream leave is retired for good once its BYE is sent
/// ([RtpTransport#retireSendSource(long)]): the transport forgets the SRTP state it kept for sending on it, and the
/// session never picks it again nor accepts it for a new stream, so what each change leaves behind is one number.
///
/// Renumbering is the [CollisionPolicy#rfc3550()] policy, the default. Under [CollisionPolicy#fixedSsrcs()] a collision
/// never moves a local stream: the packet that carries the local SSRC is dropped and counted as an ignored collision,
/// for a session whose SSRCs the application derives, or that a relay reflects packets back to.
///
/// # Feedback sender SSRC
///
/// The session sends its NACK, PLI and FIR messages from the SSRC its reports come from (the first send stream's, or
/// [#localSsrc()] without one), unless [Builder#feedbackSenderSsrc(long)] names another: then those messages, and
/// only those, are sent from it, while sender and receiver reports, source descriptions, extended reports and BYEs keep
/// their SSRC. The session sends no RTP from the feedback sender SSRC, so a remote packet carrying it is never a
/// collision: participants that all send feedback from one agreed SSRC, as some relays and group setups require, see
/// each other's feedback as ordinary RTCP.
///
/// # Without signaling
///
/// The session needs no SDP. An application whose own signaling or protocol fixes the SSRCs, payload types and
/// extension ids binds receive streams by SSRC alone ([ReceiveStreamConfig#bySsrc(long, int, int)]), sends on SSRCs
/// it chose ([SendStreamConfig#bySsrc(long, int, int)]) under [CollisionPolicy#fixedSsrcs()] when they must never
/// change, frames the header extensions as its peers do ([com.github.auties00.parley.rtp.ExtensionLayout] on the
/// [com.github.auties00.parley.rtp.extension.HeaderExtensionMap]), and runs over any [RtpTransport], its own
/// included ([com.github.auties00.parley.transport.CustomRtpTransport]). Data without a media clock goes in a raw
/// stream ([#createRawStream(RawStreamConfig)]), and arrives, bypassing every receive stream, through
/// [#routeRaw(int, PacketReceiver)]. The RTCP follows the peers' rules as well: [Builder#rtcpCodecs(RtcpCodecRegistry)]
/// decodes the packets they define, [Builder#reportContributor(RtcpReportContributor)] adds the application's own to
/// each report, and the [RtcpIntervalPolicy] and [RtcpCompoundPolicy] of the [RtcpConfig] time and group the reports.
/// A codec Parley does not know is packetized and read back through a
/// [com.github.auties00.parley.payload.CustomPayloadFormat], and a [FrameTransform] changes the media bytes in place
/// on either side.
///
/// # Leaving
///
/// [#removeSendStream(RtpSendStream)] and [#close()] announce the leaving SSRCs (media, RTX and FlexFEC) in a compound
/// packet of a receiver report, the CNAME and BYE packets of at most 31 sources each. With more than 50 members the
/// BYE of a removed stream waits for the reconsideration timer of RFC 3550 section 6.3.7, so a large session does
/// not flood its members with simultaneous BYEs; closing the session sends every BYE at once, since its owner then closes the transport the timer would send them over.
/// A session that never sent an RTP or RTCP packet sends no BYE at all, as RFC 3550 section 6.3.7 requires.
///
/// # Congestion control
///
/// Outgoing packets go through an [OutgoingPacketScheduler] (by default sent immediately); the
/// [OutgoingPacketScheduler.PacketSink] it calls stamps the transport-wide sequence number and the absolute send time
/// at the moment of sending and reports every packet to the [TransportFeedbackObserver], which also receives every
/// transport-wide feedback, RFC 8888 feedback, REMB and reception report. Transport-wide feedback that names no
/// packet this session could have sent is dropped and counted before it reaches the observer. On the receive side
/// every packet's arrival is reported to the arrival observer, from which feedback is generated.
///
/// A [com.github.auties00.parley.cc.CongestionController] is both: given to
/// [Builder#congestionController(com.github.auties00.parley.cc.CongestionController)], or created by the session from a
/// [com.github.auties00.parley.cc.CongestionControllerFactory], it is the scheduler, through its pacer, and the
/// observer, whether it is the built-in estimator or a
/// [com.github.auties00.parley.cc.CustomCongestionController].
///
/// # Reconfiguration
///
/// A running call is retuned without rebuilding it, from any thread and while packets flow, as a deployment whose
/// server pushes new settings mid-call does: [#reconfigureRtcp(UnaryOperator)] changes the RTCP timing and grouping,
/// [RtpSendStream#reconfigure(UnaryOperator)] and [RtpReceiveStream#reconfigure(UnaryOperator)] the loss repair of
/// one stream. Each applies its change atomically, under the session's lock, so a report, a packet or a timer sees
/// either the old settings or the new ones, never a mix, and each documents which of its settings are fixed for
/// the life of what it configures (those the peers negotiated, or the stream's identity) and rejects a change to
/// them with nothing changed. A congestion controller that implements
/// [com.github.auties00.parley.cc.CongestionController#reconfigure(UnaryOperator)] is retuned the same way, through
/// [#congestionController()].
///
/// # Threading
///
/// Every method is thread-safe. Incoming packets are processed on the transport's reader threads; RTCP timing, NACK
/// retries, the reorder delay and delayed BYEs run on one timer thread from the builder's [ThreadFactory], or, given a
/// [scheduler][Builder#timerScheduler(Scheduler)] or a runtime that has one, as tasks on that scheduler. Listeners
/// are given to the builder, so none can miss an event; they are called on those threads, outside the session's
/// lock, and must not block. Outgoing packets are stamped in one order under a send lock and handed to the transport
/// after it is released, so threads sending on different streams overlap their protection and socket sends; a BYE
/// waits for the sends already past that lock.
///
/// # Lifecycle
///
/// The session installs itself as the transport's RTP and RTCP receiver when built. [#close()] sends a BYE for every
/// local SSRC, stops the timer thread once any delayed BYE has left, and detaches from the transport; the transport
/// itself stays open, its owner closes it.
///
/// @implNote This implementation cannot tell a loop or a third-party collision by the source transport address, as
/// RFC 3550 section 8.2 does: a BUNDLE transport delivers every packet from the one address ICE selected. It tells a
/// loop by the session's own CNAME instead, and keeps the first CNAME of a contested SSRC.
///
/// @see RtpSendStream
/// @see RtpReceiveStream
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc3611.html RFC 3611: RTP Control Protocol Extended Reports (RTCP XR)
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc5506.html RFC 5506: Support for Reduced-Size Real-Time Transport Control Protocol (RTCP): Opportunities and Consequences
/// @spec https://www.rfc-editor.org/rfc/rfc8843.html RFC 8843: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
public final class RtpSession implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(RtpSession.class);

    /// The factory of the timer thread of a session given no factory and no runtime.
    private static final ThreadFactory DEFAULT_THREAD_FACTORY = Thread.ofVirtual().name("parley-rtp-", 0).factory();

    /// The diagnostic context of the session, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("rtp");

    /// The registration of the counters a periodic JFR event reads.
    private final Diagnostics.Registration diagnostics;

    /// The largest compound RTCP packet the session builds; more feedback goes in further packets.
    static final int MAX_COMPOUND_BYTES = 1200;
    /// The length of a NACK of one `PID`/`BLP` pair: the header, the two SSRCs and the pair.
    private static final int SINGLE_PAIR_NACK_BYTES = 16;
    /// The sender reports remembered to compute round-trip times from the `LSR` echoed back.
    static final int REMEMBERED_REPORTS = 64;
    /// How long a remote SSRC counts as a session member after its last packet.
    static final long MEMBER_TIMEOUT_NANOS = 30_000_000_000L;
    /// How long after reporting an unsignaled SSRC the session reports it again.
    static final long UNSIGNALED_REPORT_INTERVAL_NANOS = 1_000_000_000L;
    /// The shortest time between two SSRC changes of one local stream.
    static final long COLLISION_HOLDOFF_NANOS = 5_000_000_000L;
    /// The most SSRC changes collisions cause in one minute across the session: a genuine collision of two random
    /// 32-bit SSRCs is so rare that more than a few a minute come from a peer forcing them.
    public static final int MAX_COLLISION_CHANGES = 4;
    /// The most SSRC changes collisions cause in the session's lifetime, which bounds the SSRCs it retires.
    public static final int MAX_LIFETIME_COLLISION_CHANGES = 256;
    /// The window [#MAX_COLLISION_CHANGES] counts in.
    static final long COLLISION_WINDOW_NANOS = 60_000_000_000L;
    /// How long a loop of the session's own traffic makes it treat RTP carrying a local SSRC as looped.
    static final long LOOP_MEMORY_NANOS = 30_000_000_000L;
    /// How long a third-party collision is remembered.
    static final long CONFLICT_TIMEOUT_NANOS = 30_000_000_000L;
    /// The third-party collisions remembered at most.
    static final int MAX_CONFLICTS = 64;
    /// The members above which a BYE waits for the reconsideration timer (RFC 3550 section 6.3.7).
    static final int BYE_RECONSIDERATION_MEMBERS = 50;
    /// The most sources one BYE packet names.
    static final int MAX_BYE_SOURCES = 31;
    /// The most receiver reference times one DLRR block answers.
    static final int MAX_DLRR_ENTRIES = 31;
    /// The transport-wide sequence numbers back from the last one sent that feedback may name: half the space.
    static final int FEEDBACK_WINDOW = 0x8000;

    /// What an outgoing packet is, for the statistics.
    enum PacketKind {
        MEDIA, RETRANSMISSION, FEC, PADDING
    }

    /// One packet ready for the scheduler, and the sink the scheduler hands it back to.
    ///
    /// The layout lets the sender stamp the send-time extensions without parsing the packet again; offsets count
    /// from the packet's first byte.
    ///
    /// @param scheduledNanos          when it was handed to the scheduler, so the pacer queue time is measured
    /// @param headerLength            the header length
    /// @param payloadLength           the payload length
    /// @param transportSequenceOffset the offset of the transport-wide sequence number value, or `-1`
    /// @param absSendTimeOffset       the offset of the abs-send-time value, or `-1`
    /// @param retained                whether the send stream's history keeps the packet itself for
    ///                                retransmission, so the transport gets a read-only view and protects a copy
    record Outgoing(ByteBuffer buffer, OutgoingPacketScheduler.Priority priority, long ssrc, PacketKind kind,
                    RtpSendStream stream, long scheduledNanos, int headerLength, int payloadLength,
                    int transportSequenceOffset, int absSendTimeOffset, boolean retained)
            implements OutgoingPacketScheduler.PacketSink {
        @Override
        public void send(ByteBuffer plainRtp) throws IOException {
            stream.session().sendNow(this, plainRtp);
        }
    }

    /// A BYE waiting for the reconsideration timer.
    private static final class PendingBye {
        final List<RtcpPacket> compound;
        final long startNanos;
        final int size;
        long dueNanos;
        int byeMembers = 1;

        PendingBye(List<RtcpPacket> compound, long startNanos, int size, long dueNanos) {
            this.compound = compound;
            this.startNanos = startNanos;
            this.size = size;
            this.dueNanos = dueNanos;
        }
    }

    private final SessionTransport transport;
    private final MonotonicClock clock;
    private final InstantSource wallClock;
    private final OutgoingPacketScheduler scheduler;
    private final TransportFeedbackObserver feedbackObserver;
    /// The congestion controller the session sends through, or `null` for none.
    private final CongestionController congestionController;
    /// Whether the session created [#congestionController] from a factory, and so closes it.
    private final boolean ownsCongestionController;
    /// The arrival observer as the receive path calls it, or `null` for none: the observer itself when it takes
    /// arrivals as primitives, else an adapter that builds the [PacketArrival] it takes.
    private final PacketArrivalSink arrivalSink;
    private final Consumer<? super UnsignaledStream> unsignaledStreamListener;
    private final Consumer<? super RtcpPacket> rtcpListener;
    private final Consumer<? super SsrcChange> ssrcChangedListener;
    /// The SSRC NACK, PLI and FIR messages are sent from, or `-1` to send them from [#feedbackSsrc()].
    private final long feedbackSenderSsrc;
    /// Whether a collision moves the local stream to a new SSRC, as [CollisionPolicy#rfc3550()] does.
    private final boolean renumberOnCollision;
    /// The RTCP settings in force, replaced whole by [#reconfigureRtcp(UnaryOperator)] under [#lock].
    private volatile RtcpConfig rtcpConfig;
    /// The decoders of the RTCP packets the session receives that Parley does not model.
    private final RtcpCodecRegistry rtcpCodecs;
    /// Whether each regular report leaves as one compound packet per local source
    /// ([RtcpCompoundPolicy.Grouping#SOURCE]); follows [#rtcpConfig].
    private volatile boolean compoundPerSource;
    /// Whether the feedback the session generates leaves standalone, one entry per packet; follows [#rtcpConfig].
    private volatile boolean standaloneFeedback;
    /// The contributors of every regular report, in the order the builder added them.
    private final RtcpReportContributor[] contributors;
    /// Whether the contributor at the same index of [#contributors] sends its packets standalone.
    private final boolean[] standaloneContributors;
    /// The regular reports built so far, which the contributors are told; guarded by [#lock].
    private long regularReportCount;
    private final String cname;
    /// The most bytes one feedback packet the session builds may take: whatever follows the empty receiver report
    /// and SDES CNAME that start a continuation piece of a split compound, so every piece fits in
    /// [#MAX_COMPOUND_BYTES].
    private final int maxFeedbackBytes;
    private volatile long localSsrc;
    private final RandomGenerator random;
    private final ReentrantLock lock = new ReentrantLock();
    /// Orders the send-time stamping of outgoing packets: the removed check, the transport-wide sequence number and
    /// the absolute send time are taken under it in one order, and the packet is counted in [#sendsInFlight] before
    /// it is released. The transport send itself runs after the unlock, so senders on different threads overlap
    /// their protection and socket sends; [#awaitSendsInFlight()] holds it while it waits for the count to drain.
    private final ReentrantLock sendLock = new ReentrantLock();
    /// The packets that passed the removed check under [#sendLock] and whose transport send has not returned.
    private final AtomicInteger sendsInFlight = new AtomicInteger();
    /// Orders the regular reports and the BYEs: held while a regular report built under [#lock] is checked against
    /// the SSRCs that left since and sent, and while a BYE is sent, so a report built before an SSRC left either
    /// leaves before its BYE or is dropped (RFC 3550 section 6.6).
    private final ReentrantLock byeLock = new ReentrantLock();
    /// The thread waiting in [#awaitSendsInFlight()] for [#sendsInFlight] to drain, or `null` for none.
    private volatile Thread drainWaiter;
    private final List<RtpSendStream> sendStreams = new ArrayList<>();
    /// Every SSRC the streams of [#sendStreams] send on, with its stream; rebuilt under the lock whenever a stream
    /// is added, replaced or removed or changes an SSRC, and read without it by the receive path, which looks every
    /// packet's SSRC up.
    private volatile LocalSsrcs localSsrcs = LocalSsrcs.NONE;
    /// The next sequence number of each SSRC (media, RTX or FlexFEC) a send stream stopped using, so a stream that
    /// sends on the SSRC again continues the sequence space the SRTP context of the SSRC tracks instead of rewinding
    /// into numbers it already protected. Kept for the session's lifetime, as the transport keeps the SRTP context of
    /// every SSRC it protected: forgetting one would let a stream recreated on its SSRC reuse AES-CM keystream.
    private final Map<Long, Integer> retiredSequences = new HashMap<>();
    private final List<RtpReceiveStream> receiveStreams = new ArrayList<>();
    private HeaderExtensionMap extensions;
    /// The framing received packets are parsed with, written with [#extensions] and read without the lock on every
    /// received packet.
    private volatile ExtensionLayout receiveLayout;
    /// The receiver of each payload type [#routeRaw(int, PacketReceiver)] routes, indexed by payload type, or `null`
    /// while none is routed; replaced whole under the lock and read without it on every received packet.
    private volatile PacketReceiver[] rawRoutes;
    /// The ids the arrival observer reads, written with [#extensions] and read without the lock on every received
    /// packet: the id of the observer's own extension ([PacketArrivalSink#extensionUri()]) in bits 16 to 23, the
    /// transport-wide sequence number's in bits 8 to 15 and the absolute send time's in bits 0 to 7, `0` for an
    /// extension not negotiated.
    private volatile int arrivalIds;
    /// The URI of the header extension the arrival observer reads besides the ones of [#arrivalIds], or `null`.
    private final URI arrivalExtension;
    private RtpDemuxer<RtpReceiveStream> demuxer;
    private final RtcpScheduler rtcpScheduler;
    /// Whether a compound packet led by a report has gone out: reduced-size RTCP waits for it (RFC 5506 section 4).
    private volatile boolean compoundSent;
    /// Whether an RTP or RTCP packet has gone out: a participant that never sent one sends no BYE (RFC 3550 section
    /// 6.3.7).
    private volatile boolean sentAny;
    private final Map<Long, Long> senderReportsSent = boundedMap();
    private final Map<Long, Long> referenceTimesSent = boundedMap();
    private final MemberTable members = new MemberTable(MEMBER_TIMEOUT_NANOS);
    private final List<RtcpPacket> pendingFeedback = new ArrayList<>();
    private final Map<Long, Long> unsignaledReported = boundedMap();
    private final Map<Long, Long> conflicts = new LinkedHashMap<>();
    private final Map<Long, Long> lastSsrcChange = new LinkedHashMap<>();
    /// When the collision-driven SSRC changes of the last [#COLLISION_WINDOW_NANOS] happened, oldest first; guarded
    /// by [#lock].
    private final ArrayDeque<Long> recentCollisionChanges = new ArrayDeque<>();
    /// The collision-driven SSRC changes made so far; guarded by [#lock].
    private int collisionChanges;
    /// The SSRCs collisions made the session leave, sorted: never picked or accepted again, as the transport refuses
    /// them; guarded by [#lock].
    private long[] retiredSsrcs = new long[0];
    private final ArrayDeque<PendingBye> pendingByes = new ArrayDeque<>();
    private int transportSequence;
    private boolean transportSequenceUsed;
    private volatile long rttNanos = -1;
    private volatile boolean closed;
    /// The timer thread, `null` when the timers run on a scheduler or are driven by hand.
    private final Thread timerThread;
    /// The session's tasks on the runtime's scheduler, `null` when the timers run on [#timerThread] or by hand.
    private final TaskScope timerScope;
    /// The timer on [#timerScope], `null` without one.
    private final ScheduledTimer scheduledTimer;
    /// When the timer next runs: the deadline the last tick returned, or [Long#MAX_VALUE] while a tick runs. A
    /// receive wakes the timer only for an earlier deadline; a stale value only causes an extra wake-up, since the
    /// timer's park returns at once after an unpark that came before it.
    private volatile long timerDeadline = Long.MAX_VALUE;
    /// The wake-ups [#wakeTimer()] made.
    private final java.util.concurrent.atomic.LongAdder timerWakeUps = new java.util.concurrent.atomic.LongAdder();
    /// The work of a received packet, kept between packets so receiving allocates none: a reader takes it and puts
    /// it back once its packet is delivered, and a reader that finds it taken (a second reader thread, or a receiver
    /// that sends a packet the transport hands back on the same thread) uses work of its own.
    private final AtomicReference<RtpReceiveStream.Work> spareWork =
            new AtomicReference<>(new RtpReceiveStream.Work());
    private long malformedRtp;
    private long malformedRtcp;
    private long unhandledRtp;
    private long loopedPackets;
    private long collisions;
    private long ignoredCollisions;
    private long thirdPartyCollisions;
    private long droppedFeedback;
    private long lastLoopNanos = Long.MIN_VALUE;

    private RtpSession(Builder builder) {
        this.transport = builder.transport;
        var runtime = builder.runtime;
        this.clock = builder.clock != null ? builder.clock : runtime != null ? runtime.clock() : MonotonicClock.system();
        this.wallClock = builder.wallClock != null ? builder.wallClock
                : runtime != null ? runtime.wallClock() : InstantSource.system();
        if ((builder.congestionController != null || builder.congestionFactory != null)
                && (builder.scheduler != OutgoingPacketScheduler.immediate() || builder.feedbackObserver != null)) {
            throw new IllegalStateException("a congestion controller is the session's scheduler and feedback "
                    + "observer, so neither can be set beside it");
        }
        this.arrivalSink = arrivalSinkOf(builder.arrivalObserver);
        this.arrivalExtension = arrivalSink == null ? null : arrivalSink.extensionUri();
        this.unsignaledStreamListener = builder.unsignaledStreamListener;
        this.rtcpListener = builder.rtcpListener;
        this.ssrcChangedListener = builder.ssrcChangedListener;
        this.feedbackSenderSsrc = builder.feedbackSenderSsrc;
        this.renumberOnCollision = builder.collisionPolicy instanceof CollisionPolicy.Rfc3550;
        this.rtcpConfig = builder.rtcp;
        this.rtcpCodecs = builder.rtcpCodecs;
        this.compoundPerSource = rtcpConfig.compoundPolicy().grouping() == RtcpCompoundPolicy.Grouping.SOURCE;
        this.standaloneFeedback = rtcpConfig.compoundPolicy().standaloneFeedback();
        this.contributors = builder.contributors.toArray(new RtcpReportContributor[0]);
        this.standaloneContributors = new boolean[contributors.length];
        for (var index = 0; index < contributors.length; index++) {
            standaloneContributors[index] =
                    contributors[index].placement() == RtcpReportContributor.Placement.STANDALONE;
        }
        this.random = builder.random;
        this.cname = builder.cname != null ? builder.cname : randomCname(random);
        this.maxFeedbackBytes = MAX_COMPOUND_BYTES - new ReceiverReport(0, List.of()).encodedLength()
                - SourceDescription.ofCname(0, cname).encodedLength();
        if (builder.localSsrc >= 0 && builder.localSsrc == feedbackSenderSsrc) {
            throw new IllegalArgumentException("the local SSRC cannot be the feedback sender SSRC");
        }
        var initialSsrc = builder.localSsrc;
        while (initialSsrc < 0 || initialSsrc == feedbackSenderSsrc) {
            initialSsrc = random.nextLong(1, 1L << 32);
        }
        this.localSsrc = initialSsrc;
        var controller = builder.congestionController;
        if (builder.congestionFactory != null) {
            var config = builder.congestionConfig;
            if (config.clock() == MonotonicClock.system()) {
                config = config.withClock(clock);
            }
            if (runtime != null) {
                config = config.withRuntime(runtime);
            }
            if (builder.timerScheduler != null && config.scheduler().isEmpty()) {
                config = config.withScheduler(builder.timerScheduler);
            }
            controller = Objects.requireNonNull(builder.congestionFactory.create(config),
                    "the congestion controller factory returned null");
        }
        this.congestionController = controller;
        this.ownsCongestionController = builder.congestionFactory != null;
        this.scheduler = controller != null ? controller.pacer() : builder.scheduler;
        this.feedbackObserver = controller != null ? controller : builder.feedbackObserver;
        this.extensions = builder.extensions;
        this.receiveLayout = extensions.layout();
        this.arrivalIds = arrivalIdsOf(extensions);
        this.demuxer = RtpDemuxer.create(extensions, List.of());
        this.rtcpScheduler = new RtcpScheduler(rtcpConfig, random, clock.nanos(), 100);
        // Created before the session hooks into the transport, so a refused thread leaves the transport untouched
        var timerThreads = builder.threadFactory != null
                ? ParleyRuntime.roleThreads(builder.threadFactory, ParleyThreadRole.TIMER)
                : runtime != null ? runtime.threads(ParleyThreadRole.TIMER) : DEFAULT_THREAD_FACTORY;
        var timerScheduler = builder.timerScheduler != null ? builder.timerScheduler
                : runtime != null ? runtime.scheduler().orElse(null) : null;
        if (builder.manualTimers || timerScheduler == null) {
            this.timerScope = null;
            this.scheduledTimer = null;
        } else {
            this.timerScope = logContext.call(() -> new TaskScope(timerScheduler));
            this.scheduledTimer = new ScheduledTimer(timerScope, clock, this::runScheduledTick);
        }
        try {
            this.timerThread = builder.manualTimers || scheduledTimer != null ? null
                    : ContextThreads.newThread(logContext, timerThreads, this::runTimers);
        } catch (RuntimeException exception) {
            if (ownsCongestionController) {
                congestionController.close();
            }
            throw exception;
        }
        transport.setRtpReceiver(this::onRtp);
        transport.setRtcpReceiver(this::onRtcp);
        scheduler.setPaddingSource(this::sendPadding);
        if (timerThread != null) {
            timerThread.start();
        } else if (scheduledTimer != null) {
            scheduledTimer.wake();
        }
        this.diagnostics = Diagnostics.rtcpFeedback(this, logContext, RtpSession::feedbackCounters);
    }

    /// {@return the RTCP feedback counters of every stream, for the `parley.RtcpFeedback` event}
    private static List<Diagnostics.StreamFeedback> feedbackCounters(RtpSession session) {
        var result = new ArrayList<Diagnostics.StreamFeedback>();
        for (var stream : session.sendStreams()) {
            var statistics = stream.statistics();
            result.add(new Diagnostics.StreamFeedback(statistics.ssrc(), stream.config().mid(), true,
                    statistics.nackCount(), statistics.pliCount(), statistics.firCount()));
        }
        for (var stream : session.receiveStreams()) {
            var statistics = stream.statistics();
            if (statistics.ssrc().isEmpty()) {
                continue;
            }
            result.add(new Diagnostics.StreamFeedback(statistics.ssrc().getAsLong(), statistics.mid().orElse(null),
                    false, statistics.nackCount(), statistics.pliCount(), statistics.firCount()));
        }
        return result;
    }

    private static <K, V> Map<K, V> boundedMap() {
        return new LinkedHashMap<>(16, 0.75f, false) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
                return size() > REMEMBERED_REPORTS * 16;
            }
        };
    }

    private static String randomCname(RandomGenerator random) {
        var bytes = new byte[12];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /// {@return a builder for a session over a transport}
    ///
    /// @param transport the RTP transport of the BUNDLE group, SRTP or plain; the session installs itself as its RTP
    ///                  and RTCP receiver
    public static Builder builder(RtpTransport transport) {
        return new Builder(SessionTransport.of(Objects.requireNonNull(transport, "transport cannot be null")));
    }

    /// {@return a builder over the transport seam, for tests}
    static Builder builder(SessionTransport transport) {
        return new Builder(transport);
    }

    /// {@return the canonical name the session reports in its source descriptions}
    public String cname() {
        return cname;
    }

    /// {@return the SSRC the session reports and sends feedback as while it has no send stream}
    public long localSsrc() {
        return localSsrc;
    }

    /// {@return the SSRC NACK, PLI and FIR messages are sent from, or an empty optional when they are sent from the
    /// SSRC of the reports}
    ///
    /// @see Builder#feedbackSenderSsrc(long)
    public OptionalLong feedbackSenderSsrc() {
        return feedbackSenderSsrc < 0 ? OptionalLong.empty() : OptionalLong.of(feedbackSenderSsrc);
    }

    /// {@return the policy the session resolves collisions with}
    public CollisionPolicy collisionPolicy() {
        return renumberOnCollision ? CollisionPolicy.rfc3550() : CollisionPolicy.fixedSsrcs();
    }

    /// {@return the wall clock the NTP timestamps of the session's sender reports are read from}
    ///
    /// RFC 8888 takes the report timestamp of congestion control feedback from this clock too.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
    public InstantSource wallClock() {
        return wallClock;
    }

    /// Creates a send stream.
    ///
    /// @param config the stream's parameters
    /// @return the stream, ready to send
    /// @throws IllegalArgumentException if one of its SSRCs is already used by a local stream
    /// @throws IllegalStateException    if the session is closed
    public RtpSendStream createSendStream(SendStreamConfig config) {
        Objects.requireNonNull(config, "config cannot be null");
        lock.lock();
        try {
            checkOpen();
            // every SSRC starts below 2^15, away from the wrap: a receiver sets a new SRTP stream's rollover counter
            // to 0 at the first packet it sees (RFC 3711 section 3.3.1), so one that started near 65535 and lost its
            // packets before the wrap would fail authentication for good
            var stream = new RtpSendStream(this, config, random.nextInt(1 << 15), random.nextInt(1 << 15),
                    random.nextInt(1 << 15), random.nextLong(1L << 32));
            checkSsrcs(stream, null);
            resumeSequences(stream);
            sendStreams.add(stream);
            indexLocalSsrcs();
            return stream;
        } finally {
            lock.unlock();
        }
    }

    /// Creates a send stream that continues a stream of the same source from another session, which closed: the new
    /// stream takes over its sequence numbers, sender report clock and statistics, so a source that moves to a new
    /// session, as a transport whose DTLS association restarted builds one, reports counters that keep growing. The
    /// peer is told the stream's identifiers again, as for any new stream, since the new session may reach a new
    /// association.
    ///
    /// @param config      the stream's parameters, with the media SSRC of `predecessor`
    /// @param predecessor the stream to continue, of another session
    /// @return the stream, ready to send
    /// @throws IllegalArgumentException if `predecessor` is a stream of this session or has another media SSRC, or
    ///                                  one of the SSRCs of `config` is already used by a local stream
    /// @throws IllegalStateException    if the session is closed
    public RtpSendStream createSendStream(SendStreamConfig config, RtpSendStream predecessor) {
        Objects.requireNonNull(config, "config cannot be null");
        Objects.requireNonNull(predecessor, "predecessor cannot be null");
        if (predecessor.config().ssrc() != config.ssrc()) {
            throw new IllegalArgumentException("a continuation keeps the media SSRC " + predecessor.config().ssrc());
        }
        lock.lock();
        try {
            checkOpen();
            if (sendStreams.contains(predecessor)) {
                throw new IllegalArgumentException("the predecessor is a send stream of this session");
            }
            var stream = new RtpSendStream(this, config, 0, 0, 0, 0);
            checkSsrcs(stream, null);
            stream.continueFrom(predecessor);
            resumeSequences(stream);
            stream.resetAcknowledgement();
            sendStreams.add(stream);
            indexLocalSsrcs();
            return stream;
        } finally {
            lock.unlock();
        }
    }

    /// Replaces a send stream with one of a new configuration for the same source, as a renegotiation that changes
    /// its codecs, feedback, repair formats or header extensions needs: the new stream continues the old one's
    /// sequence numbers, sender report clock and statistics, and, when both negotiate NACK, its retransmission
    /// history, and no RTCP BYE is sent, so the peer sees one stream.
    /// What the old stream is asked to send from now on, and the packets its pacer still holds, go out on the new
    /// stream, so a sender still holding the old stream while it switches to the new one loses no frame; a frame of
    /// a payload type the new stream does not send is dropped.
    ///
    /// @param previous a send stream of this session
    /// @param config   the new parameters, with the same media SSRC
    /// @return the new stream, ready to send
    /// @throws IllegalArgumentException if `previous` is not a stream of this session, `config` has another media
    ///                                  SSRC, or one of its other SSRCs is used by another local stream
    /// @throws IllegalStateException    if the session is closed
    public RtpSendStream replaceSendStream(RtpSendStream previous, SendStreamConfig config) {
        Objects.requireNonNull(previous, "previous cannot be null");
        Objects.requireNonNull(config, "config cannot be null");
        lock.lock();
        try {
            checkOpen();
            var index = sendStreams.indexOf(previous);
            if (index < 0) {
                throw new IllegalArgumentException("not a send stream of this session: " + previous);
            }
            if (previous.config().ssrc() != config.ssrc()) {
                throw new IllegalArgumentException("a replacement keeps the media SSRC " + previous.config().ssrc());
            }
            var stream = new RtpSendStream(this, config, 0, 0, 0, 0);
            checkSsrcs(stream, previous);
            retireSequences(previous);
            stream.continueFrom(previous);
            resumeSequences(stream);
            stream.continueHistoryFrom(previous);
            previous.markReplaced(stream);
            sendStreams.set(index, stream);
            indexLocalSsrcs();
            return stream;
        } finally {
            lock.unlock();
        }
    }

    /// Fails when another local stream than `except` uses one of the SSRCs of `stream`; the caller holds the lock.
    private void checkSsrcs(RtpSendStream stream, RtpSendStream except) {
        for (var ssrc : stream.ssrcs()) {
            if (isRetired(ssrc)) {
                throw new IllegalArgumentException("SSRC " + ssrc + " was left after a collision and is retired");
            }
            if (ssrc == feedbackSenderSsrc) {
                throw new IllegalArgumentException("SSRC " + ssrc + " is the feedback sender SSRC, which sends no RTP");
            }
        }
        for (var ssrc : stream.ssrcs()) {
            var existing = sendStreamOf(ssrc);
            if (existing != null && existing != except) {
                throw new IllegalArgumentException("SSRC already used by " + existing);
            }
        }
    }

    /// Rebuilds [#localSsrcs] from the send streams. Called under the lock after every change of their SSRCs.
    private void indexLocalSsrcs() {
        localSsrcs = LocalSsrcs.of(sendStreams);
    }

    /// The SSRCs of the send streams, sorted, with the stream sending on each, so finding a packet's stream is a
    /// binary search over primitives that allocates nothing.
    ///
    /// @param ssrcs   every SSRC a send stream uses, media, RTX and FlexFEC, ascending
    /// @param streams the stream of each SSRC of `ssrcs`
    private record LocalSsrcs(long[] ssrcs, RtpSendStream[] streams) {
        /// The SSRCs of a session without send streams.
        static final LocalSsrcs NONE = new LocalSsrcs(new long[0], new RtpSendStream[0]);

        /// {@return the SSRCs of `streams`}
        static LocalSsrcs of(List<RtpSendStream> streams) {
            var ssrcs = new long[streams.size() * 3];
            var count = 0;
            for (var stream : streams) {
                for (var ssrc : stream.sequenceSsrcs()) {
                    if (ssrc >= 0) {
                        ssrcs[count++] = ssrc;
                    }
                }
            }
            ssrcs = Arrays.copyOf(ssrcs, count);
            Arrays.sort(ssrcs);
            var owners = new RtpSendStream[count];
            for (var stream : streams) {
                for (var ssrc : stream.sequenceSsrcs()) {
                    if (ssrc >= 0) {
                        owners[Arrays.binarySearch(ssrcs, ssrc)] = stream;
                    }
                }
            }
            return new LocalSsrcs(ssrcs, owners);
        }

        /// {@return the stream that sends on `ssrc`, or `null`}
        RtpSendStream streamOf(long ssrc) {
            if (ssrcs.length == 0) {
                return null;
            }
            var index = Arrays.binarySearch(ssrcs, ssrc);
            return index < 0 ? null : streams[index];
        }
    }

    /// Creates a receive stream and routes to it what its configuration signals, discarding what it receives until
    /// its receivers are set.
    ///
    /// @apiNote A packet that arrives before [RtpReceiveStream#setPacketReceiver(Consumer)] runs is counted as
    ///          received and lost; [#createReceiveStream(ReceiveStreamConfig, Consumer, IntConsumer)] installs the
    ///          receivers before the first packet is routed.
    ///
    /// @param config the stream's parameters
    /// @return the stream, receiving from now on
    /// @throws IllegalStateException if the session is closed
    public RtpReceiveStream createReceiveStream(ReceiveStreamConfig config) {
        return createReceiveStream(config, packet -> {
        }, sequence -> {
        });
    }

    /// Creates a receive stream with its receivers and routes to it what its configuration signals; the receivers
    /// take every packet the stream receives, the first included.
    ///
    /// @param config              the stream's parameters
    /// @param packetReceiver      the receiver of the stream's media packets, as
    ///                            [RtpReceiveStream#setPacketReceiver(Consumer)] sets it
    /// @param emptyPacketReceiver the receiver of the sequence numbers of the packets that carry no media, as
    ///                            [RtpReceiveStream#setEmptyPacketReceiver(IntConsumer)] sets it
    /// @return the stream, receiving from now on
    /// @throws IllegalStateException if the session is closed
    public RtpReceiveStream createReceiveStream(ReceiveStreamConfig config, Consumer<? super RtpPacket> packetReceiver,
                                                IntConsumer emptyPacketReceiver) {
        Objects.requireNonNull(config, "config cannot be null");
        Objects.requireNonNull(packetReceiver, "packetReceiver cannot be null");
        Objects.requireNonNull(emptyPacketReceiver, "emptyPacketReceiver cannot be null");
        lock.lock();
        try {
            checkOpen();
            var stream = new RtpReceiveStream(this, config);
            stream.setPacketReceiver(packetReceiver);
            stream.setEmptyPacketReceiver(emptyPacketReceiver);
            receiveStreams.add(stream);
            var routes = new ArrayList<>(demuxer.routes());
            routes.add(stream.route());
            demuxer = demuxer.withRoutes(extensions, routes);
            return stream;
        } finally {
            lock.unlock();
        }
    }

    /// Replaces a receive stream with one of a new configuration for the same source, which keeps delivering to the
    /// receivers of the stream it replaces, as a renegotiation that changes its codecs, feedback, repair formats or
    /// header extensions needs: the new stream continues the old one's sequence, loss, jitter and sender report
    /// state and its statistics, takes over the packets it holds for reordering and the SSRCs the session learned
    /// for it, and is routed in its place, so the source keeps one RTP stream and one set of counters. The old
    /// stream receives nothing more.
    ///
    /// @param previous a receive stream of this session
    /// @param config   the new parameters; a signaled media SSRC, if any, must be the one `previous` follows
    /// @return the new stream, receiving from now on
    /// @throws IllegalArgumentException if `previous` is not a receive stream of this session, or `config` signals
    ///                                  another media SSRC than the one it follows
    /// @throws IllegalStateException    if the session is closed
    /// @see #replaceReceiveStream(RtpReceiveStream, ReceiveStreamConfig, Consumer, IntConsumer)
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    public RtpReceiveStream replaceReceiveStream(RtpReceiveStream previous, ReceiveStreamConfig config) {
        Objects.requireNonNull(previous, "previous cannot be null");
        return replaceReceiveStream(previous, config, previous.packetReceiver(), previous.emptyPacketReceiver());
    }

    /// Replaces a receive stream with one of a new configuration for the same source and new receivers, as
    /// [#replaceReceiveStream(RtpReceiveStream, ReceiveStreamConfig)] does, except that what the new stream
    /// delivers, the held packets it takes over and the first packet routed to it included, goes to
    /// `packetReceiver` and `emptyPacketReceiver`.
    ///
    /// @param previous            a receive stream of this session
    /// @param config              the new parameters; a signaled media SSRC, if any, must be the one `previous`
    ///                            follows
    /// @param packetReceiver      the receiver of the new stream's media packets, as
    ///                            [RtpReceiveStream#setPacketReceiver(Consumer)] sets it
    /// @param emptyPacketReceiver the receiver of the sequence numbers of its packets that carry no media, as
    ///                            [RtpReceiveStream#setEmptyPacketReceiver(IntConsumer)] sets it
    /// @return the new stream, receiving from now on
    /// @throws IllegalArgumentException if `previous` is not a receive stream of this session, or `config` signals
    ///                                  another media SSRC than the one it follows
    /// @throws IllegalStateException    if the session is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    public RtpReceiveStream replaceReceiveStream(RtpReceiveStream previous, ReceiveStreamConfig config,
                                                 Consumer<? super RtpPacket> packetReceiver,
                                                 IntConsumer emptyPacketReceiver) {
        Objects.requireNonNull(previous, "previous cannot be null");
        Objects.requireNonNull(config, "config cannot be null");
        Objects.requireNonNull(packetReceiver, "packetReceiver cannot be null");
        Objects.requireNonNull(emptyPacketReceiver, "emptyPacketReceiver cannot be null");
        lock.lock();
        try {
            checkOpen();
            var index = receiveStreams.indexOf(previous);
            if (index < 0) {
                throw new IllegalArgumentException("not a receive stream of this session: " + previous);
            }
            var followed = previous.mediaSsrc();
            if (followed.isPresent() && config.ssrc().isPresent()
                    && followed.getAsLong() != config.ssrc().getAsLong()) {
                throw new IllegalArgumentException("a replacement keeps the media SSRC " + followed.getAsLong());
            }
            var stream = new RtpReceiveStream(this, config);
            stream.setPacketReceiver(packetReceiver);
            stream.setEmptyPacketReceiver(emptyPacketReceiver);
            stream.continueFrom(previous);
            receiveStreams.set(index, stream);
            var routes = new ArrayList<RtpDemuxer.Route<RtpReceiveStream>>();
            for (var route : demuxer.routes()) {
                routes.add(route.target() == previous ? stream.route() : route);
            }
            demuxer = demuxer.withRoutes(extensions, routes, previous, stream);
            return stream;
        } finally {
            lock.unlock();
        }
    }

    /// Creates a receive stream with its receivers that continues a stream of the same source from another session,
    /// which no longer routes it, as when the source's section moves to another transport: the new stream takes over
    /// the old one's sequence, loss, jitter and sender report state, its statistics and the packets it holds for
    /// reordering, as [#replaceReceiveStream(RtpReceiveStream, ReceiveStreamConfig, Consumer, IntConsumer)] does
    /// within one session, so the source keeps one RTP stream and one set of counters. The SSRC bindings the other
    /// session learned stay there; this session learns them again from what its routes match.
    ///
    /// @param config              the stream's parameters; a signaled media SSRC, if any, must be the one
    ///                            `predecessor` follows
    /// @param predecessor         the stream to continue, of another session that closed or removed it
    /// @param packetReceiver      the receiver of the stream's media packets, as
    ///                            [RtpReceiveStream#setPacketReceiver(Consumer)] sets it
    /// @param emptyPacketReceiver the receiver of the sequence numbers of the packets that carry no media, as
    ///                            [RtpReceiveStream#setEmptyPacketReceiver(IntConsumer)] sets it
    /// @return the stream, receiving from now on
    /// @throws IllegalArgumentException if `predecessor` is a stream of this session or still routed by its open
    ///                                  session, or `config` signals another media SSRC than the one it follows
    /// @throws IllegalStateException    if the session is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    public RtpReceiveStream createReceiveStream(ReceiveStreamConfig config, RtpReceiveStream predecessor,
                                                Consumer<? super RtpPacket> packetReceiver,
                                                IntConsumer emptyPacketReceiver) {
        Objects.requireNonNull(config, "config cannot be null");
        Objects.requireNonNull(predecessor, "predecessor cannot be null");
        Objects.requireNonNull(packetReceiver, "packetReceiver cannot be null");
        Objects.requireNonNull(emptyPacketReceiver, "emptyPacketReceiver cannot be null");
        var origin = predecessor.session();
        if (origin == this) {
            throw new IllegalArgumentException("the predecessor is a receive stream of this session");
        }
        var stream = new RtpReceiveStream(this, config);
        stream.setPacketReceiver(packetReceiver);
        stream.setEmptyPacketReceiver(emptyPacketReceiver);
        // The predecessor's state is guarded by its own session's lock; the new stream is not routed until it is
        // published under this session's lock, so the two locks are never held together
        origin.lock.lock();
        try {
            if (!origin.closed && origin.receiveStreams.contains(predecessor)) {
                throw new IllegalArgumentException("the predecessor is still routed by its session");
            }
            var followed = predecessor.mediaSsrc();
            if (followed.isPresent() && config.ssrc().isPresent()
                    && followed.getAsLong() != config.ssrc().getAsLong()) {
                throw new IllegalArgumentException("a continuation keeps the media SSRC " + followed.getAsLong());
            }
            stream.continueFrom(predecessor);
        } finally {
            origin.lock.unlock();
        }
        lock.lock();
        try {
            checkOpen();
            receiveStreams.add(stream);
            var routes = new ArrayList<>(demuxer.routes());
            routes.add(stream.route());
            demuxer = demuxer.withRoutes(extensions, routes);
            return stream;
        } finally {
            lock.unlock();
        }
    }

    /// Removes a send stream; it sends nothing more and its SSRCs (media, RTX and FlexFEC) are announced in a
    /// compound packet of a receiver report, the CNAME and a BYE, delayed by the reconsideration timer in a session
    /// of more than 50 members.
    ///
    /// The stream is marked removed under the session's lock, so a send racing the removal on another thread is
    /// dropped rather than sent after the BYE.
    ///
    /// @param stream a stream of this session
    /// @throws IOException if sending the BYE fails
    public void removeSendStream(RtpSendStream stream) throws IOException {
        Objects.requireNonNull(stream, "stream cannot be null");
        List<RtcpPacket> bye;
        lock.lock();
        try {
            if (!sendStreams.remove(stream) || closed) {
                return;
            }
            indexLocalSsrcs();
            stream.markRemoved();
            retireSequences(stream);
            bye = leaving(stream.ssrcs(), feedbackSsrc());
            if (delayBye(bye)) {
                return;
            }
        } finally {
            lock.unlock();
        }
        awaitSendsInFlight();
        sendBye(bye);
    }

    /// Waits until a packet the sender is sending has left, so a BYE sent next follows every packet of the streams
    /// marked removed before: a later send sees the mark and drops its packet.
    ///
    /// Holding [#sendLock] keeps every later send from passing the removed check until the wait ends, so the count
    /// only falls and the wait lasts at most one transport send per sending thread.
    private void awaitSendsInFlight() {
        sendLock.lock();
        var interrupted = false;
        try {
            if (sendsInFlight.get() == 0) {
                return;
            }
            drainWaiter = Thread.currentThread();
            while (sendsInFlight.get() != 0) {
                LockSupport.park(this);
                if (Thread.interrupted()) {
                    interrupted = true;
                }
            }
        } finally {
            drainWaiter = null;
            sendLock.unlock();
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /// Counts a send out of [#sendsInFlight] and wakes the drain waiter when it was the last one.
    private void sendLeft() {
        if (sendsInFlight.decrementAndGet() == 0) {
            var waiter = drainWaiter;
            if (waiter != null) {
                LockSupport.unpark(waiter);
            }
        }
    }

    /// Removes a receive stream and every route to it.
    ///
    /// @param stream a stream of this session
    public void removeReceiveStream(RtpReceiveStream stream) {
        Objects.requireNonNull(stream, "stream cannot be null");
        lock.lock();
        try {
            if (receiveStreams.remove(stream)) {
                var routes = new ArrayList<RtpDemuxer.Route<RtpReceiveStream>>();
                for (var route : demuxer.routes()) {
                    if (route.target() != stream) {
                        routes.add(route);
                    }
                }
                demuxer = demuxer.withRoutes(extensions, routes);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Replaces the routing of incoming RTP, after a renegotiation changed MIDs, RIDs, SSRCs, payload types or
    /// extension ids. SSRC bindings learned from packets are kept for streams that are still routed.
    ///
    /// @param table the new routing; every route must lead to a receive stream of this session
    /// @throws IllegalArgumentException if a route leads to a stream of another session
    public void updateRoutes(RtpRoutingTable table) {
        Objects.requireNonNull(table, "table cannot be null");
        lock.lock();
        try {
            for (var route : table.routes()) {
                if (!receiveStreams.contains(route.target())) {
                    throw new IllegalArgumentException("route to a stream of another session: " + route.target());
                }
            }
            extensions = table.extensions();
            var layout = extensions.layout();
            if (!layout.equals(receiveLayout)) {
                receiveLayout = layout;
                for (var stream : receiveStreams) {
                    stream.onLayoutChanged();
                }
            }
            arrivalIds = arrivalIdsOf(extensions);
            demuxer = demuxer.withRoutes(extensions, table.routes());
        } finally {
            lock.unlock();
        }
    }

    /// {@return the RTCP settings in force, which [#reconfigureRtcp(UnaryOperator)] changes}
    public RtcpConfig rtcpConfig() {
        return rtcpConfig;
    }

    /// Changes the RTCP settings of the running session: applies `update` to the settings in force and installs the
    /// result at once, as one change.
    ///
    /// The extended reports, the minimum interval, the `trr-int`, the session bandwidth, the [RtcpIntervalPolicy]
    /// and the [RtcpCompoundPolicy] may change; whether the profile is AVPF and whether reduced-size RTCP was
    /// negotiated are fixed, since the peer agreed to them. The next regular report is rescheduled at once from the
    /// previous one under the new interval (immediately when that time has passed), and the timer wakes for it;
    /// feedback waiting for a report and the size average carry over. Calls from several threads are applied one
    /// after the other, each to the settings the previous one installed.
    ///
    /// @param update computes the new settings from the ones in force; called once, holding the session's lock, so
    ///               it must be quick and must not call back into the session
    /// @return the settings installed
    /// @throws IllegalArgumentException if the new settings change whether the profile is AVPF or reduced-size RTCP
    ///                                  was negotiated; nothing changes then
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.3 RFC 3550 section 6.3: RTCP Transmission Interval
    public RtcpConfig reconfigureRtcp(UnaryOperator<RtcpConfig> update) {
        Objects.requireNonNull(update, "update cannot be null");
        RtcpConfig next;
        lock.lock();
        try {
            var current = rtcpConfig;
            next = Objects.requireNonNull(update.apply(current), "update returned null");
            if (next.avpf() != current.avpf()) {
                throw new IllegalArgumentException("whether the profile is AVPF is negotiated and fixed");
            }
            if (next.reducedSize() != current.reducedSize()) {
                throw new IllegalArgumentException("whether reduced-size RTCP is used is negotiated and fixed");
            }
            rtcpConfig = next;
            compoundPerSource = next.compoundPolicy().grouping() == RtcpCompoundPolicy.Grouping.SOURCE;
            standaloneFeedback = next.compoundPolicy().standaloneFeedback();
            var now = clock.nanos();
            rtcpScheduler.reconfigure(next, now, members(now), senders(now), weSent(now));
        } finally {
            lock.unlock();
        }
        wakeTimer();
        return next;
    }

    /// Sends RTCP packets now, such as feedback generated outside the session.
    ///
    /// Packets that start with a sender or receiver report, any packets when reduced-size RTCP was negotiated and a
    /// compound packet has already gone out, and any packets under an [RtcpCompoundPolicy] with standalone feedback,
    /// are sent as given; otherwise the session prepends a receiver report and its source description so the compound
    /// packet is valid.
    ///
    /// @param packets the packets, at least one
    /// @throws IOException              if the transport fails
    /// @throws IllegalArgumentException if `packets` is empty
    /// @throws IllegalStateException    if the session is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc5506.html RFC 5506: Support for Reduced-Size Real-Time Transport Control Protocol (RTCP): Opportunities and Consequences
    public void sendRtcp(RtcpPacket... packets) throws IOException {
        Objects.requireNonNull(packets, "packets cannot be null");
        if (packets.length == 0) {
            throw new IllegalArgumentException("packets cannot be empty");
        }
        var list = List.of(packets);
        List<RtcpPacket> compound;
        lock.lock();
        try {
            checkOpen();
            var first = list.getFirst();
            if ((rtcpConfig.reducedSize() && compoundSent) || standaloneFeedback || first instanceof SenderReport
                    || first instanceof ReceiverReport) {
                compound = list;
            } else {
                compound = new ArrayList<>(list.size() + 2);
                compound.add(new ReceiverReport(feedbackSsrc(), List.of()));
                compound.add(SourceDescription.ofCname(feedbackSsrc(), cname));
                compound.addAll(list);
            }
        } finally {
            lock.unlock();
        }
        sendCompound(compound);
    }

    /// {@return the send streams, without the streams that carry raw streams}
    public List<RtpSendStream> sendStreams() {
        lock.lock();
        try {
            var result = new ArrayList<RtpSendStream>(sendStreams.size());
            for (var stream : sendStreams) {
                if (!stream.isClockless()) {
                    result.add(stream);
                }
            }
            return List.copyOf(result);
        } finally {
            lock.unlock();
        }
    }

    /// Creates a raw send stream: packets of any payload type on the configuration's SSRC, all with its timestamp,
    /// sent through the session's scheduler and transport like media, but with no clock (see [RawStreamConfig]).
    ///
    /// @param config the stream's parameters
    /// @return the stream, ready to send
    /// @throws IllegalArgumentException if its SSRC is already used by a local stream, retired, or the feedback
    ///                                  sender SSRC
    /// @throws IllegalStateException    if the session is closed
    public RtpRawStream createRawStream(RawStreamConfig config) {
        Objects.requireNonNull(config, "config cannot be null");
        lock.lock();
        try {
            checkOpen();
            var stream = new RtpSendStream(this, config.sendConfig(), random.nextInt(1 << 15), 0, 0,
                    config.timestamp(), true);
            checkSsrcs(stream, null);
            resumeSequences(stream);
            sendStreams.add(stream);
            indexLocalSsrcs();
            return new RtpRawStream(stream, config);
        } finally {
            lock.unlock();
        }
    }

    /// Removes a raw send stream; it sends nothing more, and its SSRC is announced in a BYE as a removed send stream's
    /// is ([#removeSendStream(RtpSendStream)]). A stream already removed, or of another session, is left as it is.
    ///
    /// @param stream a raw stream of this session
    /// @throws IOException if sending the BYE fails
    public void removeRawStream(RtpRawStream stream) throws IOException {
        Objects.requireNonNull(stream, "stream cannot be null");
        removeSendStream(stream.stream());
    }

    /// Routes the received RTP packets of a payload type to `receiver`, ahead of every receive stream: such a packet
    /// is parsed and checked against the local SSRCs as any other, reported to the arrival observer, then handed to
    /// `receiver` at once, without reordering, loss tracking, NACKs, reception statistics or the reorder delay, and
    /// never reaches a receive stream. A raw stream's packets ([RtpRawStream]) are received this way.
    ///
    /// The receiver is called on the transport's reader thread, with the buffer positioned at the whole RTP packet and
    /// valid only during the call, as [PacketReceiver] states; it must not block. Routing a payload type again replaces
    /// its receiver.
    ///
    /// @param payloadType the payload type, `0..127`
    /// @param receiver    the receiver
    /// @throws IllegalArgumentException if `payloadType` is out of range
    /// @see #unrouteRaw(int)
    public void routeRaw(int payloadType, PacketReceiver receiver) {
        SessionChecks.payloadType(payloadType, "payloadType");
        Objects.requireNonNull(receiver, "receiver cannot be null");
        lock.lock();
        try {
            var routes = rawRoutes == null ? new PacketReceiver[128] : rawRoutes.clone();
            routes[payloadType] = receiver;
            rawRoutes = routes;
        } finally {
            lock.unlock();
        }
    }

    /// Stops routing a payload type to a raw receiver: its packets reach the receive streams again.
    ///
    /// @param payloadType the payload type, `0..127`
    /// @throws IllegalArgumentException if `payloadType` is out of range
    public void unrouteRaw(int payloadType) {
        SessionChecks.payloadType(payloadType, "payloadType");
        lock.lock();
        try {
            var current = rawRoutes;
            if (current == null || current[payloadType] == null) {
                return;
            }
            var routes = current.clone();
            routes[payloadType] = null;
            var any = false;
            for (var route : routes) {
                if (route != null) {
                    any = true;
                    break;
                }
            }
            rawRoutes = any ? routes : null;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the receive streams}
    public List<RtpReceiveStream> receiveStreams() {
        lock.lock();
        try {
            return List.copyOf(receiveStreams);
        } finally {
            lock.unlock();
        }
    }

    /// {@return the CNAME a remote SSRC announced in its source descriptions, while it is a member}
    ///
    /// @param ssrc the remote SSRC
    public Optional<String> remoteCname(long ssrc) {
        lock.lock();
        try {
            return members.peek(ssrc).map(member -> member.cname);
        } finally {
            lock.unlock();
        }
    }

    /// {@return the latest round-trip time measured, from reception reports or extended reports; empty before the
    /// first measurement}
    public Optional<Duration> roundTripTime() {
        var rtt = rttNanos;
        return rtt < 0 ? Optional.empty() : Optional.of(Duration.ofNanos(rtt));
    }

    /// Closes the session: announces every local SSRC in a BYE, sends at once the BYEs still waiting for the
    /// reconsideration timer, stops receiving and stops the timer thread. A session that never sent an RTP or RTCP
    /// packet sends no BYE. The transport stays open, but an owner closing the session usually closes it next, so no
    /// BYE waits for a timer that would find it closed. Calling it again does nothing.
    @Override
    public void close() {
        diagnostics.close();
        var byes = new ArrayList<List<RtcpPacket>>();
        List<RtpReceiveStream> receiving;
        lock.lock();
        try {
            if (closed) {
                return;
            }
            var ssrcs = new ArrayList<Long>();
            for (var stream : sendStreams) {
                stream.markRemoved();
                ssrcs.addAll(stream.ssrcs());
            }
            if (ssrcs.isEmpty()) {
                ssrcs.add(localSsrc);
            }
            for (var pending : pendingByes) {
                byes.add(pending.compound);
            }
            pendingByes.clear();
            byes.add(leaving(ssrcs, feedbackSsrc()));
            closed = true;
            receiving = List.copyOf(receiveStreams);
        } finally {
            lock.unlock();
        }
        // Outside the session lock: a receiver holding a stream's delivery lock may be waiting for it
        for (var stream : receiving) {
            stream.closeDelivery();
        }
        transport.setRtpReceiver((packet, arrival) -> {
        });
        transport.setRtcpReceiver((packet, arrival) -> {
        });
        awaitSendsInFlight();
        for (var bye : byes) {
            try {
                sendBye(bye);
            } catch (IOException | RuntimeException exception) {
                LOGGER.log(Level.DEBUG, "could not send the closing BYE", exception);
            }
        }
        if (ownsCongestionController) {
            congestionController.close();
        }
        wakeTimer();
        if (timerScope != null) {
            timerScope.close();
        }
    }

    /// {@return the congestion controller the session sends through, given to its builder or created from the
    /// factory given to it; empty when the builder was given neither}
    public Optional<CongestionController> congestionController() {
        return Optional.ofNullable(congestionController);
    }

    /// {@return the compound packet announcing that `ssrcs` leave: a receiver report and the CNAME of
    /// `reporterSsrc`, then BYE packets of at most [#MAX_BYE_SOURCES] sources each}
    private List<RtcpPacket> leaving(List<Long> ssrcs, long reporterSsrc) {
        var compound = new ArrayList<RtcpPacket>();
        compound.add(new ReceiverReport(reporterSsrc, List.of()));
        compound.add(SourceDescription.ofCname(reporterSsrc, cname));
        for (var from = 0; from < ssrcs.size(); from += MAX_BYE_SOURCES) {
            compound.add(new Bye(List.copyOf(ssrcs.subList(from, Math.min(ssrcs.size(), from + MAX_BYE_SOURCES))),
                    Optional.empty()));
        }
        return compound;
    }

    /// Queues a BYE for the reconsideration timer when the session has more than
    /// [#BYE_RECONSIDERATION_MEMBERS] members. Called under the lock.
    ///
    /// @return whether the BYE was queued
    private boolean delayBye(List<RtcpPacket> compound) {
        var now = clock.nanos();
        if (members(now) <= BYE_RECONSIDERATION_MEMBERS) {
            return false;
        }
        var size = 0;
        for (var packet : compound) {
            size += packet.encodedLength();
        }
        pendingByes.addLast(new PendingBye(compound, now, size, now + rtcpScheduler.byeInterval(1, size)));
        wakeTimer();
        return true;
    }

    ReentrantLock lock() {
        return lock;
    }

    long now() {
        return clock.nanos();
    }

    long rttNanos() {
        return rttNanos;
    }

    int tailroom() {
        return transport.protectionOverhead();
    }

    /// {@return whether the session is closed}; called under the lock.
    boolean isClosed() {
        return closed;
    }

    void checkOpen() {
        if (closed) {
            throw new IllegalStateException("the session is closed");
        }
    }

    /// {@return the most bytes one feedback packet may take so a split compound keeps every piece within
    /// [#MAX_COMPOUND_BYTES]}
    int maxFeedbackBytes() {
        return maxFeedbackBytes;
    }

    /// {@return the SSRC feedback and receiver reports are sent as: the first send stream's, else the local one}
    long feedbackSsrc() {
        return sendStreams.isEmpty() ? localSsrc : sendStreams.getFirst().ssrc();
    }

    /// {@return the SSRC NACK, PLI and FIR messages are sent as: the feedback sender SSRC when the builder named one,
    /// else [#feedbackSsrc()]}
    long feedbackMessageSsrc() {
        return feedbackSenderSsrc >= 0 ? feedbackSenderSsrc : feedbackSsrc();
    }

    /// {@return the framing every received packet is parsed with, and every packet a receive stream rebuilds}
    ExtensionLayout receiveLayout() {
        return receiveLayout;
    }

    long malformedRtpCount() {
        return malformedRtp;
    }

    long malformedRtcpCount() {
        return malformedRtcp;
    }

    long unhandledRtpCount() {
        return unhandledRtp;
    }

    long loopedPacketCount() {
        return loopedPackets;
    }

    long collisionCount() {
        return collisions;
    }

    long ignoredCollisionCount() {
        return ignoredCollisions;
    }

    long thirdPartyCollisionCount() {
        return thirdPartyCollisions;
    }

    long droppedFeedbackCount() {
        return droppedFeedback;
    }

    int memberTableSize() {
        return members.size();
    }

    int pendingByeCount() {
        return pendingByes.size();
    }

    /// Moves a local stream from one of its SSRCs to a new one: sends the BYE compound for the old SSRC, replaces it
    /// and tells the SSRC change listener.
    ///
    /// @throws IOException if sending the BYE fails; the change is made anyway
    void changeSsrc(RtpSendStream stream, long oldSsrc, long newSsrc) throws IOException {
        List<RtcpPacket> bye;
        lock.lock();
        try {
            checkOpen();
            if (stream.isRemoved() || !sendStreams.contains(stream)) {
                throw new IllegalStateException("the stream was removed");
            }
            if (!stream.ownsSsrc(oldSsrc)) {
                throw new IllegalArgumentException("the stream does not use SSRC " + oldSsrc);
            }
            if (oldSsrc == newSsrc) {
                return;
            }
            if (sendStreamOf(newSsrc) != null || newSsrc == localSsrc || newSsrc == feedbackSenderSsrc) {
                throw new IllegalArgumentException("SSRC already used locally: " + newSsrc);
            }
            if (isRetired(newSsrc)) {
                throw new IllegalArgumentException("SSRC " + newSsrc + " was left after a collision and is retired");
            }
            bye = leaving(List.of(oldSsrc), oldSsrc);
            retireSequences(stream);
            stream.replaceSsrc(oldSsrc, newSsrc);
            indexLocalSsrcs();
            resumeSequences(stream);
            holdOffCollisions(stream, newSsrc, clock.nanos());
        } finally {
            lock.unlock();
        }
        notifySsrcChange(new SsrcChange(oldSsrc, newSsrc));
        sendBye(bye);
    }

    /// Records the next sequence number of every SSRC of a stream that stops using them. Called under the lock.
    private void retireSequences(RtpSendStream stream) {
        var ssrcs = stream.sequenceSsrcs();
        var next = stream.nextSequences();
        for (var role = 0; role < ssrcs.length; role++) {
            if (ssrcs[role] >= 0) {
                retiredSequences.put(ssrcs[role], next[role]);
            }
        }
    }

    /// Continues, for every SSRC of a stream that a stream used before, the sequence numbers it stopped at, and removes
    /// them from the retired ones. Called under the lock, before the stream sends on the SSRCs.
    private void resumeSequences(RtpSendStream stream) {
        var ssrcs = stream.sequenceSsrcs();
        var next = stream.nextSequences();
        var resumed = false;
        for (var role = 0; role < ssrcs.length; role++) {
            var retired = ssrcs[role] < 0 ? null : retiredSequences.remove(ssrcs[role]);
            if (retired != null) {
                next[role] = retired;
                resumed = true;
            }
        }
        if (resumed) {
            stream.continueSequences(next);
        }
    }

    private void notifySsrcChange(SsrcChange change) {
        try {
            ssrcChangedListener.accept(change);
        } catch (RuntimeException exception) {
            LOGGER.log(Level.WARNING, "the SSRC change listener failed", exception);
        }
    }

    /// Reacts to a remote packet carrying a local SSRC. Called under the lock.
    ///
    /// @param ssrc     the local SSRC
    /// @param looped   whether the packet came with the session's own CNAME
    /// @param nowNanos the time
    /// @return the BYE compound and the change to report, when the stream moves to a new SSRC
    private Optional<Map.Entry<List<RtcpPacket>, SsrcChange>> onLocalSsrc(long ssrc, boolean looped, long nowNanos) {
        if (looped || (lastLoopNanos != Long.MIN_VALUE && nowNanos - lastLoopNanos < LOOP_MEMORY_NANOS)) {
            if (looped) {
                lastLoopNanos = nowNanos;
            }
            loopedPackets++;
            return Optional.empty();
        }
        if (!renumberOnCollision) {
            ignoredCollisions++;
            return Optional.empty();
        }
        var last = lastSsrcChange.get(ssrc);
        if (last != null && nowNanos - last < COLLISION_HOLDOFF_NANOS) {
            ignoredCollisions++;
            return Optional.empty();
        }
        while (!recentCollisionChanges.isEmpty()
                && nowNanos - recentCollisionChanges.peekFirst() >= COLLISION_WINDOW_NANOS) {
            recentCollisionChanges.pollFirst();
        }
        if (recentCollisionChanges.size() >= MAX_COLLISION_CHANGES
                || collisionChanges >= MAX_LIFETIME_COLLISION_CHANGES) {
            ignoredCollisions++;
            return Optional.empty();
        }
        var stream = sendStreamOf(ssrc);
        if (stream != null && stream.deferCollision(ssrc)) {
            return Optional.empty();
        }
        recentCollisionChanges.addLast(nowNanos);
        collisionChanges++;
        collisions++;
        var replacement = newSsrc();
        var bye = leaving(List.of(ssrc), ssrc);
        if (stream != null) {
            retireSequences(stream);
            stream.replaceSsrc(ssrc, replacement);
            indexLocalSsrcs();
            resumeSequences(stream);
        } else {
            localSsrc = replacement;
        }
        // the SSRC is retired once its BYE is out, so no stream ever resumes its sequence numbers
        retiredSequences.remove(ssrc);
        retiredSsrcs = withSsrc(retiredSsrcs, ssrc);
        holdOffCollisions(stream, replacement, nowNanos);
        return Optional.of(Map.entry(bye, new SsrcChange(ssrc, replacement)));
    }

    /// Records an SSRC change at `nowNanos` for every SSRC of the stream that changed, so a collision on any of them
    /// is ignored for [#COLLISION_HOLDOFF_NANOS] and the stream changes SSRC at most once in that time. Called under
    /// the lock.
    ///
    /// @param stream      the stream that changed, or `null` when the session's own SSRC did
    /// @param replacement the SSRC it changed to
    private void holdOffCollisions(RtpSendStream stream, long replacement, long nowNanos) {
        if (stream == null) {
            lastSsrcChange.remove(replacement);
            lastSsrcChange.put(replacement, nowNanos);
        } else {
            for (var ssrc : stream.sequenceSsrcs()) {
                if (ssrc >= 0) {
                    lastSsrcChange.remove(ssrc);
                    lastSsrcChange.put(ssrc, nowNanos);
                }
            }
        }
        while (lastSsrcChange.size() > MAX_CONFLICTS) {
            lastSsrcChange.remove(lastSsrcChange.keySet().iterator().next());
        }
    }

    /// Makes the SSRC changes of the collisions a frame of `stream` deferred, once its packets are with the
    /// scheduler, and announces them. Called holding the stream's frame lock, not the session lock.
    void applyDeferredCollisions(RtpSendStream stream) {
        var changes = new ArrayList<Map.Entry<List<RtcpPacket>, SsrcChange>>(1);
        lock.lock();
        try {
            var deferred = stream.takeDeferredCollisions();
            if (deferred == null || closed) {
                return;
            }
            var now = clock.nanos();
            for (var ssrc : deferred) {
                if (sendStreamOf(ssrc) == stream) {
                    onLocalSsrc(ssrc, false, now).ifPresent(changes::add);
                }
            }
        } finally {
            lock.unlock();
        }
        for (var change : changes) {
            announceCollision(change);
        }
    }

    /// {@return a random SSRC no local stream and no known member uses, and that no collision retired}
    private long newSsrc() {
        while (true) {
            var candidate = random.nextLong(1, 1L << 32);
            if (candidate != localSsrc && candidate != feedbackSenderSsrc && sendStreamOf(candidate) == null
                    && members.peek(candidate).isEmpty() && !isRetired(candidate)) {
                return candidate;
            }
        }
    }

    /// {@return whether a collision made the session leave `ssrc`}; called under the lock.
    private boolean isRetired(long ssrc) {
        return retiredSsrcs.length != 0 && Arrays.binarySearch(retiredSsrcs, ssrc) >= 0;
    }

    /// {@return `sorted` with `ssrc` inserted in order, or `sorted` itself when it already holds it}
    private static long[] withSsrc(long[] sorted, long ssrc) {
        var slot = Arrays.binarySearch(sorted, ssrc);
        if (slot >= 0) {
            return sorted;
        }
        var insertion = -slot - 1;
        var grown = new long[sorted.length + 1];
        System.arraycopy(sorted, 0, grown, 0, insertion);
        grown[insertion] = ssrc;
        System.arraycopy(sorted, insertion, grown, insertion + 1, sorted.length - insertion);
        return grown;
    }

    /// {@return the SSRCs collisions retired}; for tests.
    int retiredSsrcCount() {
        lock.lock();
        try {
            return retiredSsrcs.length;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the sequence numbers kept for SSRCs a stream stopped using}; for tests.
    int retiredSequenceCount() {
        lock.lock();
        try {
            return retiredSequences.size();
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether `ssrc` is one of the session's own SSRCs}
    private boolean isLocal(long ssrc) {
        return ssrc == localSsrc || sendStreamOf(ssrc) != null;
    }

    /// Hands one packet to the scheduler; with the immediate scheduler, sends it.
    void dispatch(Outgoing packet) throws IOException {
        if (scheduler == ImmediateScheduler.INSTANCE) {
            sendNow(packet, packet.buffer());
        } else {
            scheduler.schedule(packet.buffer(), packet.priority(), packet.ssrc(), packet);
        }
    }

    /// Hands packets to the scheduler; with the immediate scheduler, sends them and reports the first failure.
    void dispatch(List<Outgoing> outgoing) throws IOException {
        IOException failure = null;
        for (var index = 0; index < outgoing.size(); index++) {
            var packet = outgoing.get(index);
            if (scheduler == ImmediateScheduler.INSTANCE) {
                try {
                    sendNow(packet, packet.buffer());
                } catch (IOException exception) {
                    if (failure == null) {
                        failure = exception;
                    } else {
                        failure.addSuppressed(exception);
                    }
                }
            } else {
                scheduler.schedule(packet.buffer(), packet.priority(), packet.ssrc(), packet);
            }
        }
        if (failure != null) {
            throw failure;
        }
    }

    /// Stamps the send-time extensions, protects and sends one packet, then accounts for it.
    ///
    /// A packet of a stream removed while the scheduler held it is dropped and counted instead: the stream's BYE
    /// may already be on the wire, and RFC 3550 section 6.6 has a source send nothing after it.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.6 RFC 3550 section 6.6: BYE: Goodbye RTCP Packet
    void sendNow(Outgoing packet, ByteBuffer buffer) throws IOException {
        int sequence = -1;
        int size;
        int payloadBytes;
        int headerBytes;
        int rtpSequence;
        long sentAt;
        var dropped = false;
        var refusedBytes = -1;
        var refusedAt = 0L;
        // A replaced stream's packets go out as its successor's, which continues its sequence numbers
        var stream = packet.stream().live();
        sendLock.lock();
        try {
            if (stream.isRemoved()) {
                dropped = true;
                return;
            }
            sentAt = clock.nanos();
            var start = buffer.position();
            var transportSequenceIndex = packet.transportSequenceOffset() < 0 ? -1
                    : start + packet.transportSequenceOffset();
            var absSendTimeIndex = packet.absSendTimeOffset() < 0 ? -1 : start + packet.absSendTimeOffset();
            size = buffer.remaining();
            payloadBytes = packet.payloadLength();
            rtpSequence = buffer.getShort(start + 2) & 0xFFFF;
            // A retransmission on the media SSRC goes out under its original SRTP index, so it must be the bytes
            // sent the first time: a fresh stamp would be a second header under one AES-GCM nonce or cryptex
            // keystream, and would make the resend useless to a receiver that already holds the original
            if (packet.kind() == PacketKind.RETRANSMISSION && packet.ssrc() == packet.stream().ssrc()) {
                transportSequenceIndex = -1;
                absSendTimeIndex = -1;
            }
            if (transportSequenceIndex >= 0) {
                sequence = transportSequence;
                transportSequence = (transportSequence + 1) & 0xFFFF;
                transportSequenceUsed = true;
                TransportSequenceNumber.stamp(buffer, transportSequenceIndex, sequence);
            }
            if (absSendTimeIndex >= 0) {
                AbsSendTime.stamp(buffer, absSendTimeIndex, sentAt);
            }
            // The stream that built the packet knows where its stamped element is; a media-SSRC resend is skipped
            // above for the same reason the session's own stamps are
            var builder = packet.stream();
            if (builder.stamper() != SendTimeStamper.NONE && (packet.kind() != PacketKind.RETRANSMISSION
                    || packet.ssrc() != builder.ssrc())) {
                var range = builder.stampedRange(buffer);
                if (range >= 0) {
                    builder.stamper().stamp(buffer, (int) (range >>> 32), (int) range, packet.ssrc(), rtpSequence,
                            sentAt, packet.kind() == PacketKind.RETRANSMISSION
                                    || packet.kind() == PacketKind.PADDING && packet.ssrc() != builder.ssrc());
                }
            }
            headerBytes = size - payloadBytes;
            sendsInFlight.incrementAndGet();
        } finally {
            sendLock.unlock();
            if (dropped) {
                lock.lock();
                try {
                    stream.onDroppedAfterRemoval();
                } finally {
                    lock.unlock();
                }
            }
        }
        // Outside the send lock, so another thread's packet is stamped while this one is protected and sent; two
        // senders may then reach the socket in the other order, which feedback reads as network reordering
        try {
            // A packet the history keeps must survive protection: the transport protects it into its own buffer
            if (packet.retained()) {
                transport.sendRetainedRtp(buffer);
            } else {
                transport.sendRtp(buffer);
            }
            if (!sentAny) {
                sentAny = true;
            }
        } catch (IOException exception) {
            // a resend under its original SRTP index is the one packet the transport refuses for its index
            if (packet.kind() == PacketKind.RETRANSMISSION && packet.ssrc() == packet.stream().ssrc()) {
                refusedBytes = size;
                refusedAt = sentAt;
            }
            throw exception;
        } finally {
            sendLeft();
            if (refusedBytes >= 0) {
                lock.lock();
                try {
                    stream.onRetransmissionRefused(refusedBytes, refusedAt);
                } finally {
                    lock.unlock();
                }
            }
        }
        lock.lock();
        try {
            stream.onSent(packet.kind(), packet.ssrc(), payloadBytes, headerBytes, sentAt,
                    sentAt - packet.scheduledNanos());
        } finally {
            lock.unlock();
        }
        var observer = feedbackObserver;
        if (observer != null) {
            observer.onPacketSent(new SentPacket(sequence, size, sentAt, packet.priority(),
                    packet.kind() == PacketKind.RETRANSMISSION || packet.kind() == PacketKind.PADDING
                            && packet.ssrc() != packet.stream().ssrc(), packet.ssrc(), rtpSequence));
        }
    }

    /// The padding source given to the scheduler.
    ///
    /// Padding on a media SSRC (a stream without RTX) takes the next numbers of that SSRC's sequence space and goes
    /// out at once, so the stream builds and sends it under its frame lock and only while the scheduler holds none
    /// of its packets: a frame numbered before it but still queued would otherwise leave after it, and a forwarding
    /// middlebox that closes the padding's number first cannot close the frame's FEC number later.
    private int sendPadding(int targetBytes, boolean probe) throws IOException {
        if (targetBytes <= 0) {
            return 0;
        }
        var outgoing = new ArrayList<Outgoing>();
        int produced;
        RtpSendStream mediaPadding = null;
        lock.lock();
        try {
            if (closed) {
                return 0;
            }
            RtpSendStream chosen = null;
            for (var stream : sendStreams) {
                if (stream.canPad() && stream.sentSince(Long.MIN_VALUE + 1)
                        && (chosen == null || stream.config().rtxSsrc().isPresent()
                        && chosen.config().rtxSsrc().isEmpty())) {
                    chosen = stream;
                }
            }
            if (chosen == null) {
                return 0;
            }
            if (chosen.config().rtxSsrc().isEmpty()) {
                mediaPadding = chosen;
                produced = 0;
            } else {
                produced = chosen.padding(targetBytes, outgoing);
            }
        } finally {
            lock.unlock();
        }
        if (mediaPadding != null) {
            return mediaPadding.sendMediaPadding(targetBytes);
        }
        for (var packet : outgoing) {
            sendNow(packet, packet.buffer());
        }
        return produced;
    }

    /// {@return whether the scheduler still holds a packet of `ssrc`}
    boolean schedulerHolds(long ssrc) {
        return scheduler.holds(ssrc);
    }

    /// Receives one decrypted RTP packet from the transport.
    private void onRtp(ByteBuffer buffer, long arrivalNanos) {
        if (closed) {
            return;
        }
        RtpPacket packet;
        try {
            packet = RtpPacket.parse(buffer, receiveLayout);
        } catch (RtpFormatException exception) {
            lock.lock();
            try {
                malformedRtp++;
            } finally {
                lock.unlock();
            }
            return;
        }
        Optional<Map.Entry<List<RtcpPacket>, SsrcChange>> collision = Optional.empty();
        var own = false;
        // The local SSRCs are read without the lock, so only a packet carrying one takes it, and checks again there
        if (isLocal(packet.ssrc())) {
            lock.lock();
            try {
                if (isLocal(packet.ssrc())) {
                    own = true;
                    collision = onLocalSsrc(packet.ssrc(), false, arrivalNanos);
                }
            } finally {
                lock.unlock();
            }
        }
        if (own) {
            collision.ifPresent(this::announceCollision);
            return;
        }
        var sink = arrivalSink;
        if (sink != null) {
            reportArrival(sink, packet, arrivalNanos);
        }
        var raw = rawRoutes;
        if (raw != null) {
            var receiver = raw[packet.payloadType()];
            if (receiver != null) {
                deliverRaw(receiver, buffer, arrivalNanos);
                return;
            }
        }
        var work = spareWork.getAndSet(null);
        if (work == null) {
            work = new RtpReceiveStream.Work();
        }
        try {
            var stream = route(packet, arrivalNanos, work);
            if (stream == null) {
                return;
            }
            try {
                sendFeedbackQuietly(work.feedback());
            } finally {
                try {
                    stream.deliver(work);
                } finally {
                    stream.abandon(work);
                }
            }
            // The timer is woken only for a deadline before the one it sleeps until: during a loss every packet
            // would otherwise run a whole tick for nothing
            if (work.nextDeadline() < timerDeadline) {
                wakeTimer();
            }
        } finally {
            work.reset();
            spareWork.set(work);
        }
    }

    /// Hands a packet of a raw-routed payload type to its receiver, as the transport handed it to the session.
    private void deliverRaw(PacketReceiver receiver, ByteBuffer buffer, long arrivalNanos) {
        try {
            receiver.receive(buffer, arrivalNanos);
        } catch (RuntimeException exception) {
            LOGGER.log(Level.WARNING, "a raw packet receiver failed", exception);
        }
    }

    /// Sends the BYE of a collision, retires the SSRC it leaves, and tells the listener.
    private void announceCollision(Map.Entry<List<RtcpPacket>, SsrcChange> collision) {
        notifySsrcChange(collision.getValue());
        byeLock.lock();
        try {
            sendCompound(collision.getKey());
        } catch (IOException exception) {
            LOGGER.log(Level.DEBUG, "could not send the BYE of a colliding SSRC", exception);
        } finally {
            byeLock.unlock();
            transport.retireSendSource(collision.getValue().oldSsrc());
        }
    }

    /// {@return the sink an arrival observer is called through, or `null` for none}
    ///
    /// @param observer the observer the builder was given, or `null` for none
    private static PacketArrivalSink arrivalSinkOf(Consumer<? super PacketArrival> observer) {
        return switch (observer) {
            case null -> null;
            case PacketArrivalSink sink -> sink;
            default -> (ssrc, payloadType, sequence, sizeBytes, transportSequence, absSendTime, rtpTimestamp, _, _,
                        arrivalNanos) -> observer.accept(new PacketArrival(ssrc, payloadType, sequence, sizeBytes,
                    optional(transportSequence), optional(absSendTime), rtpTimestamp, arrivalNanos));
        };
    }

    /// {@return an extension value of a [PacketArrivalSink], empty for [PacketArrivalSink#ABSENT]}
    private static OptionalInt optional(int value) {
        return value == PacketArrivalSink.ABSENT ? OptionalInt.empty() : OptionalInt.of(value);
    }

    /// Reports the arrival of a received packet to `sink`, its extension values read in place by the ids resolved
    /// when the extension map last changed, with no lock, view, lookup by URI or object.
    private void reportArrival(PacketArrivalSink sink, RtpPacket packet, long arrivalNanos) {
        var ids = arrivalIds;
        var transportSequenceValue = PacketArrivalSink.ABSENT;
        var twccId = ids >>> 8 & 0xFF;
        if (twccId != 0) {
            var high = packet.extensionByte(twccId, 0);
            var low = packet.extensionByte(twccId, 1);
            if (high >= 0 && low >= 0) {
                transportSequenceValue = high << 8 | low;
            }
        }
        var absValue = PacketArrivalSink.ABSENT;
        var absId = ids & 0xFF;
        if (absId != 0) {
            var high = packet.extensionByte(absId, 0);
            var middle = packet.extensionByte(absId, 1);
            var low = packet.extensionByte(absId, 2);
            if (high >= 0 && middle >= 0 && low >= 0) {
                absValue = high << 16 | middle << 8 | low;
            }
        }
        var element = 0L;
        var elementId = ids >>> 16;
        if (elementId != 0) {
            var range = packet.extensionRange(elementId);
            if (range > 0) {
                element = range;
            }
        }
        try {
            sink.onArrival(packet.ssrc(), packet.payloadType(), packet.sequence(), packet.length(),
                    transportSequenceValue, absValue, packet.timestamp(), packet.backingBuffer(), element,
                    arrivalNanos);
        } catch (RuntimeException exception) {
            // A failing observer costs its own estimate, never the media: the packet is still routed
            if (!arrivalFailureLogged) {
                arrivalFailureLogged = true;
                LOGGER.log(Level.WARNING, "the arrival observer failed; later failures are logged at DEBUG",
                        exception);
            } else if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "the arrival observer failed", exception);
            }
        }
    }

    /// Whether a failure of the arrival observer was already logged at WARNING; racy by design, since a second
    /// WARNING from a concurrent first failure is harmless.
    private volatile boolean arrivalFailureLogged;

    /// {@return the [#arrivalIds] of an extension map}
    private int arrivalIdsOf(HeaderExtensionMap map) {
        var element = arrivalExtension == null ? 0 : map.idOf(arrivalExtension).orElse(0);
        return element << 16 | map.idOf(map.transportSequenceUri()).orElse(0) << 8
                | map.idOf(map.sendTimeUri()).orElse(0);
    }

    /// {@return the stream a received packet was handed to, or `null` when no stream took it}
    private RtpReceiveStream route(RtpPacket packet, long arrivalNanos, RtpReceiveStream.Work work) {
        UnsignaledStream unsignaled;
        lock.lock();
        try {
            members.heard(packet.ssrc(), arrivalNanos).sentRtp = true;
            switch (demuxer.route(packet)) {
                case RtpDemuxer.Result.Matched<RtpReceiveStream>(var stream) -> {
                    stream.receive(packet, arrivalNanos, work);
                    work.setNextDeadline(stream.nextDeadline());
                    stream.seal(work);
                    return stream;
                }
                case RtpDemuxer.Result.Unmatched<RtpReceiveStream>(var stream) -> unsignaled = stream;
            }
            var last = unsignaledReported.get(packet.ssrc());
            if (last != null && arrivalNanos - last < UNSIGNALED_REPORT_INTERVAL_NANOS) {
                unhandledRtp++;
                return null;
            }
            unsignaledReported.put(packet.ssrc(), arrivalNanos);
        } finally {
            lock.unlock();
        }
        try {
            unsignaledStreamListener.accept(unsignaled);
        } catch (RuntimeException exception) {
            LOGGER.log(Level.WARNING, "the unsignaled-stream listener failed", exception);
        }
        lock.lock();
        try {
            if (closed) {
                return null;
            }
            if (demuxer.route(packet) instanceof RtpDemuxer.Result.Matched<RtpReceiveStream>(var stream)) {
                stream.receive(packet, arrivalNanos, work);
                work.setNextDeadline(stream.nextDeadline());
                stream.seal(work);
                return stream;
            }
            unhandledRtp++;
            return null;
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether a remote SSRC may have its CNAME recorded: heard in RTP, sent a sender report, or bound to a
    /// receive stream}. Called under the lock.
    private boolean mayRecordCname(long ssrc, MemberTable.Member member) {
        if (member.sentRtp || member.sentSenderReport) {
            return true;
        }
        if (demuxer.boundTarget(ssrc).isPresent()) {
            return true;
        }
        for (var stream : receiveStreams) {
            if (stream.ownsSsrc(ssrc)) {
                return true;
            }
        }
        return false;
    }

    /// {@return whether a compound packet carries the session's own CNAME for `ssrc`, the mark of a loop}
    private boolean carriesOwnCname(List<RtcpPacket> packets, long ssrc) {
        for (var packet : packets) {
            if (packet instanceof SourceDescription description) {
                for (var chunk : description.chunks()) {
                    if (chunk.ssrc() == ssrc
                            && chunk.find(SourceDescription.Item.CNAME).map(cname::equals).orElse(false)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /// {@return whether `packets` carry an extended report from `ssrc` with a DLRR entry for this session}
    ///
    /// A sender report without one ends the round trip a receiver measures from DLRR: webrtc-stats requires
    /// remote-outbound-rtp to drop its `roundTripTime` while the latest sender report comes without it.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/#dom-rtcremoteoutboundrtpstreamstats-roundtriptime Identifiers for WebRTC's Statistics API: RTCRemoteOutboundRtpStreamStats roundTripTime
    private boolean carriesDlrr(List<RtcpPacket> packets, long ssrc) {
        for (var packet : packets) {
            if (packet instanceof ExtendedReport report && report.ssrc() == ssrc) {
                for (var block : report.blocks()) {
                    if (block instanceof ExtendedReport.Dlrr(var entries)) {
                        for (var entry : entries) {
                            if (entry.ssrc() == feedbackSsrc() || entry.ssrc() == localSsrc) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        return false;
    }

    /// {@return whether transport-wide feedback names packets this session could have sent: its base is at most
    /// [#FEEDBACK_WINDOW] behind the last transport-wide sequence number sent}. Called under the lock.
    private boolean plausible(TransportFeedback feedback) {
        if (!transportSequenceUsed) {
            return false;
        }
        var last = (transportSequence - 1) & 0xFFFF;
        var behind = (last - feedback.baseSequence()) & 0xFFFF;
        return behind < FEEDBACK_WINDOW;
    }

    /// Receives one decrypted compound RTCP packet from the transport.
    private void onRtcp(ByteBuffer buffer, long arrivalNanos) {
        if (closed) {
            return;
        }
        var size = buffer.remaining();
        List<RtcpPacket> packets;
        try {
            packets = RtcpPacket.parseCompound(buffer, rtcpCodecs);
        } catch (RtcpFormatException exception) {
            lock.lock();
            try {
                malformedRtcp++;
            } finally {
                lock.unlock();
            }
            return;
        }
        var outgoing = new ArrayList<Outgoing>();
        var keyFrames = new ArrayList<Map.Entry<RtpSendStream, KeyFrameRequest>>();
        var forwarded = new ArrayList<RtcpPacket>();
        var observed = new ArrayList<RtcpPacket>();
        var reports = new ArrayList<ReceptionReport>();
        var changes = new ArrayList<Map.Entry<List<RtcpPacket>, SsrcChange>>();
        var reportRtt = -1L;
        var extendedRtt = false;
        var measuredRtt = -1L;
        var left = false;
        var observer = feedbackObserver;
        lock.lock();
        try {
            for (var packet : packets) {
                switch (packet) {
                    case SenderReport report -> {
                        if (isLocal(report.ssrc())) {
                            onLocalSsrc(report.ssrc(), carriesOwnCname(packets, report.ssrc()), arrivalNanos)
                                    .ifPresent(changes::add);
                            continue;
                        }
                        members.heard(report.ssrc(), arrivalNanos).sentSenderReport = true;
                        for (var stream : receiveStreams) {
                            if (stream.mediaSsrc().isPresent() && stream.mediaSsrc().getAsLong() == report.ssrc()) {
                                stream.onSenderReport(report, arrivalNanos);
                                if (!carriesDlrr(packets, report.ssrc())) {
                                    stream.clearReceiverRtt();
                                }
                            } else {
                                stream.onRepairSenderReport(report, arrivalNanos);
                            }
                        }
                        reportRtt = Math.max(reportRtt, onReceptionReports(report.reports(), arrivalNanos, reports));
                        forwarded.add(report);
                    }
                    case ReceiverReport report -> {
                        if (isLocal(report.ssrc())) {
                            onLocalSsrc(report.ssrc(), carriesOwnCname(packets, report.ssrc()), arrivalNanos)
                                    .ifPresent(changes::add);
                            continue;
                        }
                        members.heard(report.ssrc(), arrivalNanos);
                        reportRtt = Math.max(reportRtt, onReceptionReports(report.reports(), arrivalNanos, reports));
                    }
                    case SourceDescription description -> onSourceDescription(description, arrivalNanos);
                    case Bye bye -> {
                        for (var ssrc : bye.ssrcs()) {
                            if (isLocal(ssrc)) {
                                continue;
                            }
                            members.remove(ssrc);
                            demuxer.unbind(ssrc);
                            for (var stream : receiveStreams) {
                                stream.onBye(ssrc);
                            }
                            dropPendingFeedbackFor(ssrc);
                        }
                        for (var pending : pendingByes) {
                            pending.byeMembers++;
                        }
                        left = true;
                        forwarded.add(bye);
                    }
                    case ExtendedReport report -> {
                        if (!isLocal(report.ssrc())) {
                            extendedRtt |= onExtendedReport(report, arrivalNanos);
                        }
                    }
                    case Nack nack -> onNack(nack, arrivalNanos, outgoing);
                    case PictureLossIndication pli -> onPictureLoss(pli, arrivalNanos, keyFrames);
                    case FullIntraRequest fir -> {
                        for (var entry : fir.entries()) {
                            var stream = sendStreamOf(entry.ssrc());
                            if (stream != null) {
                                stream.onKeyFrameRequest(KeyFrameMethod.FIR, fir.senderSsrc(), entry.sequence(),
                                        arrivalNanos).ifPresent(request -> keyFrames.add(Map.entry(stream, request)));
                            }
                        }
                    }
                    case Remb remb -> (observer == null ? forwarded : observed).add(remb);
                    case TransportFeedback feedback -> {
                        if (observer == null) {
                            forwarded.add(feedback);
                        } else if (plausible(feedback)) {
                            observed.add(feedback);
                        } else {
                            droppedFeedback++;
                        }
                    }
                    case CongestionControlFeedback feedback ->
                            (observer == null ? forwarded : observed).add(feedback);
                    case CustomRtcp custom -> {
                        var nack = custom.asNack();
                        if (nack != null) {
                            onNack(nack, arrivalNanos, outgoing);
                        }
                        var pli = custom.asPictureLossIndication();
                        if (pli != null) {
                            onPictureLoss(pli, arrivalNanos, keyFrames);
                        }
                        if (nack == null && pli == null) {
                            forwarded.add(custom);
                        }
                        if (observer != null) {
                            observed.add(custom);
                        }
                    }
                    case UnknownRtcp unknown -> {
                        forwarded.add(unknown);
                        if (observer != null) {
                            observed.add(unknown);
                        }
                    }
                    default -> forwarded.add(packet);
                }
            }
            if (reportRtt >= 0 || extendedRtt) {
                measuredRtt = rttNanos;
            }
            rtcpScheduler.onReceived(size);
            if (left && rtcpScheduler.onMembership(arrivalNanos, members(arrivalNanos))) {
                wakeTimer();
            }
        } finally {
            lock.unlock();
        }
        changes.forEach(this::announceCollision);
        if (observer != null) {
            for (var packet : observed) {
                switch (packet) {
                    case TransportFeedback feedback -> observer.onTransportFeedback(feedback, arrivalNanos);
                    case CongestionControlFeedback feedback ->
                            observer.onCongestionControlFeedback(feedback, arrivalNanos);
                    case Remb remb -> observer.onRemb(remb, arrivalNanos);
                    case CustomRtcp custom -> observer.onRtcp(custom, arrivalNanos);
                    case UnknownRtcp unknown -> observer.onRtcp(unknown, arrivalNanos);
                    default -> {
                    }
                }
            }
            if (!reports.isEmpty()) {
                observer.onReceptionReports(List.copyOf(reports), reportRtt, arrivalNanos);
            }
            if (measuredRtt >= 0) {
                observer.onRoundTripTime(measuredRtt, arrivalNanos);
            }
        }
        for (var entry : keyFrames) {
            try {
                entry.getKey().keyFrameListener().accept(entry.getValue());
            } catch (RuntimeException exception) {
                LOGGER.log(Level.WARNING, "a key frame request listener failed", exception);
            }
        }
        for (var packet : forwarded) {
            try {
                rtcpListener.accept(packet);
            } catch (RuntimeException exception) {
                LOGGER.log(Level.WARNING, "the RTCP listener failed", exception);
            }
        }
        try {
            dispatch(outgoing);
        } catch (IOException exception) {
            LOGGER.log(Level.DEBUG, "could not send a retransmission", exception);
        }
    }

    /// Asks the send stream of a received NACK's media SSRC to retransmit, collecting the packets in `outgoing`.
    /// Called under the lock.
    private void onNack(Nack nack, long arrivalNanos, List<Outgoing> outgoing) {
        var stream = sendStreamOf(nack.mediaSsrc());
        if (stream != null) {
            stream.onNack(nack, arrivalNanos, rttNanos, outgoing);
        }
    }

    /// Hands a received PLI to the send stream of its media SSRC, collecting the key frame request it accepts in
    /// `keyFrames`. Called under the lock.
    private void onPictureLoss(PictureLossIndication pli, long arrivalNanos,
                               List<Map.Entry<RtpSendStream, KeyFrameRequest>> keyFrames) {
        var stream = sendStreamOf(pli.mediaSsrc());
        if (stream != null) {
            stream.onKeyFrameRequest(KeyFrameMethod.PLI, pli.senderSsrc(), 0, arrivalNanos)
                    .ifPresent(request -> keyFrames.add(Map.entry(stream, request)));
        }
    }

    /// Records the CNAMEs of a source description, and routes each remote SSRC that no packet and no signaling has
    /// bound yet to the receive stream its MID and RID items name, as the header extensions of its packets would.
    /// Called under the lock.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8843.html#section-9.2 RFC 8843 section 9.2: Associating RTP/RTCP Streams with the Correct SDP Media Description
    /// @spec https://www.rfc-editor.org/rfc/rfc8852.html#section-3 RFC 8852 section 3: Usage of RtpStreamId and RepairedRtpStreamId in RTP and RTCP
    private void onSourceDescription(SourceDescription description, long arrivalNanos) {
        for (var chunk : description.chunks()) {
            if (isLocal(chunk.ssrc())) {
                continue;
            }
            var mid = chunk.find(SourceDescription.Item.MID);
            var rid = chunk.find(SourceDescription.Item.RTP_STREAM_ID)
                    .or(() -> chunk.find(SourceDescription.Item.REPAIRED_RTP_STREAM_ID));
            if (mid.isPresent() || rid.isPresent()) {
                demuxer.bindDescribed(chunk.ssrc(), mid, rid);
            }
            var announced = chunk.find(SourceDescription.Item.CNAME);
            if (announced.isEmpty()) {
                continue;
            }
            var member = members.peek(chunk.ssrc());
            if (member.isEmpty() || !mayRecordCname(chunk.ssrc(), member.get())) {
                continue;
            }
            var known = member.get().cname;
            if (known == null) {
                member.get().cname = announced.get();
            } else if (!known.equals(announced.get())) {
                thirdPartyCollisions++;
                conflicts.put(chunk.ssrc(), arrivalNanos);
                while (conflicts.size() > MAX_CONFLICTS) {
                    conflicts.remove(conflicts.keySet().iterator().next());
                }
            }
        }
    }

    /// Applies report blocks about local streams. Called under the lock; returns the round-trip time measured.
    private long onReceptionReports(List<ReceptionReport> blocks, long arrivalNanos, List<ReceptionReport> local) {
        var measured = -1L;
        for (var block : blocks) {
            var stream = sendStreamOf(block.ssrc());
            if (stream == null || stream.ssrc() != block.ssrc()) {
                continue;
            }
            var rtt = -1L;
            if (block.lastSenderReport() != 0) {
                var sent = senderReportsSent.get(block.lastSenderReport());
                if (sent != null) {
                    rtt = Math.max(0, arrivalNanos - sent - NtpTime.compactToNanos(block.delaySinceLastSenderReport()));
                    measured = rtt;
                    rttNanos = rtt;
                }
            }
            stream.onReceptionReport(block, rtt, arrivalNanos);
            local.add(block);
        }
        return measured;
    }

    /// Applies an extended report: remembers the receiver reference time of a member to answer, measures round
    /// trips from answered ones. Called under the lock; returns whether it measured a round trip.
    private boolean onExtendedReport(ExtendedReport report, long arrivalNanos) {
        var measured = false;
        for (var block : report.blocks()) {
            switch (block) {
                case ExtendedReport.ReceiverReferenceTime(var ntp) -> {
                    var member = members.heard(report.ssrc(), arrivalNanos);
                    member.referenceTimeNtpCompact = NtpTime.compact(ntp);
                    member.referenceTimeArrivalNanos = arrivalNanos;
                }
                case ExtendedReport.Dlrr(var entries) -> {
                    for (var entry : entries) {
                        if (entry.ssrc() != feedbackSsrc() && entry.ssrc() != localSsrc) {
                            continue;
                        }
                        var sent = referenceTimesSent.get(entry.lastReceiverReport());
                        if (sent == null) {
                            continue;
                        }
                        var rtt = Math.max(0, arrivalNanos - sent
                                - NtpTime.compactToNanos(entry.delaySinceLastReceiverReport()));
                        rttNanos = rtt;
                        measured = true;
                        for (var stream : receiveStreams) {
                            stream.onReceiverRtt(rtt);
                        }
                    }
                }
                case ExtendedReport.UnknownBlock ignored -> {
                }
            }
        }
        return measured;
    }

    /// {@return the send stream that sends on `ssrc`, media, RTX or FlexFEC, or `null`}
    private RtpSendStream sendStreamOf(long ssrc) {
        return localSsrcs.streamOf(ssrc);
    }

    /// Sends feedback the receive path generated, as the RTCP configuration allows, logging failures.
    private void sendFeedbackQuietly(List<RtcpPacket> feedback) {
        if (feedback.isEmpty()) {
            return;
        }
        try {
            sendFeedbackNow(feedback);
        } catch (IOException exception) {
            LOGGER.log(Level.DEBUG, "could not send RTCP feedback", exception);
        }
    }

    /// Drops the queued feedback that asks a peer SSRC, which sent a BYE, for retransmissions or a key frame. Called
    /// under the lock.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
    private void dropPendingFeedbackFor(long ssrc) {
        pendingFeedback.removeIf(packet -> switch (packet) {
            case Nack nack -> nack.mediaSsrc() == ssrc;
            case PictureLossIndication pli -> pli.mediaSsrc() == ssrc;
            case FullIntraRequest fir -> fir.entries().stream().allMatch(entry -> entry.ssrc() == ssrc);
            default -> false;
        });
    }

    /// Sends feedback now as a reduced-size or early compound packet, or queues it for the next regular report when
    /// AVPF timing does not allow an early one. Reduced-size feedback waits until a compound packet has gone out
    /// (RFC 5506 section 4): before that, it is sent as an early compound packet or queued. A NACK a receive stream's
    /// tracker produced is not queued but given back to the tracker, so its retry is spent only when it leaves and
    /// the next regular report asks for the packets still missing then, once each. Under an [RtcpCompoundPolicy] with
    /// standalone feedback, the feedback leaves at once, one entry per datagram.
    void sendFeedbackNow(List<RtcpPacket> feedback) throws IOException {
        if (standaloneFeedback) {
            sendStandaloneFeedback(feedback);
            return;
        }
        List<RtcpPacket> compound;
        lock.lock();
        try {
            if (closed) {
                return;
            }
            var now = clock.nanos();
            if (rtcpConfig.reducedSize() && compoundSent) {
                compound = feedback;
            } else if (rtcpScheduler.tryEarly(now, members(now), senders(now), weSent(now))) {
                compound = new ArrayList<>(feedback.size() + 2);
                compound.add(new ReceiverReport(feedbackSsrc(), List.of()));
                compound.add(SourceDescription.ofCname(feedbackSsrc(), cname));
                compound.addAll(feedback);
            } else {
                for (var packet : feedback) {
                    if (!(packet instanceof Nack nack && requeueNack(nack))) {
                        pendingFeedback.add(packet);
                    }
                }
                return;
            }
        } finally {
            lock.unlock();
        }
        var size = sendCompound(compound);
        lock.lock();
        try {
            rtcpScheduler.onFeedbackSent(size);
        } finally {
            lock.unlock();
        }
    }

    /// Sends feedback at once, each feedback control information entry in a datagram of its own, for an
    /// [RtcpCompoundPolicy] with standalone feedback.
    private void sendStandaloneFeedback(List<RtcpPacket> feedback) throws IOException {
        var pieces = new ArrayList<RtcpPacket>(feedback.size());
        for (var packet : feedback) {
            addStandalone(packet, pieces);
        }
        lock.lock();
        try {
            if (closed) {
                return;
            }
        } finally {
            lock.unlock();
        }
        for (var piece : pieces) {
            var size = sendCompound(List.of(piece));
            lock.lock();
            try {
                rtcpScheduler.onFeedbackSent(size);
            } finally {
                lock.unlock();
            }
        }
    }

    /// Adds `packet` to `out` cut into packets of one feedback control information entry each: a NACK into one
    /// `PID`/`BLP` pair per packet, a FIR into one entry per packet; any other packet whole.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-6.2.1 RFC 4585 section 6.2.1: Generic NACK
    /// @spec https://www.rfc-editor.org/rfc/rfc5104.html#section-4.3.1 RFC 5104 section 4.3.1: Full Intra Request (FIR)
    private static void addStandalone(RtcpPacket packet, List<RtcpPacket> out) {
        switch (packet) {
            case Nack nack -> {
                var count = nack.sequences().size();
                var values = new int[count];
                for (var index = 0; index < count; index++) {
                    values[index] = nack.sequence(index);
                }
                out.addAll(Nack.split(nack.senderSsrc(), nack.mediaSsrc(), values, 0, count, SINGLE_PAIR_NACK_BYTES));
            }
            case FullIntraRequest fir when fir.entries().size() > 1 -> {
                for (var entry : fir.entries()) {
                    out.add(new FullIntraRequest(fir.senderSsrc(), List.of(entry)));
                }
            }
            default -> out.add(packet);
        }
    }

    /// Adds each of `feedback`, cut as [#addStandalone(RtcpPacket, List)] cuts it, to `datagrams` as a datagram of
    /// its own.
    private static void addStandalone(List<RtcpPacket> feedback, List<List<RtcpPacket>> datagrams) {
        var pieces = new ArrayList<RtcpPacket>(feedback.size());
        for (var packet : feedback) {
            addStandalone(packet, pieces);
        }
        for (var piece : pieces) {
            datagrams.add(List.of(piece));
        }
    }

    /// {@return whether feedback sent now leaves at once, as a reduced-size, early compound or standalone packet,
    /// rather than waiting for the next regular report}. Called under the lock.
    boolean feedbackCanLeave() {
        return standaloneFeedback || rtcpConfig.reducedSize() && compoundSent || rtcpScheduler.earlyAllowed();
    }

    /// Gives a NACK that has to wait back to the tracker of the receive stream it asks, if one produced it. Called
    /// under the lock.
    private boolean requeueNack(Nack nack) {
        for (var stream : receiveStreams) {
            if (stream.requeueNack(nack)) {
                return true;
            }
        }
        return false;
    }

    /// Sends a compound packet, splitting it when larger than [#MAX_COMPOUND_BYTES]; returns the bytes that left,
    /// without the packets of a contributor that failed to write them.
    ///
    /// Every piece of a compound that starts with a report (a regular report, a BYE compound) still starts with a
    /// report followed by an SDES carrying the CNAME (RFC 3550 section 6.1), even under reduced-size RTCP, whose
    /// regular packets must stay full compounds (RFC 5506 section 4.2.3): a run of reports is cut between reports,
    /// each piece followed by the compound's source description, and every later piece starts with an empty receiver
    /// report and the CNAME of the feedback SSRC. Reduced-size packets that start with no report are cut into pieces
    /// of their own. The cuts fall between packets: the session bounds the feedback it builds by
    /// [#maxFeedbackBytes()], so each piece fits, while a single larger packet handed to [#sendRtcp(RtcpPacket...)]
    /// goes out whole in a piece of its own.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.1 RFC 3550 section 6.1: RTCP Packet Format
    /// @spec https://www.rfc-editor.org/rfc/rfc5506.html RFC 5506: Support for Reduced-Size Real-Time Transport Control Protocol (RTCP): Opportunities and Consequences
    private int sendCompound(List<RtcpPacket> compound) throws IOException {
        if (compound.size() == 1 && compound.getFirst() instanceof ContributedRtcp contribution
                && contribution.standalone()) {
            return sendStandalone(contribution);
        }
        var whole = lengthOf(compound);
        int sent;
        if (whole <= MAX_COMPOUND_BYTES) {
            sent = sendDatagram(compound, whole);
        } else {
            var first = compound.getFirst();
            sent = !rtcpConfig.reducedSize() || first instanceof SenderReport || first instanceof ReceiverReport
                    ? sendSplitCompound(compound)
                    : sendSplit(compound);
        }
        if (sent == 0) {
            return 0;
        }
        if (!compoundSent && (compound.getFirst() instanceof SenderReport
                || compound.getFirst() instanceof ReceiverReport)) {
            compoundSent = true;
        }
        if (!sentAny) {
            sentAny = true;
        }
        return sent;
    }

    /// Sends the packets of one datagram as a compound packet, each written once; returns the bytes that left.
    ///
    /// A contribution that fails to write is dropped from the datagram, which leaves without it, or not at all when it
    /// held nothing else; the failure is logged. The packets after it are written where it would have been, so no
    /// other packet is written again.
    ///
    /// @param length the encoded length of `packets`
    private int sendDatagram(List<RtcpPacket> packets, int length) throws IOException {
        var buffer = ByteBuffer.allocate(length + transport.protectionOverhead());
        for (var index = 0; index < packets.size(); index++) {
            var packet = packets.get(index);
            var start = buffer.position();
            try {
                packet.writeTo(buffer);
            } catch (ContributedRtcp.Failure failure) {
                if (failure.contribution() != packet) {
                    throw failure;
                }
                LOGGER.log(Level.WARNING, "dropped the packets of an RTCP report contributor", failure);
                // Nothing the contributor wrote may leave, past the end of the datagram included
                Arrays.fill(buffer.array(), start, start + packet.encodedLength(), (byte) 0);
                buffer.position(start);
            }
        }
        var sent = buffer.position();
        if (sent != 0) {
            transport.sendRtcp(buffer.flip());
        }
        return sent;
    }

    /// {@return the bytes the contributions of `compound` reserved but did not send, since their contributor failed
    /// to write them}
    private static int failedContributions(List<RtcpPacket> compound) {
        var bytes = 0;
        for (var index = 0; index < compound.size(); index++) {
            if (compound.get(index) instanceof ContributedRtcp contribution && contribution.failed()) {
                bytes += contribution.encodedLength();
            }
        }
        return bytes;
    }

    /// {@return the encoded length of `packets`}
    private static int lengthOf(List<RtcpPacket> packets) {
        var length = 0;
        for (var index = 0; index < packets.size(); index++) {
            length += packets.get(index).encodedLength();
        }
        return length;
    }

    /// Sends the packets of a standalone contribution, each in a datagram of its own; returns the bytes sent, `0` when
    /// the contributor failed to write them, which is logged.
    private int sendStandalone(ContributedRtcp contribution) throws IOException {
        List<ByteBuffer> datagrams;
        try {
            datagrams = contribution.datagrams(transport.protectionOverhead());
        } catch (ContributedRtcp.Failure failure) {
            LOGGER.log(Level.WARNING, "dropped the packets of an RTCP report contributor", failure);
            return 0;
        }
        for (var datagram : datagrams) {
            transport.sendRtcp(datagram);
        }
        if (!sentAny) {
            sentAny = true;
        }
        return contribution.encodedLength();
    }

    /// Sends a compound packet announcing leaving SSRCs, unless the session never sent an RTP or RTCP packet: such a
    /// participant must not send a BYE.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    private void sendBye(List<RtcpPacket> compound) throws IOException {
        if (sentAny) {
            byeLock.lock();
            try {
                sendCompound(compound);
            } finally {
                byeLock.unlock();
            }
        }
    }

    /// {@return whether a report, source description or extended report of `compound` is sent as an SSRC the session
    /// no longer uses, or the session closed}: such a compound was built before the SSRC's BYE, which may already be on
    /// the wire. Called holding [#byeLock], so the SSRC changes of every BYE sent so far are seen.
    private boolean fromLeftSource(List<RtcpPacket> compound) {
        if (closed) {
            return true;
        }
        for (var packet : compound) {
            var left = switch (packet) {
                case SenderReport report -> !isLocal(report.ssrc());
                case ReceiverReport report -> !isLocal(report.ssrc());
                case SourceDescription description -> {
                    for (var chunk : description.chunks()) {
                        if (!isLocal(chunk.ssrc())) {
                            yield true;
                        }
                    }
                    yield false;
                }
                case ExtendedReport report -> !isLocal(report.ssrc());
                // feedback is checked through the report it follows: its sender SSRC is the caller's to choose
                default -> false;
            };
            if (left) {
                return true;
            }
        }
        return false;
    }

    /// Sends reduced-size packets in pieces of at most [#MAX_COMPOUND_BYTES]; returns the bytes sent.
    private int sendSplit(List<RtcpPacket> packets) throws IOException {
        var total = 0;
        var batch = new ArrayList<RtcpPacket>();
        var batchBytes = 0;
        for (var packet : packets) {
            var length = packet.encodedLength();
            if (!batch.isEmpty() && batchBytes + length > MAX_COMPOUND_BYTES) {
                total += sendDatagram(batch, batchBytes);
                batch.clear();
                batchBytes = 0;
            }
            batch.add(packet);
            batchBytes += length;
        }
        if (!batch.isEmpty()) {
            total += sendDatagram(batch, batchBytes);
        }
        return total;
    }

    /// Sends a full compound packet in pieces that each start with a report and its SDES CNAME; returns the bytes
    /// sent.
    private int sendSplitCompound(List<RtcpPacket> compound) throws IOException {
        var reports = 0;
        while (reports < compound.size()
                && (compound.get(reports) instanceof SenderReport || compound.get(reports) instanceof ReceiverReport)) {
            reports++;
        }
        SourceDescription description = null;
        var rest = new ArrayList<RtcpPacket>(compound.size() - reports);
        for (var packet : compound.subList(reports, compound.size())) {
            if (description == null && packet instanceof SourceDescription found) {
                description = found;
            } else {
                rest.add(packet);
            }
        }
        var feedbackSsrc = feedbackSsrcLocked();
        var continuation = SourceDescription.ofCname(feedbackSsrc, cname);
        if (description == null) {
            description = continuation;
        }
        var total = 0;
        var batch = new ArrayList<RtcpPacket>();
        var batchBytes = 0;
        var descriptionBytes = description.encodedLength();
        for (var packet : compound.subList(0, reports)) {
            var length = packet.encodedLength();
            if (!batch.isEmpty() && batchBytes + length + descriptionBytes > MAX_COMPOUND_BYTES) {
                batch.add(description);
                total += sendDatagram(batch, batchBytes + descriptionBytes);
                batch.clear();
                batchBytes = 0;
            }
            batch.add(packet);
            batchBytes += length;
        }
        if (batch.isEmpty()) {
            var head = new ReceiverReport(feedbackSsrc, List.of());
            batch.add(head);
            batchBytes += head.encodedLength();
        }
        batch.add(description);
        batchBytes += descriptionBytes;
        // A batch holding only the continuation head cannot shrink, so a packet too large for it goes out whole;
        // the head of the first piece may carry reports, and is sent on its own when the next packet overflows it
        var headed = batch.size();
        var shrinkable = reports > 0 || description != continuation;
        for (var packet : rest) {
            var length = packet.encodedLength();
            if ((batch.size() > headed || shrinkable) && batchBytes + length > MAX_COMPOUND_BYTES) {
                total += sendDatagram(batch, batchBytes);
                batch.clear();
                var head = new ReceiverReport(feedbackSsrc, List.of());
                batch.add(head);
                batch.add(continuation);
                batchBytes = head.encodedLength() + continuation.encodedLength();
                headed = 2;
                shrinkable = false;
            }
            batch.add(packet);
            batchBytes += length;
        }
        return total + sendDatagram(batch, batchBytes);
    }

    private long feedbackSsrcLocked() {
        lock.lock();
        try {
            return feedbackSsrc();
        } finally {
            lock.unlock();
        }
    }

    private int members(long now) {
        return Math.max(1, sendStreams.size()) + members.activeCount(now);
    }

    private int senders(long now) {
        var senders = 0;
        var window = 2 * rtcpConfig.minimumInterval().toNanos();
        for (var stream : sendStreams) {
            if (stream.sentSince(now - window)) {
                senders++;
            }
        }
        for (var stream : receiveStreams) {
            var last = stream.lastPacketNanos();
            if (last != Long.MIN_VALUE && now - last < window) {
                senders++;
            }
        }
        return senders;
    }

    private boolean weSent(long now) {
        var window = 2 * rtcpConfig.minimumInterval().toNanos();
        for (var stream : sendStreams) {
            if (stream.sentSince(now - window)) {
                return true;
            }
        }
        return false;
    }

    /// Runs every timer that is due and returns the next deadline. Package-private so tests drive it with a manual
    /// clock.
    long tick() {
        // Until this tick has computed its next deadline, any new deadline wakes the timer again
        timerDeadline = Long.MAX_VALUE;
        var works = new ArrayList<Map.Entry<RtpReceiveStream, RtpReceiveStream.Work>>();
        try {
            return tick(works);
        } finally {
            // Sealed work must be delivered or abandoned, or the stream's later deliveries wait for it forever,
            // whatever failed in between: abandoning delivered work does nothing
            for (var entry : works) {
                entry.getKey().abandon(entry.getValue());
            }
        }
    }

    /// Runs [#tick()], collecting the receive work it seals into `works`.
    private long tick(List<Map.Entry<RtpReceiveStream, RtpReceiveStream.Work>> works) {
        List<List<RtcpPacket>> regular = List.of();
        var byes = new ArrayList<List<RtcpPacket>>();
        var regularMark = -1L;
        long next;
        lock.lock();
        try {
            var now = clock.nanos();
            next = dueByes(now, byes);
            if (!closed) {
                var known = members.size();
                members.expire(now);
                if (members.size() < known) {
                    rtcpScheduler.onMembership(now, members(now));
                }
                conflicts.values().removeIf(seen -> now - seen >= CONFLICT_TIMEOUT_NANOS);
                for (var stream : receiveStreams) {
                    var work = new RtpReceiveStream.Work();
                    stream.onTick(now, work);
                    if (!work.isEmpty()) {
                        works.add(Map.entry(stream, work));
                        stream.seal(work);
                    }
                }
                if (rtcpScheduler.regularDue(now)) {
                    var members = members(now);
                    var senders = senders(now);
                    var weSent = weSent(now);
                    regular = regularReports(now, members, senders, weSent);
                    regularMark = rtcpScheduler.regularMark();
                }
                next = Math.min(next, rtcpScheduler.nextRegularNanos());
                for (var stream : receiveStreams) {
                    next = Math.min(next, stream.nextDeadline());
                }
            }
        } finally {
            lock.unlock();
        }
        return finishTick(next, regular, regularMark, byes, works);
    }

    /// Builds the regular reports whose timer expired, unless timer reconsideration (RFC 3550 section 6.3.6) or the
    /// `trr-int` holds them back, and schedules the next ones. When the `trr-int` holds a report back while feedback
    /// is stored (queued feedback, or NACKs and key frame requests a receive stream has due), a minimal compound packet
    /// carries that feedback now instead (RFC 4585 section 3.5.3, step 2b). Called under the lock.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
    private List<List<RtcpPacket>> regularReports(long now, int members, int senders, boolean weSent) {
        if (!rtcpScheduler.reconsider(now, members, senders, weSent)) {
            return List.of();
        }
        List<List<RtcpPacket>> regular = List.of();
        var allowed = rtcpScheduler.trrAllows(now);
        var size = 0;
        if (allowed) {
            regular = buildRegular(now);
            for (var compound : regular) {
                for (var packet : compound) {
                    size += packet.encodedLength();
                }
            }
        }
        rtcpScheduler.onRegular(now, size, allowed, members, senders, weSent);
        if (!allowed) {
            var stored = storedFeedback(now);
            if (stored != null) {
                for (var datagram : stored) {
                    var storedSize = 0;
                    for (var packet : datagram) {
                        storedSize += packet.encodedLength();
                    }
                    rtcpScheduler.onFeedbackSent(storedSize);
                }
                regular = stored;
            }
        }
        return regular;
    }

    /// {@return a minimal compound packet carrying the feedback stored for the next report, or the standalone packets
    /// carrying it under an [RtcpCompoundPolicy] with standalone feedback, or `null` when none is stored}: the queued
    /// feedback and the NACKs and key frame requests each receive stream has due. Called under the lock.
    private List<List<RtcpPacket>> storedFeedback(long now) {
        var nacks = new RtpReceiveStream.Work();
        for (var stream : receiveStreams) {
            stream.collectReportNacks(now, nacks);
        }
        var feedback = nacks.feedback();
        if (feedback.isEmpty() && pendingFeedback.isEmpty()) {
            return null;
        }
        if (standaloneFeedback) {
            var datagrams = new ArrayList<List<RtcpPacket>>();
            addStandalone(feedback, datagrams);
            addStandalone(pendingFeedback, datagrams);
            pendingFeedback.clear();
            return datagrams;
        }
        var compound = new ArrayList<RtcpPacket>(feedback.size() + pendingFeedback.size() + 2);
        compound.add(new ReceiverReport(feedbackSsrc(), List.of()));
        compound.add(SourceDescription.ofCname(feedbackSsrc(), cname));
        compound.addAll(feedback);
        compound.addAll(pendingFeedback);
        pendingFeedback.clear();
        return List.of(compound);
    }

    /// Sends what a tick collected outside the lock: the due BYEs, the regular reports, then each stream's feedback
    /// and delivery; rethrows the first failure of a report or a delivery once every report was sent and every work
    /// handed over.
    ///
    /// The regular reports leave before the deliveries because their DLSR and DLRR, and the send times the session
    /// keeps for its own SR and RRTR, are taken when the tick starts (RFC 3550 section 6.4.1, RFC 3611 section 4.5):
    /// the time a packet receiver takes would otherwise be counted as network round trip. The packets of a contributor
    /// that failed to write them are taken back out of the size the regular report was averaged with, so the RTCP
    /// bandwidth follows the bytes that left.
    ///
    /// @param regularMark the [RtcpScheduler#regularMark()] of the regular report, read when it was recorded
    private long finishTick(long next, List<List<RtcpPacket>> regular, long regularMark,
                            List<List<RtcpPacket>> byes,
                            List<Map.Entry<RtpReceiveStream, RtpReceiveStream.Work>> works) {
        if (!byes.isEmpty()) {
            awaitSendsInFlight();
        }
        for (var compound : byes) {
            try {
                sendBye(compound);
            } catch (IOException | RuntimeException exception) {
                LOGGER.log(Level.DEBUG, "could not send a delayed BYE", exception);
            }
        }
        // Every work is handed over before a failure, a receiver's Error included, is rethrown: the streams'
        // packets are not held back by it
        Throwable failure = null;
        var unsent = 0;
        for (var compound : regular) {
            byeLock.lock();
            try {
                if (fromLeftSource(compound)) {
                    LOGGER.log(Level.DEBUG, "dropped an RTCP report built before one of its sources left");
                } else {
                    try {
                        sendCompound(compound);
                    } finally {
                        // a contribution that failed was never sent, even when a later piece of the report throws
                        unsent += failedContributions(compound);
                    }
                }
            } catch (IOException exception) {
                LOGGER.log(Level.DEBUG, "could not send an RTCP report", exception);
            } catch (RuntimeException exception) {
                // The other datagrams of the report, other sources' reports among them, still leave
                if (failure == null) {
                    failure = exception;
                } else {
                    failure.addSuppressed(exception);
                }
            } finally {
                byeLock.unlock();
            }
        }
        if (unsent > 0) {
            lock.lock();
            try {
                rtcpScheduler.onRegularUnsent(regularMark, unsent);
            } finally {
                lock.unlock();
            }
        }
        for (var entry : works) {
            try {
                sendFeedbackQuietly(entry.getValue().feedback());
            } catch (RuntimeException exception) {
                LOGGER.log(Level.DEBUG, "could not send RTCP feedback", exception);
            }
            try {
                entry.getKey().deliver(entry.getValue());
            } catch (Throwable exception) {
                if (failure == null) {
                    failure = exception;
                } else {
                    failure.addSuppressed(exception);
                }
            }
        }
        timerDeadline = next;
        switch (failure) {
            case null -> {
                return next;
            }
            case RuntimeException exception -> throw exception;
            case Error error -> throw error;
            default -> throw new IllegalStateException(failure);
        }
    }

    /// Takes the BYEs whose reconsidered timer expired (RFC 3550 section 6.3.7: the interval is recomputed with
    /// the BYEs received meanwhile, and the BYE leaves only when the recomputed time has passed) and returns the
    /// next BYE deadline. Called under the lock.
    private long dueByes(long nowNanos, List<List<RtcpPacket>> out) {
        var next = Long.MAX_VALUE;
        for (var iterator = pendingByes.iterator(); iterator.hasNext(); ) {
            var pending = iterator.next();
            if (pending.dueNanos > nowNanos) {
                next = Math.min(next, pending.dueNanos);
                continue;
            }
            var reconsidered = pending.startNanos + rtcpScheduler.byeInterval(pending.byeMembers, pending.size);
            if (reconsidered > nowNanos) {
                pending.dueNanos = reconsidered;
                next = Math.min(next, reconsidered);
                continue;
            }
            iterator.remove();
            out.add(pending.compound);
        }
        return next;
    }

    /// Builds the regular compound packets: reports, source description, extended report, the contributors' packets
    /// and queued feedback, grouped as the [RtcpCompoundPolicy] says. Called under the lock.
    private List<List<RtcpPacket>> buildRegular(long now) {
        var blocks = new ArrayList<ReceptionReport>();
        for (var stream : receiveStreams) {
            stream.reportBlocks(now, blocks);
        }
        var ntp = NtpTime.fromInstant(wallClock.instant());
        var window = 2 * rtcpConfig.minimumInterval().toNanos();
        var compound = new ArrayList<RtcpPacket>();
        var reporters = new ArrayList<Long>();
        var first = true;
        for (var stream : sendStreams) {
            if (!stream.sentSince(now - window)) {
                continue;
            }
            var own = first ? List.copyOf(blocks.subList(0, Math.min(31, blocks.size()))) : List.<ReceptionReport>of();
            var report = stream.senderReport(ntp, now, own);
            if (report.isPresent()) {
                compound.add(report.get());
                reporters.add(stream.ssrc());
                if (first) {
                    blocks.subList(0, own.size()).clear();
                }
                first = false;
            }
        }
        if (compound.isEmpty()) {
            var own = List.copyOf(blocks.subList(0, Math.min(31, blocks.size())));
            blocks.subList(0, own.size()).clear();
            compound.add(new ReceiverReport(feedbackSsrc(), own));
            reporters.add(feedbackSsrc());
        } else {
            senderReportsSent.put(NtpTime.compact(ntp), now);
        }
        // Under per-source grouping every sender report but the first leads a compound packet of its own
        var datagrams = compoundPerSource && reporters.size() > 1
                ? perSourceCompounds(compound, reporters) : List.<List<RtcpPacket>>of();
        while (!blocks.isEmpty()) {
            var own = List.copyOf(blocks.subList(0, Math.min(31, blocks.size())));
            blocks.subList(0, own.size()).clear();
            compound.add(new ReceiverReport(feedbackSsrc(), own));
        }
        compound.add(describe(reporters.subList(0, Math.min(datagrams.isEmpty() ? 31 : 1, reporters.size())),
                compound));
        var xrBlocks = new ArrayList<ExtendedReport.Block>();
        if (rtcpConfig.extendedReports() && reporters.size() == 1 && compound.getFirst() instanceof ReceiverReport) {
            xrBlocks.add(new ExtendedReport.ReceiverReferenceTime(ntp));
            referenceTimesSent.put(NtpTime.compact(ntp), now);
        }
        var referenceTimes = members.takeReferenceTimes(MAX_DLRR_ENTRIES);
        if (!referenceTimes.isEmpty()) {
            var entries = new ArrayList<ExtendedReport.DlrrEntry>();
            for (var reference : referenceTimes) {
                entries.add(new ExtendedReport.DlrrEntry(reference.ssrc(), reference.ntpCompact(),
                        NtpTime.compactOfNanos(now - reference.arrivalNanos())));
            }
            xrBlocks.add(new ExtendedReport.Dlrr(entries));
        }
        if (!xrBlocks.isEmpty()) {
            compound.add(new ExtendedReport(feedbackSsrc(), xrBlocks));
        }
        List<List<RtcpPacket>> standalone = List.of();
        for (var index = 0; index < contributors.length; index++) {
            var contribution = contribution(index, now);
            if (contribution == null) {
                continue;
            }
            if (contribution.standalone()) {
                if (standalone.isEmpty()) {
                    standalone = new ArrayList<>();
                }
                standalone.add(List.of(contribution));
            } else {
                compound.add(contribution);
            }
        }
        regularReportCount++;
        var nacks = new RtpReceiveStream.Work();
        for (var stream : receiveStreams) {
            stream.collectReportNacks(now, nacks);
        }
        if (standaloneFeedback) {
            if (datagrams.isEmpty()) {
                datagrams = new ArrayList<>();
            }
            addStandalone(nacks.feedback(), datagrams);
            addStandalone(pendingFeedback, datagrams);
        } else {
            compound.addAll(nacks.feedback());
            compound.addAll(pendingFeedback);
        }
        pendingFeedback.clear();
        if (datagrams.isEmpty() && standalone.isEmpty()) {
            return List.of(compound);
        }
        var regular = new ArrayList<List<RtcpPacket>>(1 + datagrams.size() + standalone.size());
        regular.add(compound);
        regular.addAll(datagrams);
        regular.addAll(standalone);
        return regular;
    }

    /// Moves every sender report of `compound` but the first into a compound packet of its own, followed by the
    /// source description of its SSRC, for [RtcpCompoundPolicy.Grouping#SOURCE]. Called under the lock.
    ///
    /// @param compound  the compound packet, led by one sender report per reporter
    /// @param reporters the SSRC of each sender report, in order
    /// @return the compound packets of the second reporter onwards
    private List<List<RtcpPacket>> perSourceCompounds(List<RtcpPacket> compound, List<Long> reporters) {
        var compounds = new ArrayList<List<RtcpPacket>>(reporters.size());
        for (var index = 1; index < reporters.size(); index++) {
            var report = compound.get(index);
            compounds.add(List.of(report, describe(List.of(reporters.get(index)), List.of(report))));
        }
        compound.subList(1, reporters.size()).clear();
        return compounds;
    }

    /// {@return what the contributor at `index` adds to the report built at `now`, or `null` when it adds nothing or
    /// failed, which is logged}. Called under the lock.
    private ContributedRtcp contribution(int index, long now) {
        try {
            return ContributedRtcp.of(contributors[index], standaloneContributors[index], now, regularReportCount,
                    feedbackSsrc());
        } catch (RuntimeException exception) {
            LOGGER.log(Level.WARNING, "an RTCP report contributor failed", exception);
            return null;
        }
    }

    /// {@return the source description of a regular compound packet: the CNAME of each reporter and, for the media
    /// SSRC of a send stream, the MID of its m-section and the RID of its encoding, which tell the peer where the SSRC
    /// belongs without the header extensions of its packets}
    ///
    /// The identifiers are left out when `reports` and the description would not fit [#MAX_COMPOUND_BYTES] with
    /// them: the CNAME is the only item a compound packet must carry. Called under the lock.
    ///
    /// @param reporters the SSRCs to describe, at most 31
    /// @param reports   the reports the description follows
    /// @spec https://www.rfc-editor.org/rfc/rfc8843.html#section-15 RFC 8843 section 15: RTP/RTCP Extensions for Identification-Tag Transport
    /// @spec https://www.rfc-editor.org/rfc/rfc8852.html#section-3 RFC 8852 section 3: Usage of RtpStreamId and RepairedRtpStreamId in RTP and RTCP
    private SourceDescription describe(List<Long> reporters, List<RtcpPacket> reports) {
        var chunks = new ArrayList<SourceDescription.Chunk>(reporters.size());
        var identified = false;
        for (var ssrc : reporters) {
            var stream = sendStreamOf(ssrc);
            var items = new ArrayList<SourceDescription.Item>(3);
            items.add(SourceDescription.Item.cname(cname));
            if (stream != null && stream.ssrc() == ssrc) {
                var config = stream.config();
                if (fitsSdesItem(config.mid())) {
                    items.add(SourceDescription.Item.mid(config.mid()));
                }
                if (config.rid().isPresent() && fitsSdesItem(config.rid().get())) {
                    items.add(SourceDescription.Item.rtpStreamId(config.rid().get()));
                }
                identified |= items.size() > 1;
            }
            chunks.add(new SourceDescription.Chunk(ssrc, items));
        }
        var description = new SourceDescription(chunks);
        if (!identified) {
            return description;
        }
        var bytes = description.encodedLength();
        for (var report : reports) {
            bytes += report.encodedLength();
        }
        if (bytes <= MAX_COMPOUND_BYTES) {
            return description;
        }
        chunks.clear();
        for (var ssrc : reporters) {
            chunks.add(new SourceDescription.Chunk(ssrc, List.of(SourceDescription.Item.cname(cname))));
        }
        return new SourceDescription(chunks);
    }

    /// {@return whether an identifier is one an SDES item carries whole: not empty and at most 255 UTF-8 bytes, the
    /// most an item holds}
    private static boolean fitsSdesItem(String identifier) {
        return !identifier.isEmpty() && identifier.getBytes(StandardCharsets.UTF_8).length <= 255;
    }

    /// Wakes the timer thread, so it recomputes its deadline after a change that may have moved it earlier.
    void wakeTimer() {
        timerWakeUps.increment();
        if (timerThread != null) {
            LockSupport.unpark(timerThread);
        } else if (scheduledTimer != null) {
            scheduledTimer.wake();
        }
    }

    /// {@return the times a received packet or a change woke the timer, which a loss must not turn into one per
    /// packet}
    long timerWakeUps() {
        return timerWakeUps.sum();
    }

    private boolean timerDone() {
        lock.lock();
        try {
            return closed && pendingByes.isEmpty();
        } finally {
            lock.unlock();
        }
    }

    /// Runs the session's timers until [#close()] ends them through [#timerDone()].
    ///
    /// The interrupt status is cleared after each tick and never ends the loop: the session never interrupts this
    /// thread, and a status left set by a packet receiver the reorder delay released here would otherwise stop every
    /// later report, retry and release, and make each park return at once.
    private void runTimers() {
        while (!timerDone()) {
            long next;
            try {
                next = tick();
            } catch (RuntimeException exception) {
                LOGGER.log(Level.WARNING, "an RTP session timer failed", exception);
                next = clock.nanos() + 100_000_000L;
            }
            Thread.interrupted();
            if (timerDone()) {
                return;
            }
            // A deadline at or before now, Long.MIN_VALUE included, runs at once: next - now would overflow for it
            var now = clock.nanos();
            if (next > now) {
                var wait = next - now;
                LockSupport.parkNanos(this, wait > 0 ? Math.min(wait, 1_000_000_000L) : 1_000_000_000L);
            }
        }
    }

    /// Runs one tick of the session's timers as a task of the runtime's scheduler and arms the next one, the
    /// scheduled counterpart of [#runTimers()].
    private void runScheduledTick() {
        if (timerDone()) {
            return;
        }
        long next;
        try {
            next = tick();
        } catch (RuntimeException exception) {
            LOGGER.log(Level.WARNING, "an RTP session timer failed", exception);
            next = clock.nanos() + 100_000_000L;
        }
        if (!timerDone()) {
            scheduledTimer.wakeAt(next == Long.MIN_VALUE ? clock.nanos() : next);
        }
    }

    @Override
    public String toString() {
        return "RtpSession[cname=" + cname + ", send=" + sendStreams.size() + ", receive=" + receiveStreams.size()
                + (closed ? ", closed" : "") + "]";
    }

    /// Builds an [RtpSession]; every setting has a default.
    public static final class Builder {
        private final SessionTransport transport;
        private MonotonicClock clock;
        private InstantSource wallClock;
        private OutgoingPacketScheduler scheduler = OutgoingPacketScheduler.immediate();
        private TransportFeedbackObserver feedbackObserver;
        private CongestionController congestionController;
        private CongestionControllerFactory congestionFactory;
        private CongestionConfig congestionConfig;
        private Consumer<? super PacketArrival> arrivalObserver;
        private Consumer<? super UnsignaledStream> unsignaledStreamListener = _ -> {
        };
        private Consumer<? super RtcpPacket> rtcpListener = _ -> {
        };
        private Consumer<? super SsrcChange> ssrcChangedListener = _ -> {
        };
        private RtcpConfig rtcp = RtcpConfig.webrtc();
        private RtcpCodecRegistry rtcpCodecs = RtcpCodecRegistry.empty();
        private final List<RtcpReportContributor> contributors = new ArrayList<>();
        private String cname;
        private long localSsrc = -1;
        private long feedbackSenderSsrc = -1;
        private CollisionPolicy collisionPolicy = CollisionPolicy.rfc3550();
        private HeaderExtensionMap extensions = HeaderExtensionMap.empty();
        private ThreadFactory threadFactory;
        private Scheduler timerScheduler;
        private ParleyRuntime runtime;
        private RandomGenerator random = new SplittableRandom();
        private boolean manualTimers;

        private Builder(SessionTransport transport) {
            this.transport = transport;
        }

        /// Sets the clock every time is measured with; by default the runtime's clock, or the system's monotonic clock
        /// without a runtime.
        ///
        /// @param clock the clock
        /// @return this builder
        public Builder clock(MonotonicClock clock) {
            this.clock = Objects.requireNonNull(clock, "clock cannot be null");
            return this;
        }

        /// Sets the wall clock sender reports and reference times are stamped with; by default the runtime's wall
        /// clock, or the system clock without a runtime.
        ///
        /// @param wallClock the wall clock
        /// @return this builder
        public Builder wallClock(InstantSource wallClock) {
            this.wallClock = Objects.requireNonNull(wallClock, "wallClock cannot be null");
            return this;
        }

        /// Sets the scheduler outgoing packets go through; by default [OutgoingPacketScheduler#immediate()].
        ///
        /// @param scheduler the scheduler, which the session gives its padding source
        /// @return this builder
        public Builder scheduler(OutgoingPacketScheduler scheduler) {
            this.scheduler = Objects.requireNonNull(scheduler, "scheduler cannot be null");
            return this;
        }

        /// Sets the observer of sent packets and congestion feedback; none by default.
        ///
        /// @param observer the observer
        /// @return this builder
        public Builder feedbackObserver(TransportFeedbackObserver observer) {
            this.feedbackObserver = Objects.requireNonNull(observer, "observer cannot be null");
            return this;
        }

        /// Sends through `controller`: its [CongestionController#pacer()] becomes the session's scheduler and the
        /// controller its feedback observer, so it sees every sent packet and every piece of congestion feedback.
        /// The session does not close a controller given here; it replaces one set with
        /// [#congestionController(CongestionControllerFactory, CongestionConfig)].
        ///
        /// A controller is the session's scheduler and observer, so [#build()] refuses a builder also given a
        /// [#scheduler(OutgoingPacketScheduler)] or a [#feedbackObserver(TransportFeedbackObserver)].
        ///
        /// @param controller the controller, the built-in one or the application's own, which reads the session's
        ///                   clock
        /// @return this builder
        public Builder congestionController(CongestionController controller) {
            this.congestionController = Objects.requireNonNull(controller, "controller cannot be null");
            this.congestionFactory = null;
            this.congestionConfig = null;
            return this;
        }

        /// Sends through a controller the session creates from `factory` when it is built, and closes with the
        /// session; it replaces one set with [#congestionController(CongestionController)].
        ///
        /// The factory is given `config` with the session's clock in place of [MonotonicClock#system()], and, when
        /// the builder has a [#runtime(ParleyRuntime)], with the runtime's settings in place of the other defaults,
        /// as [CongestionConfig#withRuntime(ParleyRuntime)] applies them. The controller is the session's scheduler
        /// and observer, so [#build()] refuses a builder also given a [#scheduler(OutgoingPacketScheduler)] or a
        /// [#feedbackObserver(TransportFeedbackObserver)].
        ///
        /// @param factory the factory, such as [CongestionControllerFactory#gcc()] or the application's own
        /// @param config  the configuration given to the factory, listeners included
        /// @return this builder
        public Builder congestionController(CongestionControllerFactory factory, CongestionConfig config) {
            this.congestionFactory = Objects.requireNonNull(factory, "factory cannot be null");
            this.congestionConfig = Objects.requireNonNull(config, "config cannot be null");
            this.congestionController = null;
            return this;
        }

        /// Sets the observer of every incoming RTP packet's arrival, called on the transport's reader thread before
        /// the packet is routed; none by default. An observer that throws is logged and the packet is still routed,
        /// so a broken observer loses only what it measures, never the media.
        ///
        /// @param observer the observer
        /// @return this builder
        public Builder arrivalObserver(Consumer<? super PacketArrival> observer) {
            this.arrivalObserver = Objects.requireNonNull(observer, "observer cannot be null");
            return this;
        }

        /// Sets the listener told of incoming SSRCs no receive stream claims; it may create a receive stream for one,
        /// after which the packet that triggered the report is routed again. Each SSRC is reported at most once a
        /// second. None by default.
        ///
        /// @param listener the listener, called on the transport's reader thread
        /// @return this builder
        public Builder unsignaledStreamListener(Consumer<? super UnsignaledStream> listener) {
            this.unsignaledStreamListener = Objects.requireNonNull(listener, "listener cannot be null");
            return this;
        }

        /// Sets the listener told of every received RTCP packet the session does not consume: application data,
        /// BYEs, unknown packets, the [CustomRtcp] packets that carry neither a NACK nor a PLI, and REMB,
        /// transport-wide or RFC 8888 feedback when no feedback observer was given.
        /// It is also told of each sender report of a remote source, after the session applied it, so the receive
        /// stream's [RtpReceiveStream#senderClock()] already holds the report's mapping. None by default.
        ///
        /// @param listener the listener, called on the transport's reader thread
        /// @return this builder
        public Builder rtcpListener(Consumer<? super RtcpPacket> listener) {
            this.rtcpListener = Objects.requireNonNull(listener, "listener cannot be null");
            return this;
        }

        /// Sets the listener told when a local SSRC changes after a collision or
        /// [RtpSendStream#changeSsrc(long)]. None by default.
        ///
        /// @param listener the listener, called on the thread that detected the change, after the session's lock
        ///                 was released
        /// @return this builder
        public Builder ssrcChangedListener(Consumer<? super SsrcChange> listener) {
            this.ssrcChangedListener = Objects.requireNonNull(listener, "listener cannot be null");
            return this;
        }

        /// Sets the RTCP timing and shape; [RtcpConfig#webrtc()] by default.
        ///
        /// @param rtcp the configuration
        /// @return this builder
        public Builder rtcp(RtcpConfig rtcp) {
            this.rtcp = Objects.requireNonNull(rtcp, "rtcp cannot be null");
            return this;
        }

        /// Sets the decoders of the received RTCP packets Parley does not model; [RtcpCodecRegistry#empty()] by
        /// default, which keeps them as [UnknownRtcp].
        ///
        /// A packet a decoder turns into a [CustomRtcp] reaches the [#rtcpListener(Consumer)] unless it carries a NACK
        /// or a PLI ([CustomRtcp#asNack()], [CustomRtcp#asPictureLossIndication()]), which the session acts on as on
        /// the built-in packet; the [#feedbackObserver(TransportFeedbackObserver)] sees it either way.
        ///
        /// @param registry the decoders
        /// @return this builder
        public Builder rtcpCodecs(RtcpCodecRegistry registry) {
            this.rtcpCodecs = Objects.requireNonNull(registry, "registry cannot be null");
            return this;
        }

        /// Adds a contributor of RTCP packets to every regular report; none by default. Each call adds one, and the
        /// contributors are asked in the order they were added.
        ///
        /// @param contributor the contributor
        /// @return this builder
        public Builder reportContributor(RtcpReportContributor contributor) {
            contributors.add(Objects.requireNonNull(contributor, "contributor cannot be null"));
            return this;
        }

        /// Sets the canonical name; a random 16-character name by default, as browsers generate one per
        /// connection.
        ///
        /// @param cname the canonical name
        /// @return this builder
        public Builder cname(String cname) {
            this.cname = Objects.requireNonNull(cname, "cname cannot be null");
            return this;
        }

        /// Sets the SSRC used for reports and feedback while the session has no send stream; random by default.
        ///
        /// @param localSsrc an unsigned 32-bit value
        /// @return this builder
        public Builder localSsrc(long localSsrc) {
            SessionChecks.ssrc(localSsrc, "localSsrc");
            this.localSsrc = localSsrc;
            return this;
        }

        /// Sets the SSRC the session sends its NACK, PLI and FIR messages from, apart from the SSRC of its reports;
        /// by default those messages come from the SSRC of the reports.
        ///
        /// The session sends no RTP from it and never treats a remote packet carrying it as a collision, so several
        /// participants may send their feedback from one agreed SSRC. A send stream cannot use it, nor can
        /// [#localSsrc(long)]; [#build()] refuses a builder that names it as the local SSRC.
        ///
        /// @param feedbackSenderSsrc an unsigned 32-bit value
        /// @return this builder
        public Builder feedbackSenderSsrc(long feedbackSenderSsrc) {
            SessionChecks.ssrc(feedbackSenderSsrc, "feedbackSenderSsrc");
            this.feedbackSenderSsrc = feedbackSenderSsrc;
            return this;
        }

        /// Sets what the session does when a remote packet carries one of its own SSRCs;
        /// [CollisionPolicy#rfc3550()] by default.
        ///
        /// @param policy the policy
        /// @return this builder
        public Builder collisionPolicy(CollisionPolicy policy) {
            this.collisionPolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets the header extension ids of the BUNDLE group, which the demultiplexer reads MID, RID and the
        /// transport-wide sequence number with; none by default. Its [layout][HeaderExtensionMap#layout()] frames the
        /// header extension of every packet the session receives, and of every packet a receive stream rebuilds from
        /// RTX, FEC or its packet transform, whatever layout the stream's own map names; its roles name the elements
        /// the arrival observer reads.
        ///
        /// @param extensions the extension ids, framing and roles
        /// @return this builder
        public Builder extensions(HeaderExtensionMap extensions) {
            this.extensions = Objects.requireNonNull(extensions, "extensions cannot be null");
            return this;
        }

        /// Sets the factory of the timer thread; by default the runtime's [ParleyThreadRole#TIMER] role, or virtual
        /// threads named `parley-rtp-N` without a runtime.
        ///
        /// @param threadFactory the factory
        /// @return this builder
        public Builder threadFactory(ThreadFactory threadFactory) {
            this.threadFactory = Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
            return this;
        }

        /// Sets the scheduler the session runs its timers on (reports, feedback, retransmission requests, the
        /// release of packets the reorder delay holds, membership timeouts) instead of a timer thread of its own;
        /// it wins over the runtime's [scheduler][ParleyRuntime#scheduler()].
        ///
        /// The scheduler should read the session's [clock][#clock(MonotonicClock)]. The session never closes it, and
        /// cancels its own tasks when it closes.
        ///
        /// @param scheduler the scheduler
        /// @return this builder
        public Builder timerScheduler(Scheduler scheduler) {
            this.timerScheduler = Objects.requireNonNull(scheduler, "scheduler cannot be null");
            return this;
        }

        /// Sets the runtime the session takes its clock, its wall clock, its [scheduler][ParleyRuntime#scheduler()]
        /// and the factory of its timer thread (the [ParleyThreadRole#TIMER] role) from; with a scheduler the session
        /// starts no timer thread.
        ///
        /// A [#clock(MonotonicClock)], [#wallClock(InstantSource)], [#threadFactory(ThreadFactory)] or
        /// [#timerScheduler(Scheduler)] set on this builder wins over the runtime's, whatever the order of the calls.
        ///
        /// @param runtime the runtime
        /// @return this builder
        public Builder runtime(ParleyRuntime runtime) {
            this.runtime = Objects.requireNonNull(runtime, "runtime cannot be null");
            return this;
        }

        Builder random(RandomGenerator random) {
            this.random = random;
            return this;
        }

        Builder manualTimers() {
            this.manualTimers = true;
            return this;
        }

        /// {@return the session, receiving from its transport and running its timer}
        ///
        /// A congestion controller factory is called here, after the builder's settings were checked.
        ///
        /// @throws IllegalArgumentException if the local SSRC is the feedback sender SSRC
        /// @throws IllegalStateException    if a congestion controller was set beside a scheduler or a feedback
        ///                                  observer
        public RtpSession build() {
            return new RtpSession(this);
        }
    }
}
