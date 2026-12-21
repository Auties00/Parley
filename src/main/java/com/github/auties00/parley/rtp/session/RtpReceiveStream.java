package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.SequenceUnwrapper;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.fec.FecDecoder;
import com.github.auties00.parley.rtp.fec.FecFormat;
import com.github.auties00.parley.rtp.fec.Red;
import com.github.auties00.parley.rtp.fec.Rtx;
import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.function.UnaryOperator;

/// One incoming RTP stream of a session: the packets the session's demultiplexer routes to it, repaired and ordered
/// as its [ReceiveStreamConfig] negotiated.
///
/// The stream unwraps RTX, decodes RED, recovers lost packets from ULPFEC, FlexFEC or a custom [FecScheme], drops
/// duplicates, keeps the RFC 3550 reception statistics its receiver reports carry, sends NACKs for gaps as its
/// [NackPolicy] says (by default again after each round trip, up to the retry limit, after which the packet is given
/// up) and falls back to a key frame request when its [KeyFrameEscalationPolicy] says (by default when a gap is too
/// large to NACK). Its packet receiver sees media packets in sequence order; a packet recovered after later ones were
/// delivered is delivered late, and with a non-zero reorder delay packets after a gap are held that long for the
/// missing ones. Its
/// [empty packet receiver][#setEmptyPacketReceiver(IntConsumer)] learns the sequence numbers of the packets on the
/// media SSRC that carry no media (ULPFEC in RED, padding only), so a jitter buffer counts them as frame boundaries
/// rather than losses.
///
/// The session routes packets to a stream from the moment it creates it, and a packet routed to it counts as
/// received whether or not a receiver takes it. The receivers passed to
/// [RtpSession#createReceiveStream(ReceiveStreamConfig, Consumer, IntConsumer)] or
/// [RtpSession#replaceReceiveStream(RtpReceiveStream, ReceiveStreamConfig, Consumer, IntConsumer)] take the very
/// first packet; a stream replaced without receivers keeps those of the stream it replaces, and one created without
/// them discards what it receives until [#setPacketReceiver(Consumer)] and [#setEmptyPacketReceiver(IntConsumer)]
/// install them.
///
/// # Threading
///
/// Every method is thread-safe. The packet receiver and the empty packet receiver are called on the transport's
/// reader thread (or the session's timer thread, for packets released by the reorder delay), one call at a time and
/// in the order the stream released the packets, whichever thread released them; the empty sequence numbers a packet
/// released go before the media packets it released. Packets still waiting for their turn when the session closes
/// are dropped.
///
/// # Source changes
///
/// The stream follows one media SSRC at a time: the signaled one, else the first it receives. Another SSRC the
/// session routes to it (by its MID, say) replaces it once the peer sent a BYE for the current one or the current one
/// has been silent for half a second, as after the sender resolved an SSRC collision; the sequence, loss, NACK, FEC
/// and sender-report state then start afresh, and so do the counters [#statistics()] reports, which webrtc-stats
/// ties to one SSRC. Until then packets on the other SSRC are discarded.
///
/// # Transforms
///
/// A [packet transform][#setPacketTransform(FrameTransform)] changes each media packet's payload in place before the
/// receiver sees it, such as a per-packet decryption: the receiver gets a packet with the same header and the
/// transformed payload, without padding, and a packet the transform drops is never delivered (it still counts as
/// received, and [#transformDrops()] counts it).
///
/// # Reconfiguration
///
/// [#reconfigure(UnaryOperator)] changes the reorder delay, the [NackPolicy] (except its list size) and the
/// [KeyFrameEscalationPolicy] of the running stream, from any thread and atomically: the next packet and the next
/// timer run see every new value. Everything else in the [ReceiveStreamConfig] is fixed for the stream's life: the
/// MID, RID and SSRCs bind it to its source, and the payload types, extensions, FEC and feedback mechanisms were
/// negotiated; changing them is
/// [RtpSession#replaceReceiveStream(RtpReceiveStream, ReceiveStreamConfig)].
///
/// # Ownership
///
/// A packet handed to the receiver may be a view of the transport's receive buffer, or of a buffer the stream reuses
/// for the next packet: it is valid only during the call, and [RtpPacket#copy()] keeps it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
/// @spec https://www.rfc-editor.org/rfc/rfc5104.html RFC 5104: Codec Control Messages in the RTP Audio-Visual Profile with Feedback (AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
/// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
/// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
public final class RtpReceiveStream {
    /// The sequence numbers remembered as delivered, to drop duplicates.
    static final int DELIVERED_WINDOW = 2048;
    /// The most packets held by the reorder delay; more release the oldest gap.
    static final int MAX_HELD = 512;
    /// The most sequence numbers a RED block's placement looks through on each side of its place for a packet the
    /// stream took: more than any redundancy distance a sender uses, and small enough that a packet of hundreds of
    /// redundant blocks costs about as much as an ordinary one.
    static final int RED_PLACEMENT_SCAN = 32;
    /// How long the media SSRC must be silent before another SSRC routed to the stream replaces it: longer than the
    /// packet interval of any live source, the 400 ms of Opus DTX comfort noise included, so two sources the
    /// demultiplexer sends to one stream never take turns.
    static final long SSRC_SWITCH_SILENCE_NANOS = 500_000_000L;
    /// The offset in a `video-timing` value of its pacer exit delta: the bytes from there on (the pacer exit and the
    /// two network timestamps) are written by a libwebrtc pacer and SFUs after the FEC was computed.
    static final int VIDEO_TIMING_PACER_EXIT_OFFSET = 7;

    /// How far behind the newest packet's RTP timestamp, in seconds, a packet the reception statistics take for a
    /// restart of the sequence may lie and still be taken as late: far longer than any reordering, while a restarted
    /// source's timestamps fall this close behind the newest one only by chance.
    static final int LATE_PACKET_SECONDS = 10;

    private final RtpSession session;
    /// The settings, replaced whole by [#reconfigure(UnaryOperator)] under the session lock.
    private volatile ReceiveStreamConfig config;
    /// The shortest time between two key frame requests, from the configuration's escalation policy; guarded by the
    /// session lock.
    private long keyFrameIntervalNanos;
    /// Whether a gap too large to track asks for a key frame; guarded by the session lock.
    private boolean escalateOnOverflow;
    /// Whether a packet whose retries ran out asks for a key frame; guarded by the session lock.
    private boolean escalateOnGiveUp;
    /// The request the stream sends on its own, or `null` when its feedback did not negotiate the one the policy
    /// names; guarded by the session lock.
    private KeyFrameMethod escalationMethod;
    private final OptionalInt transportSequenceId;
    private final OptionalInt absSendTimeId;
    private final OptionalInt toffsetId;
    private final OptionalInt videoTimingId;
    /// The id of the element a sender's stamper writes at send time, which FEC protects as zero.
    private final OptionalInt stampedId;
    /*
     * The FEC and RED settings of the configuration, resolved once: every received packet asks for them, so they
     * are plain ints rather than optional chains.
     */
    /// The repair SSRC of FlexFEC or a custom FEC scheme, or `-1` without either.
    private final long flexfecSsrc;
    /// The repair payload type of FlexFEC or a custom FEC scheme, or `-1` without either.
    private final int flexfecPayloadType;
    /// The RED payload type, of RED audio or of ULPFEC, or `-1` without RED.
    private final int redPayloadType;
    /// The ULPFEC payload type inside RED, or `-1` without ULPFEC.
    private final int ulpfecPayloadType;
    private final ReentrantLock deliveryLock = new ReentrantLock();

    /// The transform of each media packet's payload before delivery.
    private volatile FrameTransform packetTransform = FrameTransform.NONE;

    /// The packets the transform dropped, guarded by [#deliveryLock].
    private long transformDrops;

    /// The bytes each packet is transformed in, its header first, grown on demand and reused, guarded by
    /// [#deliveryLock].
    private byte[] transformScratch = new byte[0];

    /// A writable buffer over [#transformScratch], handed to the transform.
    private ByteBuffer transformBuffer = ByteBuffer.wrap(transformScratch);
    /// Signalled when a delivery turn ends, for the thread whose turn is next.
    private final Condition deliveryTurn = deliveryLock.newCondition();
    /// The turn the next work with deliveries takes, assigned under the session lock in the order the session
    /// produced the work.
    private long nextTurn;
    /// The turn being delivered, guarded by the delivery lock.
    private long servedTurn;
    /// The turns after [#servedTurn] whose work was abandoned, so the turn passes over them; guarded by the delivery
    /// lock.
    private final TreeSet<Long> abandonedTurns = new TreeSet<>();
    /// Whether the session closed, so no delivery waits for its turn any more; guarded by the delivery lock.
    private boolean deliveryClosed;
    /// The stream this one continues while it may still deliver work sealed before the continuation, which every
    /// delivery of this stream waits for, so the two never call a receiver together or out of order; `null` without
    /// one or once that work is delivered.
    private volatile RtpReceiveStream predecessor;
    /// The turns [#predecessor] had sealed when this stream continued it.
    private long predecessorTurns;
    private volatile Consumer<? super RtpPacket> receiver = packet -> {
    };
    /// The receiver of the sequence numbers that carried no media.
    private volatile IntConsumer emptyPacketReceiver = sequence -> {
    };

    private long mediaSsrc;
    /// When the last media packet on [#mediaSsrc] arrived, or when the stream was created for a signaled SSRC not
    /// heard yet; [Long#MIN_VALUE] before either.
    private long lastMediaSsrcNanos = Long.MIN_VALUE;
    /// Whether the peer sent a BYE for [#mediaSsrc] and no media packet of it arrived since, so the next SSRC routed
    /// to the stream replaces it at once.
    private boolean mediaSsrcEnded;
    /// How many times another SSRC replaced the media SSRC.
    private long ssrcChanges;
    /// The unwrapped sequence number of the first media packet on [#mediaSsrc], or [Long#MIN_VALUE] before it.
    private long sourceFirstSequence = Long.MIN_VALUE;
    /// The highest unwrapped sequence number received on [#mediaSsrc].
    private long sourceHighestSequence = Long.MIN_VALUE;
    private long rtxSsrc;
    /// The RFC 3550 state of the current media SSRC, replaced when the SSRC changes.
    private ReceptionStatistics statistics = new ReceptionStatistics();
    /// The RTX packets restored and passed on for the current source, which the media packet count includes, as
    /// webrtc-stats counts retransmissions among the packets received; the RFC 3550 statistics leave them out.
    private long retransmissionsReceived;
    /// The reception state of the RTX SSRC, which receiver reports cover beside the media SSRC, or `null` before
    /// the first RTX packet.
    private RepairSource rtxSource;
    /// The reception state of the FlexFEC SSRC, or `null` before the first FlexFEC packet on an SSRC of its own.
    private RepairSource fecSource;
    private SequenceUnwrapper unwrapper = SequenceUnwrapper.forSequenceNumbers();
    /// The NACK state, or `null` without NACK; replaced only when the stream continues another one.
    private NackTracker nack;
    private FecDecoder fecDecoder;
    /// The decoder of a custom FEC scheme ([FecConfig.Custom]) for the media SSRC, or `null`; replaced with the
    /// numbering, like [#fecDecoder].
    private CustomFecReception customFec;
    /// The block layout of the RED packet being dispatched, reused for every RED packet of the stream; guarded by
    /// the session lock.
    private final Red.Layout redLayout = new Red.Layout();
    /// The delivered sequence numbers by `sequence mod DELIVERED_WINDOW`, [Long#MIN_VALUE] for an empty slot: an
    /// unwrapped sequence number can be negative, so no small value can mark one.
    private final long[] delivered = emptyWindow();
    /// The unwrapped sequence numbers the stream asked the sender to retransmit, by `sequence mod DELIVERED_WINDOW`,
    /// [Long#MIN_VALUE] for an empty slot. A packet counts as a retransmission only when it repeats one of them, as
    /// the sender counts only the packets it resends in answer to a NACK: its bandwidth probes are RTX copies of
    /// packets already sent, often already here.
    private final long[] nacked = emptyWindow();
    private long highestDelivered = Long.MIN_VALUE;
    /// The packets held by the reorder delay, by unwrapped sequence number, each with its arrival.
    private final TreeMap<Long, Held> held = new TreeMap<>();
    private long nextExpected = Long.MIN_VALUE;
    /// The RTP timestamp distance between two consecutive packets, last seen; `0` before any.
    private long packetTicks;
    /// The newest unwrapped sequence number [#packetTicks] was learned at, or [Long#MIN_VALUE] before any.
    private long lastTimingSequence = Long.MIN_VALUE;
    /// The RTP timestamp of [#lastTimingSequence].
    private long lastTimingTimestamp;
    /// The unwrapped sequence numbers of the packets the stream took, by `sequence mod DELIVERED_WINDOW`,
    /// [Long#MIN_VALUE] for an empty slot, with their RTP timestamps in [#seenTimestamps]: what a RED block's
    /// placement is checked against.
    private final long[] seen = emptyWindow();
    /// The RTP timestamps of the sequence numbers in [#seen], slot by slot.
    private final long[] seenTimestamps = new long[DELIVERED_WINDOW];
    /// The arrival of the earliest packet still held, or [Long#MIN_VALUE] when none is: when the reorder delay
    /// next runs out.
    private long heldSinceNanos = Long.MIN_VALUE;
    private int firSequence;
    private long lastKeyFrameRequestNanos = Long.MIN_VALUE;
    /// The newest unwrapped sequence number when retransmission gave up while a key frame request made less than the
    /// escalation policy's interval earlier held the fallback back, or [Long#MIN_VALUE] when no fallback waits: the
    /// request goes out once the interval runs out, unless a key frame starting after this number arrives or is
    /// requested first.
    private long keyFrameNeededAfter = Long.MIN_VALUE;

    /// The clock rate of the media payload type the stream last received, in hertz: the unit of the RTP timestamps
    /// of its sender reports and of its jitter. A stream negotiates payload types of several rates (Opus at 48 kHz
    /// beside G.711 at 8 kHz), and only the one in use describes its timestamps.
    private int mediaClockRate;
    private NtpRtpMapping senderClock;
    private long lastSenderReport;
    private long lastSenderReportArrival;
    private SenderReport lastSr;
    /// The sender report before [#lastSr] and its arrival, which a snapshot taken as of a moment before the last one
    /// arrived reports instead.
    private SenderReport priorSr;
    private long priorSrArrival;
    private long senderReports;

    private long bytesReceived;
    private long headerBytesReceived;
    private long lastPacketNanos = Long.MIN_VALUE;
    private long duplicated;
    private long discarded;
    private long retransmittedPackets;
    private long retransmittedBytes;
    private long fecPackets;
    private long fecBytes;
    /// The FEC packets whose payload no recovery used, besides those the current [#fecDecoder] counts: received
    /// without a decoder, counted or held by a decoder a configuration change or a sequence restart replaced, or
    /// whose recovered packet was dropped as a duplicate or too late.
    private long fecDiscarded;
    private long recovered;
    private long nackCount;
    private long pliCount;
    private long firCount;
    private long receiverRttNanos = -1;
    /// The sum of the round-trip times measured as a receiver, in nanoseconds; guarded by the session lock.
    private long totalReceiverRttNanos;
    /// How many round-trip times were measured as a receiver; guarded by the session lock.
    private long receiverRttMeasurements;

    RtpReceiveStream(RtpSession session, ReceiveStreamConfig config) {
        this.session = session;
        this.config = config;
        this.mediaClockRate = config.defaultClockRate();
        this.transportSequenceId = config.extensions().idOf(config.extensions().transportSequenceUri());
        this.absSendTimeId = config.extensions().idOf(config.extensions().sendTimeUri());
        this.toffsetId = config.extensions().idOf(HeaderExtensionUris.TOFFSET);
        this.videoTimingId = config.extensions().idOf(HeaderExtensionUris.VIDEO_TIMING);
        this.stampedId = config.extensions().stampedUri().map(config.extensions()::idOf).orElse(OptionalInt.empty());
        var fec = config.fec().orElse(null);
        this.flexfecSsrc = RepairSsrcs.ssrcOf(config.fec());
        this.flexfecPayloadType = RepairSsrcs.payloadTypeOf(config.fec());
        this.ulpfecPayloadType = fec instanceof FecConfig.Ulpfec ulpfec ? ulpfec.ulpfecPayloadType() : -1;
        this.redPayloadType = config.redPayloadType().isPresent() ? config.redPayloadType().getAsInt()
                : fec instanceof FecConfig.Ulpfec ulpfec ? ulpfec.redPayloadType() : -1;
        this.mediaSsrc = config.ssrc().orElse(-1);
        this.rtxSsrc = config.rtxSsrc().orElse(-1);
        this.nack = config.feedback().contains(FeedbackMechanism.NACK) ? new NackTracker(config.nackPolicy())
                : null;
        applyEscalation(config);
        if (mediaSsrc >= 0) {
            lastMediaSsrcNanos = session.now();
            createFecDecoder();
        }
    }

    /// Takes the key frame escalation of `config`, the method only when its feedback negotiated it.
    private void applyEscalation(ReceiveStreamConfig config) {
        var escalation = config.keyFrameEscalation();
        this.keyFrameIntervalNanos = escalation.minInterval().toNanos();
        this.escalateOnOverflow = escalation.onOverflow();
        this.escalateOnGiveUp = escalation.onGiveUp();
        this.escalationMethod = escalation.method() == KeyFrameMethod.PLI
                ? config.feedback().contains(FeedbackMechanism.PLI) ? KeyFrameMethod.PLI : null
                : config.feedback().contains(FeedbackMechanism.FIR) ? KeyFrameMethod.FIR : null;
    }

    /// {@return the configuration in force, which [#reconfigure(UnaryOperator)] changes}
    public ReceiveStreamConfig config() {
        return config;
    }

    /// Changes the loss repair settings of the running stream: applies `update` to the settings in force and installs
    /// the result at once, as one change.
    ///
    /// The reorder delay, the [NackPolicy] except its list size, and the [KeyFrameEscalationPolicy] may change; every
    /// other setting is fixed for the stream's life. A shorter reorder delay releases the packets held longer than it
    /// at the session's next timer run, which it wakes; a longer one holds the packets after a later gap longer. A
    /// lower retry limit gives up, at its next retry, a packet already NACKed that often; a new round-trip multiplier
    /// times the next retry of every missing packet; a new reorder tolerance applies to the gaps not NACKed yet,
    /// counted from their arrival when the stream had a tolerance and from the change when it had none. The NACK list
    /// size is fixed because it sizes the tracker. A new escalation policy applies to the next loss, and its minimum
    /// interval to the next request. Calls from several threads are applied one after the other, each to the settings
    /// the previous one installed.
    ///
    /// @param update computes the new settings from the ones in force; called once, holding the session's lock, so
    ///               it must be quick and must not call back into the session
    /// @return the settings installed
    /// @throws IllegalArgumentException if the new settings change a fixed setting; nothing changes then
    public ReceiveStreamConfig reconfigure(UnaryOperator<ReceiveStreamConfig> update) {
        Objects.requireNonNull(update, "update cannot be null");
        ReceiveStreamConfig next;
        var lock = session.lock();
        lock.lock();
        try {
            var current = config;
            next = Objects.requireNonNull(update.apply(current), "update returned null");
            SessionChecks.fixed(next.mid().equals(current.mid()), "mid");
            SessionChecks.fixed(next.rid().equals(current.rid()), "rid");
            SessionChecks.fixed(next.ssrc().equals(current.ssrc()), "ssrc");
            SessionChecks.fixed(next.rtxSsrc().equals(current.rtxSsrc()), "rtxSsrc");
            SessionChecks.fixed(next.payloadTypes().equals(current.payloadTypes()), "payloadTypes");
            SessionChecks.fixed(next.rtxPayloadTypes().equals(current.rtxPayloadTypes()), "rtxPayloadTypes");
            SessionChecks.fixed(next.redPayloadType().equals(current.redPayloadType()), "redPayloadType");
            SessionChecks.fixed(next.fec().equals(current.fec()), "fec");
            SessionChecks.fixed(next.extensions().equals(current.extensions()), "extensions");
            SessionChecks.fixed(next.feedback().equals(current.feedback()), "feedback");
            SessionChecks.fixed(next.nackPolicy().maxListSize() == current.nackPolicy().maxListSize(),
                    "nackPolicy.maxListSize");
            config = next;
            if (nack != null) {
                nack.setPolicy(next.nackPolicy(), session.now());
            }
            applyEscalation(next);
        } finally {
            lock.unlock();
        }
        session.wakeTimer();
        return next;
    }

    /// Sets the receiver of the stream's media packets, replacing the previous one.
    ///
    /// @param receiver the receiver; see the class documentation for its thread and the lifetime of its argument
    public void setPacketReceiver(Consumer<? super RtpPacket> receiver) {
        this.receiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    /// {@return the receiver of the stream's media packets}
    Consumer<? super RtpPacket> packetReceiver() {
        return receiver;
    }

    /// {@return the receiver of the sequence numbers of the stream's packets that carry no media}
    IntConsumer emptyPacketReceiver() {
        return emptyPacketReceiver;
    }

    /// Sets the receiver of the sequence numbers of the stream's packets that carry no media, replacing the previous
    /// one: the ULPFEC packets carried in RED and the padding-only packets on the media SSRC, which take numbers in the
    /// media sequence space (a retransmission of one counts too). A frame assembler takes them as frame boundaries
    /// rather than losses ([com.github.auties00.parley.jitter.VideoFrameAssembler#insertEmpty(int)]).
    ///
    /// @param receiver the receiver of the 16-bit sequence numbers, called as the packet receiver is (see the class
    ///                 documentation)
    /// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
    public void setEmptyPacketReceiver(IntConsumer receiver) {
        this.emptyPacketReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    /// Asks the sender for a key frame unless the stream asked for one less than its escalation policy's interval
    /// ago (300 ms by default, [KeyFrameEscalationPolicy#minInterval()]), on its own or through this method or
    /// [#requestKeyFrame()]: the key frame the earlier request brings serves this one too, so an SFU
    /// passing on every request of its subscribers sends the publisher one, not one per packet held back. The request
    /// is sent whatever the stream's feedback negotiated.
    ///
    /// @param method whether to send a PLI or a FIR
    /// @return whether a request was sent
    /// @throws IOException          if the transport fails
    /// @throws IllegalStateException if a request is due but the media SSRC is neither signaled nor learned yet, or the
    ///                               session is closed
    /// @see #requestKeyFrameNow(KeyFrameMethod)
    public boolean requestKeyFrame(KeyFrameMethod method) throws IOException {
        Objects.requireNonNull(method, "method cannot be null");
        RtcpPacket packet;
        var lock = session.lock();
        lock.lock();
        try {
            session.checkOpen();
            var now = session.now();
            if (mediaSsrc >= 0 && lastKeyFrameRequestNanos != Long.MIN_VALUE
                    && now - lastKeyFrameRequestNanos < keyFrameIntervalNanos) {
                return false;
            }
            packet = keyFrameRequest(method, now).orElseThrow(() ->
                    new IllegalStateException("the media SSRC is not known yet"));
        } finally {
            lock.unlock();
        }
        session.sendFeedbackNow(List.of(packet));
        return true;
    }

    /// Asks the sender for a key frame now, however recently the stream asked for one and whatever its feedback
    /// negotiated. The request restarts the interval [#requestKeyFrame(KeyFrameMethod)] coalesces within.
    ///
    /// @apiNote Prefer [#requestKeyFrame(KeyFrameMethod)] for requests passed on from elsewhere, such as an SFU's
    ///          subscribers: one request per call can flood the sender while the key frame is on its way.
    /// @param method whether to send a PLI or a FIR
    /// @throws IOException          if the transport fails
    /// @throws IllegalStateException if the media SSRC is neither signaled nor learned yet, or the session is closed
    public void requestKeyFrameNow(KeyFrameMethod method) throws IOException {
        Objects.requireNonNull(method, "method cannot be null");
        RtcpPacket packet;
        var lock = session.lock();
        lock.lock();
        try {
            session.checkOpen();
            packet = keyFrameRequest(method, session.now()).orElseThrow(() ->
                    new IllegalStateException("the media SSRC is not known yet"));
        } finally {
            lock.unlock();
        }
        session.sendFeedbackNow(List.of(packet));
    }

    /// Asks the sender for a key frame by the method the stream's feedback negotiated: a PLI when it includes
    /// [FeedbackMechanism#PLI], else a FIR when it includes [FeedbackMechanism#FIR], else nothing, since a peer only
    /// acts on the feedback messages it agreed to receive. The request is coalesced as
    /// [#requestKeyFrame(KeyFrameMethod)] coalesces it.
    ///
    /// @return whether a request was sent
    /// @throws IOException          if the transport fails
    /// @throws IllegalStateException if a request is due but the media SSRC is neither signaled nor learned yet, or the
    ///                               session is closed
    public boolean requestKeyFrame() throws IOException {
        var method = negotiatedKeyFrameMethod();
        if (method.isEmpty()) {
            return false;
        }
        return requestKeyFrame(method.get());
    }

    /// {@return the key frame request the stream's feedback negotiated: PLI before FIR, or an empty optional when it
    /// negotiated neither}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-4.2 RFC 4585 section 4.2: RTCP Feedback Capability Attribute
    /// @spec https://www.rfc-editor.org/rfc/rfc5104.html#section-7.1 RFC 5104 section 7.1: Extension of the rtcp-fb Attribute
    private Optional<KeyFrameMethod> negotiatedKeyFrameMethod() {
        return config.feedback().contains(FeedbackMechanism.PLI) ? Optional.of(KeyFrameMethod.PLI)
                : config.feedback().contains(FeedbackMechanism.FIR) ? Optional.of(KeyFrameMethod.FIR)
                : Optional.empty();
    }

    /// Stops asking for the packets sent before a key frame the receiver has assembled, which a decoder starting
    /// from that key frame never needs.
    ///
    /// The stream cannot tell a key frame from the RTP packets alone, so the application's frame assembler reports
    /// one (the assemblers of this library report it through
    /// [com.github.auties00.parley.jitter.FeedbackSink#keyFrameReceived(int)]). Without the report, a packet lost
    /// before the key frame is NACKed until its retries run out.
    ///
    /// @param firstSequence the sequence number of the key frame's first packet, `0..65535`
    /// @throws IllegalArgumentException if `firstSequence` is out of range
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-6.2.1 RFC 4585 section 6.2.1: Generic NACK
    public void keyFrameReceived(int firstSequence) {
        if (firstSequence < 0 || firstSequence > 0xFFFF) {
            throw new IllegalArgumentException("firstSequence must be in 0..65535: " + firstSequence);
        }
        if (nack == null) {
            return;
        }
        var lock = session.lock();
        lock.lock();
        try {
            if (mediaSsrc >= 0) {
                var first = unwrapper.peek(firstSequence);
                nack.clearUpTo(first);
                if (keyFrameNeededAfter != Long.MIN_VALUE && first > keyFrameNeededAfter) {
                    keyFrameNeededAfter = Long.MIN_VALUE;
                }
            }
        } finally {
            lock.unlock();
        }
    }

    /// Asks the sender to retransmit packets now, whatever the stream's own NACKs.
    ///
    /// Numbers too many to fit one RTCP packet within the session's compound size go out as several NACKs.
    ///
    /// @param sequences the sequence numbers, `0..65535`, at least one
    /// @throws IOException             if the transport fails
    /// @throws IllegalArgumentException if `sequences` is empty or a number is out of range
    /// @throws IllegalStateException   if the media SSRC is neither signaled nor learned yet, or the session is closed
    public void requestRetransmission(List<Integer> sequences) throws IOException {
        Objects.requireNonNull(sequences, "sequences cannot be null");
        if (sequences.isEmpty()) {
            throw new IllegalArgumentException("sequences cannot be empty");
        }
        var values = new int[sequences.size()];
        var count = 0;
        for (var sequence : sequences) {
            values[count++] = Objects.requireNonNull(sequence, "sequences cannot contain null");
        }
        List<Nack> packets;
        var lock = session.lock();
        lock.lock();
        try {
            session.checkOpen();
            if (mediaSsrc < 0) {
                throw new IllegalStateException("the media SSRC is not known yet");
            }
            packets = Nack.split(session.feedbackMessageSsrc(), mediaSsrc, values, 0, count,
                    session.maxFeedbackBytes());
            nackCount += packets.size();
            markNacked(values, count);
        } finally {
            lock.unlock();
        }
        session.sendFeedbackNow(List.copyOf(packets));
    }

    /// {@return the mapping between the sender's wall clock and RTP timestamps from its last sender report}
    public Optional<NtpRtpMapping> senderClock() {
        var lock = session.lock();
        lock.lock();
        try {
            return Optional.ofNullable(senderClock);
        } finally {
            lock.unlock();
        }
    }

    /// {@return a snapshot of the stream's counters}
    public ReceiveStreamStatistics statistics() {
        return statistics(Long.MAX_VALUE);
    }

    /// {@return a snapshot of the stream's counters, with the remote sender as it stood at `asOfNanos`}
    ///
    /// The remote sender is the last sender report that arrived at or before `asOfNanos`, so a caller that stamps the
    /// snapshot at that moment never reports a sender report sent after it; the counters are read now. A sender
    /// report that arrived after `asOfNanos` while an earlier one did too is left out for that earlier one, and the
    /// remote sender is absent when every report the stream keeps arrived later.
    ///
    /// @param asOfNanos the moment, on the session's clock, the snapshot is stamped with; [Long#MAX_VALUE] for the
    ///                  last sender report whenever it arrived
    public ReceiveStreamStatistics statistics(long asOfNanos) {
        var lock = session.lock();
        lock.lock();
        try {
            var jitter = Duration.ofNanos(statistics.jitter() * 1_000_000_000L / mediaClockRate);
            var report = lastSr;
            var arrival = lastSenderReportArrival;
            var reports = senderReports;
            if (report != null && asOfNanos != Long.MAX_VALUE && arrival - asOfNanos > 0) {
                report = priorSr != null && priorSrArrival - asOfNanos <= 0 ? priorSr : null;
                arrival = priorSrArrival;
                reports--;
            }
            Optional<ReceiveStreamStatistics.RemoteSender> remote = report == null ? Optional.empty()
                    : Optional.of(new ReceiveStreamStatistics.RemoteSender(report.packetCount(), report.octetCount(),
                    NtpTime.toInstant(report.ntpTimestamp()), reports, arrival));
            return new ReceiveStreamStatistics(mediaSsrc < 0 ? OptionalLong.empty() : OptionalLong.of(mediaSsrc),
                    rtxSsrc < 0 ? OptionalLong.empty() : OptionalLong.of(rtxSsrc), config.mid(), config.rid(),
                    statistics.totalReceived() + retransmissionsReceived, bytesReceived,
                    headerBytesReceived,
                    statistics.totalLost(),
                    statistics.lastFractionLost(), jitter, duplicated, discarded, retransmittedPackets,
                    retransmittedBytes, fecPackets, fecBytes,
                    fecDiscarded + (fecDecoder == null ? 0 : fecDecoder.discardedCount()), fecSsrc(), recovered,
                    nackCount, pliCount, firCount,
                    lastPacketNanos == Long.MIN_VALUE ? OptionalLong.empty() : OptionalLong.of(lastPacketNanos),
                    remote, receiverRttNanos < 0 ? Optional.empty() : Optional.of(Duration.ofNanos(receiverRttNanos)),
                    Duration.ofNanos(totalReceiverRttNanos), receiverRttMeasurements);
        } finally {
            lock.unlock();
        }
    }

    long lastPacketNanos() {
        return lastPacketNanos;
    }

    /// {@return the repair SSRC, when FEC travels on its own SSRC}
    private OptionalLong fecSsrc() {
        return flexfecSsrc < 0 ? OptionalLong.empty() : OptionalLong.of(flexfecSsrc);
    }

    /// {@return the session the stream belongs to}
    RtpSession session() {
        return session;
    }

    /// {@return the media SSRC the stream follows: the signaled one, else the one its packets came from}
    OptionalLong mediaSsrc() {
        return mediaSsrc < 0 ? OptionalLong.empty() : OptionalLong.of(mediaSsrc);
    }

    boolean ownsSsrc(long ssrc) {
        return ssrc == mediaSsrc || ssrc == rtxSsrc || flexfecSsrc >= 0 && ssrc == flexfecSsrc;
    }

    /// {@return the route the demultiplexer uses for this stream}
    RtpDemuxer.Route<RtpReceiveStream> route() {
        var ssrcs = new java.util.HashSet<Long>();
        config.ssrc().ifPresent(ssrcs::add);
        config.rtxSsrc().ifPresent(ssrcs::add);
        var payloadTypes = new java.util.HashSet<>(config.payloadTypes().keySet());
        payloadTypes.addAll(config.rtxPayloadTypes().keySet());
        config.redPayloadType().ifPresent(payloadTypes::add);
        config.fec().ifPresent(fec -> {
            switch (fec) {
                case FecConfig.Ulpfec ulpfec -> {
                    payloadTypes.add(ulpfec.redPayloadType());
                    payloadTypes.add(ulpfec.ulpfecPayloadType());
                }
                case FecConfig.Flexfec flexfec -> {
                    payloadTypes.add(flexfec.payloadType());
                    ssrcs.add(flexfec.ssrc());
                }
                case FecConfig.Custom custom -> {
                    payloadTypes.add(custom.payloadType());
                    ssrcs.add(custom.ssrc());
                }
            }
        });
        return new RtpDemuxer.Route<>(this, config.mid(), config.rid(), ssrcs, payloadTypes);
    }

    /// {@return the framing the packets the stream rebuilds are read with: the session's, which every packet the
    /// stream receives was parsed with, so a rebuilt packet exposes the elements its original did}
    private ExtensionLayout layout() {
        return session.receiveLayout();
    }

    /// Replaces the FEC decoder after the session's framing changed, so the packets it recovers are read as the
    /// received ones are; the FEC packets the old decoder held are counted as discarded. Called under the session
    /// lock.
    void onLayoutChanged() {
        if (fecDecoder != null) {
            fecDiscarded += fecDecoder.discardedCount() + fecDecoder.pendingCount();
            fecDecoder = null;
            createFecDecoder();
        }
    }

    private void createFecDecoder() {
        switch (config.fec().orElse(null)) {
            case FecConfig.Ulpfec _ -> fecDecoder = new FecDecoder(FecFormat.ULPFEC, mediaSsrc, layout());
            case FecConfig.Flexfec flexfec -> fecDecoder = new FecDecoder(flexfec.draft03() ? FecFormat.FLEXFEC_03
                    : FecFormat.FLEXFEC, mediaSsrc, layout());
            case FecConfig.Custom custom -> customFec = new CustomFecReception(custom.scheme().newDecoder(mediaSsrc));
            case null -> {
            }
        }
    }

    /// What receiving one packet, or one timer tick, produced: packets to deliver in order and feedback to send,
    /// both handled after the session lock is released.
    ///
    /// The common outcome, one in-order packet and no feedback, allocates no list: the first delivery is held in a
    /// field and the lists are created only when needed.
    static final class Work {
        /// The first packet to deliver, or `null`.
        private RtpPacket first;
        /// The packets to deliver after `first`, or `null` before a second one.
        private List<RtpPacket> rest;
        /// The 16-bit sequence numbers without media to report, in `0..emptyCount`, or `null` before the first; kept
        /// across [#reset()], so reused work allocates it once.
        private int[] empty;
        /// The number of sequence numbers in [#empty].
        private int emptyCount;
        /// The feedback to send, or `null` before the first.
        private List<RtcpPacket> feedback;
        /// The stream's earliest timer deadline once the packet was handled, read under the session lock.
        private long nextDeadline = Long.MAX_VALUE;
        /// The delivery turn of the stream the work belongs to, or `-1` before [RtpReceiveStream#seal(Work)].
        private long turn = -1;

        /// Empties the work for another packet, once it was delivered or abandoned.
        void reset() {
            first = null;
            rest = null;
            emptyCount = 0;
            feedback = null;
            nextDeadline = Long.MAX_VALUE;
            turn = -1;
        }

        /// Records the stream's earliest timer deadline after the packet.
        void setNextDeadline(long nanos) {
            nextDeadline = nanos;
        }

        /// {@return the stream's earliest timer deadline after the packet, [Long#MAX_VALUE] for none}
        long nextDeadline() {
            return nextDeadline;
        }

        /// Adds a packet to deliver.
        void addDelivery(RtpPacket packet) {
            if (first == null) {
                first = packet;
            } else {
                if (rest == null) {
                    rest = new ArrayList<>(4);
                }
                rest.add(packet);
            }
        }

        /// Adds the sequence number of a packet that carries no media, to report.
        void addEmpty(int sequence) {
            if (empty == null) {
                empty = new int[4];
            } else if (emptyCount == empty.length) {
                empty = Arrays.copyOf(empty, emptyCount * 2);
            }
            empty[emptyCount++] = sequence;
        }

        /// {@return the number of sequence numbers without media to report}
        int emptyCount() {
            return emptyCount;
        }

        /// Adds feedback to send.
        void addFeedback(RtcpPacket packet) {
            if (feedback == null) {
                feedback = new ArrayList<>(2);
            }
            feedback.add(packet);
        }

        /// {@return whether there is nothing to deliver, nothing to report and nothing to send}
        boolean isEmpty() {
            return first == null && emptyCount == 0 && feedback == null;
        }

        /// {@return the feedback to send, possibly empty}
        List<RtcpPacket> feedback() {
            return feedback == null ? List.of() : feedback;
        }

        /// {@return the number of packets to deliver}
        int deliveryCount() {
            return first == null ? 0 : 1 + (rest == null ? 0 : rest.size());
        }

        /// {@return the packet to deliver at `index`, in order}
        RtpPacket delivery(int index) {
            return index == 0 ? first : rest.get(index - 1);
        }
    }

    private enum Origin {
        NETWORK, RETRANSMISSION, RECOVERED
    }

    /// Processes a packet routed to the stream. Called under the session lock on the reader thread.
    void receive(RtpPacket packet, long arrivalNanos, Work work) {
        lastPacketNanos = arrivalNanos;
        var payloadType = packet.payloadType();
        if (flexfecPayloadType >= 0 && (packet.ssrc() == flexfecSsrc
                || (payloadType == flexfecPayloadType && packet.ssrc() != mediaSsrc))) {
            if (packet.ssrc() != mediaSsrc) {
                fecSource = RepairSource.of(fecSource, packet.ssrc());
                fecSource.statistics.update(packet.sequence(), packet.timestamp(), arrivalNanos, mediaClockRate);
            }
            fecPackets++;
            fecBytes += packet.payloadLength();
            if (fecDecoder != null) {
                try {
                    for (var recoveredPacket : fecDecoder.addFec(packet)) {
                        recover(recoveredPacket, arrivalNanos, work);
                    }
                } catch (RtpFormatException exception) {
                    discarded++;
                }
            } else if (customFec != null) {
                var headerLength = packet.headerLength();
                var length = headerLength + packet.payloadLength();
                packet.backingBuffer().get(packet.offset(), customFec.scratch(length), 0, length);
                recoverCustom(customFec.addRepair(headerLength, length), arrivalNanos, work);
            } else {
                fecDiscarded++;
            }
            return;
        }
        var apt = config.rtxPayloadTypes().get(payloadType);
        if (apt != null) {
            rtxSsrc = packet.ssrc();
            rtxSource = RepairSource.of(rtxSource, rtxSsrc);
            rtxSource.statistics.update(packet.sequence(), packet.timestamp(), arrivalNanos, clockRateOf(apt));
            if (packet.payloadLength() < 2) {
                return;
            }
            if (mediaSsrc < 0) {
                discarded++;
                return;
            }
            try {
                var restored = Rtx.restore(packet, apt, mediaSsrc, layout());
                if (ssrcChanges > 0 && !retransmitsCurrentSource(restored.sequence())) {
                    discarded++;
                    return;
                }
                if (wasNacked(restored.sequence())) {
                    retransmittedPackets++;
                    // The RTX packet as it arrived, original sequence number and padding included, as the sender counts it
                    retransmittedBytes += packet.payloadLength();
                }
                retransmissionsReceived++;
                bytesReceived += packet.payloadLength();
                headerBytesReceived += packet.length() - packet.payloadLength();
                dispatch(restored, arrivalNanos, Origin.RETRANSMISSION, work);
            } catch (RtpFormatException exception) {
                discarded++;
            }
            return;
        }
        if (mediaSsrc < 0) {
            mediaSsrc = packet.ssrc();
            createFecDecoder();
        } else if (packet.ssrc() != mediaSsrc) {
            if (!mayReplaceMediaSsrc(arrivalNanos)) {
                discarded++;
                return;
            }
            replaceMediaSsrc(packet.ssrc(), work);
        } else if (mediaSsrcEnded) {
            resumeMediaSsrc();
        }
        lastMediaSsrcNanos = arrivalNanos;
        var unwrapped = unwrapper.peek(packet.sequence());
        if (sourceFirstSequence == Long.MIN_VALUE) {
            sourceFirstSequence = unwrapped;
        }
        sourceHighestSequence = Math.max(sourceHighestSequence, unwrapped);
        if (packet.payloadLength() == 0 && packet.paddingLength() > 0) {
            updateStatistics(packet, clockRateOf(payloadType), arrivalNanos, work);
            headerBytesReceived += packet.length();
            if (!outsideNumbering(unwrapper.peek(packet.sequence()))) {
                nackObserve(packet.sequence(), Origin.NETWORK, work, arrivalNanos);
                skip(unwrapper.unwrap(packet.sequence()), work);
            }
            return;
        }
        dispatch(packet, arrivalNanos, Origin.NETWORK, work);
    }

    /// {@return whether a media packet on another SSRC, which the demultiplexer routed here, replaces the media SSRC:
    /// the peer said goodbye to the current one, or it has been silent for [#SSRC_SWITCH_SILENCE_NANOS]}
    ///
    /// A sender changes its SSRC when it resolves a collision, and keeps the MID that routes its packets here; a peer
    /// that signals no `a=ssrc` is never renegotiated onto the new one, so the stream follows it.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-8.2 RFC 3550 section 8.2: Collision Resolution and Loop Detection
    /// @spec https://www.rfc-editor.org/rfc/rfc8843.html#section-9.2 RFC 8843 section 9.2: Associating RTP/RTCP Streams with the Correct SDP Media Description
    private boolean mayReplaceMediaSsrc(long arrivalNanos) {
        return mediaSsrcEnded || lastMediaSsrcNanos == Long.MIN_VALUE
                || arrivalNanos - lastMediaSsrcNanos >= SSRC_SWITCH_SILENCE_NANOS;
    }

    /// Follows a new media SSRC: hands over the packets held for the old one, then starts the sequence, loss, NACK,
    /// FEC and sender-report state and every counter afresh, as for a new source: webrtc-stats makes the RTP stream
    /// of another SSRC a new statistics object whose counters start at zero.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    private void replaceMediaSsrc(long ssrc, Work work) {
        while (!held.isEmpty()) {
            nextExpected = held.firstKey();
            drainHeld(work);
        }
        heldSinceNanos = Long.MIN_VALUE;
        statistics = new ReceptionStatistics();
        retransmissionsReceived = 0;
        bytesReceived = 0;
        headerBytesReceived = 0;
        duplicated = 0;
        discarded = 0;
        retransmittedPackets = 0;
        retransmittedBytes = 0;
        fecPackets = 0;
        fecBytes = 0;
        fecDiscarded = 0;
        recovered = 0;
        nackCount = 0;
        pliCount = 0;
        firCount = 0;
        receiverRttNanos = -1;
        totalReceiverRttNanos = 0;
        receiverRttMeasurements = 0;
        senderReports = 0;
        unwrapper = SequenceUnwrapper.forSequenceNumbers();
        if (nack != null) {
            nack.reset();
        }
        keyFrameNeededAfter = Long.MIN_VALUE;
        Arrays.fill(delivered, Long.MIN_VALUE);
        Arrays.fill(nacked, Long.MIN_VALUE);
        highestDelivered = Long.MIN_VALUE;
        nextExpected = Long.MIN_VALUE;
        packetTicks = 0;
        lastTimingSequence = Long.MIN_VALUE;
        lastTimingTimestamp = 0;
        Arrays.fill(seen, Long.MIN_VALUE);
        firSequence = 0;
        senderClock = null;
        lastSr = null;
        priorSr = null;
        priorSrArrival = 0;
        lastSenderReport = 0;
        lastSenderReportArrival = 0;
        mediaSsrc = ssrc;
        mediaSsrcEnded = false;
        sourceFirstSequence = Long.MIN_VALUE;
        sourceHighestSequence = Long.MIN_VALUE;
        ssrcChanges++;
        fecDecoder = null;
        customFec = null;
        createFecDecoder();
    }

    /// Follows a source that restarted its sequence numbers on the media SSRC, which the reception statistics
    /// recognised at `sequence`: hands over the packets held for the old sequence, then starts the sequence, NACK and
    /// FEC state afresh at `sequence`, as for a new source, while the counters keep running for the same SSRC.
    ///
    /// The old numbers say nothing about the new ones: kept, they would unwrap the new numbers far behind the
    /// highest delivered one, dropping them as too old or as duplicates of the old sequence, and the NACK state would
    /// ignore every loss until the new numbers passed the old highest.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.1 RFC 3550 appendix A.1: RTP Data Header Validity Checks
    private void restartSequence(int sequence, Work work) {
        while (!held.isEmpty()) {
            nextExpected = held.firstKey();
            drainHeld(work);
        }
        heldSinceNanos = Long.MIN_VALUE;
        unwrapper = SequenceUnwrapper.forSequenceNumbers();
        if (nack != null) {
            nack.reset();
        }
        keyFrameNeededAfter = Long.MIN_VALUE;
        Arrays.fill(delivered, Long.MIN_VALUE);
        Arrays.fill(nacked, Long.MIN_VALUE);
        highestDelivered = Long.MIN_VALUE;
        nextExpected = Long.MIN_VALUE;
        packetTicks = 0;
        lastTimingSequence = Long.MIN_VALUE;
        lastTimingTimestamp = 0;
        sourceFirstSequence = unwrapper.peek(sequence);
        sourceHighestSequence = sourceFirstSequence;
        if (fecDecoder != null) {
            // The payloads the old decoder still waited with protect packets of the old sequence
            fecDiscarded += fecDecoder.discardedCount() + fecDecoder.pendingCount();
        }
        fecDecoder = null;
        customFec = null;
        createFecDecoder();
    }

    /// Records a media packet received on the network in the reception statistics, and restarts the stream's numbering
    /// when the statistics take it for a restart of the sequence and it is not a late packet of the current numbering.
    /// A late pair is decided before the statistics restart, so the receiver reports do not count every packet after
    /// it as lost.
    private void updateStatistics(RtpPacket packet, int clockRate, long arrivalNanos, Work work) {
        if (statistics.restartsAt(packet.sequence())
                && followsCurrentNumbering(packet.sequence(), packet.timestamp(), clockRate)) {
            statistics.updateLate(packet.sequence(), packet.timestamp(), arrivalNanos, clockRate);
            return;
        }
        var restarts = statistics.restarts();
        statistics.update(packet.sequence(), packet.timestamp(), arrivalNanos, clockRate);
        if (statistics.restarts() != restarts) {
            restartSequence(packet.sequence(), work);
        }
    }

    /// {@return whether a packet the reception statistics took for a restart of the sequence is a late packet of the
    /// current numbering: its number lies within [#DELIVERED_WINDOW] behind the newest one, and its RTP timestamp
    /// at most [#LATE_PACKET_SECONDS] before the newest one's}
    ///
    /// RFC 3550 appendix A.1 takes two sequential packets more than `MAX_MISORDER` behind the newest for a restart, but
    /// a pair reordered that late (the packets still on the slower path after an ICE switch) is one too. A source
    /// that restarts its numbers keeps its timestamps running with the clock, past the newest one; followed, the
    /// late pair would discard the delivered window and NACK every packet received after it.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.1 RFC 3550 appendix A.1: RTP Data Header Validity Checks
    private boolean followsCurrentNumbering(int sequence, long timestamp, int clockRate) {
        if (lastTimingSequence == Long.MIN_VALUE) {
            return false;
        }
        var unwrapped = unwrapper.peek(sequence);
        if (unwrapped >= lastTimingSequence || unwrapped <= lastTimingSequence - DELIVERED_WINDOW) {
            return false;
        }
        var behind = (lastTimingTimestamp - timestamp) & 0xFFFF_FFFFL;
        return behind <= (long) clockRate * LATE_PACKET_SECONDS;
    }

    /// {@return whether a retransmission repeats a packet of the current source: its original sequence number lies
    /// between the first and the highest the source sent on the media SSRC}
    ///
    /// The RTX SSRC may outlive a change of the media SSRC, so a retransmission the old source sent before the change
    /// can arrive after it, numbered in the old sequence space.
    private boolean retransmitsCurrentSource(int originalSequence) {
        if (sourceFirstSequence == Long.MIN_VALUE) {
            return false;
        }
        var unwrapped = unwrapper.peek(originalSequence);
        return unwrapped >= sourceFirstSequence && unwrapped <= sourceHighestSequence;
    }

    /// Notes that the peer sent a BYE for an SSRC. Called under the session lock.
    ///
    /// A BYE for the media SSRC ends its repair: the packets still missing are forgotten and no key frame is asked
    /// of it, and retransmissions of it are not tracked for NACKs until a media packet of it arrives again.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
    void onBye(long ssrc) {
        if (ssrc == mediaSsrc) {
            mediaSsrcEnded = true;
            statistics.end();
            if (nack != null) {
                nack.clear();
                nack.takeKeyFrameNeeded();
            }
            keyFrameNeededAfter = Long.MIN_VALUE;
        }
        for (var repair : new RepairSource[]{rtxSource, fecSource}) {
            if (repair != null && repair.ssrc == ssrc) {
                repair.statistics.end();
            }
        }
    }

    /// Takes the media SSRC back after its BYE, when a media packet of it arrives: a source heard again is a member
    /// again, so its repair starts afresh from that packet, while the packets missing at the BYE stay forgotten.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.3.4 RFC 3550 section 6.3.4: Receiving an RTCP BYE Packet
    private void resumeMediaSsrc() {
        mediaSsrcEnded = false;
        if (nack != null) {
            nack.reset();
        }
    }

    /// Unwraps RED and ULPFEC, then handles the media packet.
    private void dispatch(RtpPacket packet, long arrivalNanos, Origin origin, Work work) {
        if (origin == Origin.NETWORK) {
            learnClockRate(packet.payloadType());
            updateStatistics(packet, clockRateOf(packet.payloadType()), arrivalNanos, work);
            bytesReceived += packet.payloadLength();
            headerBytesReceived += packet.length() - packet.payloadLength();
        }
        if (redPayloadType >= 0 && packet.payloadType() == redPayloadType) {
            var red = packet.buffer();
            var payloadStart = packet.headerLength();
            var layout = redLayout;
            int blocks;
            try {
                blocks = layout.parse(red, payloadStart, payloadStart + packet.payloadLength());
            } catch (RtpFormatException exception) {
                discarded++;
                return;
            }
            var primary = blocks - 1;
            var primaryPayloadType = layout.payloadType(primary);
            if (origin == Origin.NETWORK) {
                learnClockRate(primaryPayloadType);
            }
            if (ulpfecPayloadType >= 0 && primaryPayloadType == ulpfecPayloadType) {
                var fecLength = layout.length(primary);
                fecPackets++;
                fecBytes += fecLength;
                if (!outsideNumbering(unwrapper.peek(packet.sequence()))) {
                    nackObserve(packet.sequence(), origin, work, arrivalNanos);
                    skip(unwrapper.unwrap(packet.sequence()), work);
                }
                if (fecDecoder != null) {
                    try {
                        for (var recoveredPacket : fecDecoder.addFec(red.slice(layout.start(primary), fecLength))) {
                            recover(recoveredPacket, arrivalNanos, work);
                        }
                    } catch (RtpFormatException exception) {
                        discarded++;
                    }
                } else {
                    fecDiscarded++;
                }
                return;
            }
            var primarySequence = unwrapper.peek(packet.sequence());
            var primaryStart = layout.start(primary);
            var primaryLength = layout.length(primary);
            for (var i = 0; i < primary; i++) {
                var blockTimestamp = layout.timestamp(i, packet.timestamp());
                var unwrapped = redundantSequence(primarySequence, packet.timestamp(), blockTimestamp);
                if (unwrapped == Long.MIN_VALUE) {
                    continue;
                }
                var sequence = (int) (unwrapped & 0xFFFF);
                if (!isDelivered(unwrapped) && (nextExpected == Long.MIN_VALUE || unwrapped >= nextExpected - 64)) {
                    // The media handling below never parses another RED packet, so the layout still holds this one
                    var bytes = rebuild(red, payloadStart, layout.payloadType(i), sequence, blockTimestamp, false,
                            layout.start(i), layout.length(i));
                    var rebuilt = owned(bytes);
                    if (rebuilt != null) {
                        media(rebuilt, bytes, arrivalNanos, Origin.RECOVERED, true, work);
                    }
                }
            }
            var bytes = rebuild(red, payloadStart, primaryPayloadType, packet.sequence(), packet.timestamp(),
                    packet.marker(), primaryStart, primaryLength);
            var media = owned(bytes);
            if (media != null) {
                media(media, bytes, arrivalNanos, origin, true, work);
            }
            return;
        }
        media(packet, arrivalNanos, origin, work);
    }

    /// {@return the unwrapped sequence number of the packet a RED block repeats, or [Long#MIN_VALUE] when it cannot
    /// be told}
    ///
    /// RFC 2198 names a redundant block by its timestamp offset alone, and a sender leaves out a previous encoding
    /// that does not fit (too long, too old, or an empty DTX frame), so a block's position says nothing about its
    /// sequence number. The block is placed at the sequence number whose timestamp, at the packet duration last
    /// seen between two consecutive packets, is the block's; a block whose offset is not a whole number of
    /// packets is not recovered. A pause in the media (timestamps that jump while the sequence numbers stay
    /// consecutive) breaks that rule, so the block is also not recovered when the nearest packet taken after its
    /// position, or the nearest one taken before it, disagrees with its timestamp at that packet duration, nor when
    /// no packet was taken before its position, since then a pause among the lost packets cannot be ruled out. Those
    /// nearest packets are looked for within [#RED_PLACEMENT_SCAN] sequence numbers: the one after the place up to
    /// the newest packet taken, the one before it from the place, or from the newest packet taken when the place lies
    /// past it. A block with none there, where one exists further out, is not recovered.
    ///
    /// @param primarySequence  the unwrapped sequence number of the RED packet
    /// @param primaryTimestamp the RTP timestamp of the RED packet
    /// @param blockTimestamp   the RTP timestamp of the redundant block
    private long redundantSequence(long primarySequence, long primaryTimestamp, long blockTimestamp) {
        var offset = (primaryTimestamp - blockTimestamp) & 0xFFFF_FFFFL;
        if (packetTicks <= 0 || offset == 0 || offset % packetTicks != 0) {
            return Long.MIN_VALUE;
        }
        var distance = offset / packetTicks;
        if (distance > DELIVERED_WINDOW) {
            return Long.MIN_VALUE;
        }
        var newest = lastTimingSequence;
        if (newest == Long.MIN_VALUE) {
            return Long.MIN_VALUE;
        }
        var target = primarySequence - distance;
        var last = Math.min(primarySequence - 1, newest);
        for (var sequence = target + 1; sequence <= last; sequence++) {
            if (sequence - target > RED_PLACEMENT_SCAN) {
                return Long.MIN_VALUE;
            }
            var slot = (int) Math.floorMod(sequence, (long) DELIVERED_WINDOW);
            if (seen[slot] == sequence) {
                var ticks = (seenTimestamps[slot] - blockTimestamp) & 0xFFFF_FFFFL;
                if (ticks != (((sequence - target) * packetTicks) & 0xFFFF_FFFFL)) {
                    return Long.MIN_VALUE;
                }
                break;
            }
        }
        // The RED packet agrees with the place by construction, so when every packet after the place was lost only
        // the packet taken before it can reveal a pause among the lost ones
        var first = Math.min(target - 1, newest);
        for (var sequence = first; sequence > primarySequence - DELIVERED_WINDOW; sequence--) {
            if (first - sequence >= RED_PLACEMENT_SCAN) {
                return Long.MIN_VALUE;
            }
            var slot = (int) Math.floorMod(sequence, (long) DELIVERED_WINDOW);
            if (seen[slot] == sequence) {
                var ticks = (blockTimestamp - seenTimestamps[slot]) & 0xFFFF_FFFFL;
                return ticks == (((target - sequence) * packetTicks) & 0xFFFF_FFFFL) ? target : Long.MIN_VALUE;
            }
        }
        return Long.MIN_VALUE;
    }

    /// Learns the timestamp distance of consecutive packets and records the packet in [#seen], which place RED
    /// blocks.
    private void learnPacketTicks(long sequence, long timestamp) {
        var slot = (int) Math.floorMod(sequence, (long) DELIVERED_WINDOW);
        seen[slot] = sequence;
        seenTimestamps[slot] = timestamp;
        if (lastTimingSequence != Long.MIN_VALUE && sequence == lastTimingSequence + 1) {
            var ticks = (timestamp - lastTimingTimestamp) & 0xFFFF_FFFFL;
            if (ticks > 0 && ticks < 1L << 31) {
                packetTicks = ticks;
            }
        }
        if (lastTimingSequence == Long.MIN_VALUE || sequence > lastTimingSequence) {
            lastTimingSequence = sequence;
            lastTimingTimestamp = timestamp;
        }
    }

    /// Rebuilds the bytes of a media packet from a RED block: the RED packet's header with another payload type,
    /// sequence number, timestamp and marker, and the block as payload.
    ///
    /// @param red         the whole RED packet, from index zero; it is not modified
    /// @param header      the RED packet's header length
    /// @param blockStart  the absolute index of the block's data in `red`
    /// @param blockLength the length of the block's data
    private static byte[] rebuild(ByteBuffer red, int header, int payloadType, int sequence, long timestamp,
                                  boolean marker, int blockStart, int blockLength) {
        var out = new byte[header + blockLength];
        red.get(0, out, 0, header);
        red.get(blockStart, out, header, blockLength);
        out[0] &= (byte) ~0x20;
        out[1] = (byte) ((marker ? 0x80 : 0) | payloadType);
        out[2] = (byte) (sequence >>> 8);
        out[3] = (byte) sequence;
        out[4] = (byte) (timestamp >>> 24);
        out[5] = (byte) (timestamp >>> 16);
        out[6] = (byte) (timestamp >>> 8);
        out[7] = (byte) timestamp;
        return out;
    }

    /// {@return a view that owns `bytes`, which nothing changes afterwards, or `null` when they are no RTP packet}
    private RtpPacket owned(byte[] bytes) {
        try {
            return RtpPacket.parseOwned(bytes, layout());
        } catch (RtpFormatException exception) {
            return null;
        }
    }

    /// Handles a media packet (RED and RTX removed): duplicates, NACK state, FEC, ordering.
    ///
    /// @return whether the packet was taken, `false` for a duplicate or one outside the current numbering
    private boolean media(RtpPacket packet, long arrivalNanos, Origin origin, Work work) {
        return media(packet, null, arrivalNanos, origin, origin != Origin.NETWORK, work);
    }

    /// Handles a packet the FEC decoder rebuilt; one dropped as a duplicate or too late counts the FEC packet that
    /// rebuilt it as discarded, as each rebuilt packet comes from one FEC payload.
    private void recover(RtpPacket packet, long arrivalNanos, Work work) {
        if (!media(packet, arrivalNanos, Origin.RECOVERED, work)) {
            fecDiscarded++;
        }
    }

    /// Handles a media packet (RED and RTX removed): duplicates, NACK state, FEC, ordering.
    ///
    /// @param bytes the array the packet owns, which the FEC decoder may share, or `null` when not known
    /// @param owned whether the packet's bytes belong to this stream, so it is held for reordering without a copy:
    ///              a recovered or retransmitted packet, or a primary rebuilt from a RED packet
    /// @return whether the packet was taken, `false` for a duplicate or one outside the current numbering
    private boolean media(RtpPacket packet, byte[] bytes, long arrivalNanos, Origin origin, boolean owned,
                          Work work) {
        var sequence = unwrapper.peek(packet.sequence());
        // The held packets are looked up only when some are held, so the in-order path boxes no sequence number
        if (isDelivered(sequence) || !held.isEmpty() && held.containsKey(sequence)) {
            if (origin == Origin.NETWORK) {
                duplicated++;
            }
            return false;
        }
        if (outsideNumbering(sequence)) {
            discarded++;
            return false;
        }
        unwrapper.unwrap(packet.sequence());
        if (origin == Origin.RECOVERED) {
            recovered++;
        }
        learnPacketTicks(sequence, packet.timestamp());
        // With RTX negotiated the sender retransmits only on the RTX SSRC, so a NACKed packet arriving on the media SSRC
        // is the original, reordered past its NACK, not a retransmission
        if (nackObserve(packet.sequence(), origin, work, arrivalNanos) && origin == Origin.NETWORK
                && config.rtxPayloadTypes().isEmpty() && wasNacked(packet.sequence())) {
            retransmittedPackets++;
            retransmittedBytes += packet.payloadLength();
        }
        // Only packets as they arrived on the media SSRC feed the decoder: an RTX packet restored to the original keeps
        // the retransmission's header extensions (the MID and repaired RID RTX always writes, its own send-time
        // stamps), so its bytes are not those the FEC packet protects, and XORing them in rebuilds a corrupt packet
        if (fecDecoder != null && origin == Origin.NETWORK) {
            // One array serves the decoder and the receivers: a packet borrowed from the network is copied once and
            // delivered as owned, so a receiver keeping it copies nothing more
            if (bytes == null) {
                bytes = new byte[packet.length()];
                packet.buffer().get(0, bytes);
                if (!owned) {
                    packet = owned(bytes);
                    if (packet == null) {
                        throw new IllegalStateException("a parsed packet no longer parses");
                    }
                    owned = true;
                }
            }
            for (var recoveredPacket : fecDecoder.addShared(bytes, stampedRanges(packet))) {
                recover(recoveredPacket, arrivalNanos, work);
            }
        } else if (customFec != null && origin == Origin.NETWORK) {
            recoverCustom(customFec.addMedia(unstampedCopy(packet, customFec)), arrivalNanos, work);
        }
        order(sequence, packet, arrivalNanos, work, owned);
        return true;
    }

    /// {@return whether the unwrapped sequence number `sequence` lies outside the current numbering: too old to place,
    /// [#DELIVERED_WINDOW] or more behind the highest delivered one, or more than [ReceptionStatistics#MAX_DROPOUT]
    /// ahead of it}
    ///
    /// Such a packet is never placed and never becomes the unwrapper's reference: RFC 3550 appendix A.1 takes a jump
    /// that far for a restart only once a second sequential packet confirms it, which restarts the numbering here
    /// too. A single one (a stray packet, a late retransmission of a numbering the source left, a packet the FEC
    /// decoder rebuilt from another numbering) would otherwise become the highest delivered packet and discard every
    /// packet of the current numbering behind it as too old.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.1 RFC 3550 appendix A.1: RTP Data Header Validity Checks
    private boolean outsideNumbering(long sequence) {
        return highestDelivered != Long.MIN_VALUE && (sequence <= highestDelivered - DELIVERED_WINDOW
                || sequence > highestDelivered + ReceptionStatistics.MAX_DROPOUT);
    }

    /// Updates the NACK state; returns whether the packet had been NACKed.
    private boolean nackObserve(int wireSequence, Origin origin, Work work, long nowNanos) {
        if (nack == null || mediaSsrcEnded) {
            return false;
        }
        var nacked = nack.onPacket(unwrapper.peek(wireSequence), origin != Origin.NETWORK, nowNanos);
        collectNacks(nowNanos, work);
        return nacked;
    }

    /// Delivers or holds a packet so the receiver sees sequence order.
    private void order(long sequence, RtpPacket packet, long nowNanos, Work work, boolean owned) {
        var reorder = config.reorderDelay().toNanos();
        if (nextExpected == Long.MIN_VALUE || sequence < nextExpected) {
            deliver(sequence, packet, work);
            if (nextExpected == Long.MIN_VALUE) {
                nextExpected = sequence + 1;
            }
            return;
        }
        if (sequence == nextExpected || reorder == 0) {
            deliver(sequence, packet, work);
            nextExpected = sequence + 1;
            drainHeld(work);
            return;
        }
        held.put(sequence, new Held(owned ? packet : packet.copy(), nowNanos));
        if (heldSinceNanos == Long.MIN_VALUE || nowNanos < heldSinceNanos) {
            heldSinceNanos = nowNanos;
        }
        if (held.size() > MAX_HELD) {
            nextExpected = held.firstKey();
            drainHeld(work);
        }
    }

    /// Delivers the held packets that continue the sequence, stepping over the sequence numbers [#skip(long, Work)]
    /// accounted for ahead of their turn, so they are not waited for.
    private void drainHeld(Work work) {
        var released = false;
        while (true) {
            if (isDelivered(nextExpected)) {
                nextExpected++;
            } else if (!held.isEmpty() && held.firstKey() == nextExpected) {
                var entry = held.pollFirstEntry();
                deliver(entry.getKey(), entry.getValue().packet(), work);
                nextExpected++;
                released = true;
            } else {
                break;
            }
        }
        if (released) {
            heldSinceNanos = Long.MIN_VALUE;
            for (var entry : held.values()) {
                if (heldSinceNanos == Long.MIN_VALUE || entry.arrivalNanos() < heldSinceNanos) {
                    heldSinceNanos = entry.arrivalNanos();
                }
            }
        }
    }

    /// Delivers, out of their gaps, the held packets up to the newest one held for the whole reorder delay, with
    /// every held packet before it, and the packets that continue them.
    private void releaseHeld(long nowNanos, Work work) {
        var reorder = config.reorderDelay().toNanos();
        var through = Long.MIN_VALUE;
        for (var entry : held.entrySet()) {
            if (nowNanos - entry.getValue().arrivalNanos() >= reorder) {
                through = entry.getKey();
            }
        }
        while (!held.isEmpty() && held.firstKey() <= through) {
            nextExpected = held.firstKey();
            drainHeld(work);
        }
    }

    /// Accounts for a sequence number that carries no media (an FEC or padding packet on the media SSRC), so it
    /// is not waited for; one reusing the sequence number of a held media packet is ignored, since every number held
    /// stays undelivered until it leaves the hold.
    private void skip(long sequence, Work work) {
        if (!held.isEmpty() && held.containsKey(sequence)) {
            return;
        }
        work.addEmpty((int) (sequence & 0xFFFF));
        markDelivered(sequence);
        if (nextExpected == Long.MIN_VALUE || sequence == nextExpected) {
            nextExpected = sequence + 1;
            drainHeld(work);
        }
    }

    private void deliver(long sequence, RtpPacket packet, Work work) {
        markDelivered(sequence);
        work.addDelivery(packet);
    }

    private void markDelivered(long sequence) {
        delivered[(int) Math.floorMod(sequence, (long) DELIVERED_WINDOW)] = sequence;
        if (highestDelivered == Long.MIN_VALUE || sequence > highestDelivered) {
            highestDelivered = sequence;
        }
    }

    private boolean isDelivered(long sequence) {
        return delivered[(int) Math.floorMod(sequence, (long) DELIVERED_WINDOW)] == sequence;
    }

    /// Remembers the first `count` wire sequence numbers of `sequences` as asked for in a NACK.
    private void markNacked(int[] sequences, int count) {
        for (var i = 0; i < count; i++) {
            var sequence = unwrapper.peek(sequences[i]);
            nacked[(int) Math.floorMod(sequence, (long) DELIVERED_WINDOW)] = sequence;
        }
    }

    /// {@return whether the stream asked the sender to retransmit the packet of wire sequence number `sequence`}
    private boolean wasNacked(int sequence) {
        var unwrapped = unwrapper.peek(sequence);
        return nacked[(int) Math.floorMod(unwrapped, (long) DELIVERED_WINDOW)] == unwrapped;
    }

    private static long[] emptyWindow() {
        var window = new long[DELIVERED_WINDOW];
        Arrays.fill(window, Long.MIN_VALUE);
        return window;
    }

    /// {@return the byte ranges of a packet the FEC decoder reads as zero, pairs of offset and length: its
    /// transport-wide sequence number, absolute send time and transmission time offset, and the `video-timing` bytes
    /// from the pacer exit delta on, which a libwebrtc sender stamps after computing its FEC, and the element a
    /// sender's stamper writes as the packet leaves; `null` when it carries none of them}
    ///
    /// @param packet a view whose buffer starts with the packet, so its extension offsets index the packet's bytes
    private int[] stampedRanges(RtpPacket packet) {
        var transport = stampedRange(packet, transportSequenceId);
        var sendTime = stampedRange(packet, absSendTimeId);
        var toffset = stampedRange(packet, toffsetId);
        var timing = stampedRange(packet, videoTimingId);
        var stamped = stampedRange(packet, stampedId);
        if ((int) timing > VIDEO_TIMING_PACER_EXIT_OFFSET) {
            timing = timing + ((long) VIDEO_TIMING_PACER_EXIT_OFFSET << 32) - VIDEO_TIMING_PACER_EXIT_OFFSET;
        } else {
            timing = 0;
        }
        var count = (transport != 0 ? 1 : 0) + (sendTime != 0 ? 1 : 0) + (toffset != 0 ? 1 : 0)
                + (timing != 0 ? 1 : 0) + (stamped != 0 ? 1 : 0);
        if (count == 0) {
            return null;
        }
        var ranges = new int[2 * count];
        var index = putRange(ranges, 0, transport);
        index = putRange(ranges, index, sendTime);
        index = putRange(ranges, index, toffset);
        index = putRange(ranges, index, timing);
        putRange(ranges, index, stamped);
        return ranges;
    }

    /// Writes a range packed as `offset << 32 | length` at `index` of `ranges` unless it is `0`; returns the index
    /// after it.
    private static int putRange(int[] ranges, int index, long range) {
        if (range == 0) {
            return index;
        }
        ranges[index] = (int) (range >>> 32);
        ranges[index + 1] = (int) range;
        return index + 2;
    }

    /// Copies a media packet into the scratch array of a custom FEC decoder with the values a sender stamps after
    /// computing its repair data zeroed, as [#stampedRanges(RtpPacket)] lists them, without listing them.
    ///
    /// @return the packet's length
    private int unstampedCopy(RtpPacket packet, CustomFecReception reception) {
        var length = packet.length();
        var base = packet.offset();
        var bytes = reception.scratch(length);
        packet.backingBuffer().get(base, bytes, 0, length);
        zero(bytes, base, stampedRange(packet, transportSequenceId));
        zero(bytes, base, stampedRange(packet, absSendTimeId));
        zero(bytes, base, stampedRange(packet, toffsetId));
        zero(bytes, base, stampedRange(packet, stampedId));
        var timing = stampedRange(packet, videoTimingId);
        if ((int) timing > VIDEO_TIMING_PACER_EXIT_OFFSET) {
            zero(bytes, base, timing + ((long) VIDEO_TIMING_PACER_EXIT_OFFSET << 32) - VIDEO_TIMING_PACER_EXIT_OFFSET);
        }
        return length;
    }

    /// Zeroes in `bytes`, a copy of a packet that starts at `base` in its backing buffer, the range packed as
    /// `offset << 32 | length` there; `0` zeroes nothing.
    private static void zero(byte[] bytes, int base, long range) {
        if (range != 0) {
            var from = (int) (range >>> 32) - base;
            Arrays.fill(bytes, from, from + (int) range, (byte) 0);
        }
    }

    /// Handles the `count` packets the custom FEC decoder rebuilt as recovered packets: one that is not an RTP
    /// packet of the media SSRC counts as discarded.
    private void recoverCustom(int count, long arrivalNanos, Work work) {
        if (count == 0) {
            return;
        }
        var reception = customFec;
        for (var index = 0; index < count; index++) {
            var packet = owned(reception.recovered(index));
            if (packet == null || packet.ssrc() != mediaSsrc) {
                fecDiscarded++;
                continue;
            }
            recover(packet, arrivalNanos, work);
        }
        reception.clearRecovered();
    }

    /// {@return the offset and length of an extension element packed as `offset << 32 | length`, or `0` without it}
    private static long stampedRange(RtpPacket packet, OptionalInt id) {
        if (id.isEmpty()) {
            return 0;
        }
        var range = packet.extensionRange(id.getAsInt());
        return range < 0 || (int) range == 0 ? 0 : range;
    }

    /// Collects the NACKs due and a key frame request when the tracker cleared a gap too large to track.
    ///
    /// NACKs are collected only while feedback can leave at once ([RtpSession#feedbackCanLeave()]): otherwise they
    /// stay in the tracker, which counts a retry when it hands one out, until the next regular report collects them
    /// ([#collectReportNacks(long, Work)]).
    private void collectNacks(long nowNanos, Work work) {
        collectNacks(nowNanos, work, session.feedbackCanLeave());
    }

    /// Collects the NACKs due and any key frame request into the feedback of a regular report. Called under the
    /// session lock.
    void collectReportNacks(long nowNanos, Work work) {
        collectNacks(nowNanos, work, true);
    }

    /// Collects the key frame request and, when `leaving`, the NACKs due.
    private void collectNacks(long nowNanos, Work work, boolean leaving) {
        if (nack == null || mediaSsrc < 0) {
            return;
        }
        var due = leaving ? nack.due(nowNanos, session.rttNanos()) : 0;
        if (due != 0) {
            var pieces = Nack.split(session.feedbackMessageSsrc(), mediaSsrc, nack.dueSequences(), 0, due,
                    session.maxFeedbackBytes());
            for (var piece : pieces) {
                work.addFeedback(piece);
            }
            nackCount += pieces.size();
            markNacked(nack.dueSequences(), due);
        }
        var overflowed = nack.takeKeyFrameNeeded();
        if (overflowed) {
            nack.clear();
        }
        var givenUp = nack.takeGivenUp();
        if (overflowed && escalateOnOverflow || givenUp && escalateOnGiveUp) {
            if (keyFrameRequestDelayed(nowNanos)) {
                keyFrameNeededAfter = Math.max(keyFrameNeededAfter, nack.highest());
            } else {
                requestKeyFrame(nowNanos, work);
            }
        } else if (keyFrameNeededAfter != Long.MIN_VALUE && !keyFrameRequestDelayed(nowNanos)) {
            requestKeyFrame(nowNanos, work);
        }
    }

    /// {@return whether a key frame request was made less than the escalation policy's interval before `nowNanos`,
    /// so the stream's own fallback waits for the interval to run out}
    private boolean keyFrameRequestDelayed(long nowNanos) {
        return lastKeyFrameRequestNanos != Long.MIN_VALUE
                && nowNanos - lastKeyFrameRequestNanos < keyFrameIntervalNanos;
    }

    /// Asks for a key frame as the stream's own reaction to a loss, by the escalation policy's method when the
    /// stream's feedback negotiated it, else not at all; the default policy sends a PLI, since a FIR is not meant to
    /// be sent in reaction to picture losses.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc5104.html#section-4.3.1.2 RFC 5104 section 4.3.1.2: Semantics
    private void requestKeyFrame(long nowNanos, Work work) {
        keyFrameNeededAfter = Long.MIN_VALUE;
        if (escalationMethod != null) {
            keyFrameRequest(escalationMethod, nowNanos).ifPresent(work::addFeedback);
        }
    }

    private Optional<RtcpPacket> keyFrameRequest(KeyFrameMethod method, long nowNanos) {
        if (mediaSsrc < 0) {
            return Optional.empty();
        }
        lastKeyFrameRequestNanos = nowNanos;
        keyFrameNeededAfter = Long.MIN_VALUE;
        if (method == KeyFrameMethod.PLI) {
            pliCount++;
            return Optional.of(new PictureLossIndication(session.feedbackMessageSsrc(), mediaSsrc));
        }
        firCount++;
        var entry = new FullIntraRequest.Entry(mediaSsrc, firSequence);
        firSequence = (firSequence + 1) & 0xFF;
        return Optional.of(new FullIntraRequest(session.feedbackMessageSsrc(), List.of(entry)));
    }

    /// Takes back the numbers of a NACK of this stream's tracker that could not leave, so the retries it counted are
    /// not spent and the next regular report asks for them again. Called under the session lock.
    ///
    /// @return whether the tracker took every number back; `false` leaves it unchanged, and the NACK is to be sent as
    ///         it is
    boolean requeueNack(Nack packet) {
        if (nack == null || packet.mediaSsrc() != mediaSsrc) {
            return false;
        }
        var count = packet.sequences().size();
        for (var index = 0; index < count; index++) {
            if (!nack.isNacked(packet.sequence(index))) {
                return false;
            }
        }
        for (var index = 0; index < count; index++) {
            nack.requeue(packet.sequence(index));
        }
        nackCount--;
        return true;
    }

    /// Runs the stream's timers: NACK retries, key frame fallback, reorder release. Called under the session lock.
    void onTick(long nowNanos, Work work) {
        collectNacks(nowNanos, work);
        var reorder = config.reorderDelay().toNanos();
        if (heldSinceNanos != Long.MIN_VALUE && nowNanos - heldSinceNanos >= reorder) {
            releaseHeld(nowNanos, work);
        }
    }

    /// {@return the earliest time the stream's timers need to run}
    long nextDeadline() {
        var deadline = Long.MAX_VALUE;
        if (nack != null && nack.missingCount() > 0 && session.feedbackCanLeave()) {
            var due = nack.nextDeadline(session.rttNanos());
            deadline = Math.min(deadline, due);
        }
        if (heldSinceNanos != Long.MIN_VALUE) {
            deadline = Math.min(deadline, heldSinceNanos + config.reorderDelay().toNanos());
        }
        if (nack != null && keyFrameNeededAfter != Long.MIN_VALUE) {
            deadline = Math.min(deadline, lastKeyFrameRequestNanos + keyFrameIntervalNanos);
        }
        return deadline;
    }

    /// Gives work with deliveries the next delivery turn, so [#deliver(Work)] hands it over in the order the session
    /// produced it although the session lock is released in between. Called under the session lock, once per work;
    /// sealed work must reach [#deliver(Work)] or [#abandon(Work)], or every later delivery waits for it.
    void seal(Work work) {
        if ((work.deliveryCount() > 0 || work.emptyCount() > 0) && work.turn < 0) {
            work.turn = nextTurn++;
        }
    }

    /// Hands released packets to the receiver, outside the session lock, one call at a time and in the order the
    /// work was sealed: work sealed after another waits for it, unless the session closes meanwhile, which drops it.
    /// Work that was not sealed is delivered at once.
    void deliver(Work work) {
        var count = work.deliveryCount();
        var emptyCount = work.emptyCount();
        if (count == 0 && emptyCount == 0) {
            return;
        }
        var before = predecessor;
        if (before != null) {
            before.awaitDelivered(predecessorTurns);
            predecessor = null;
        }
        deliveryLock.lock();
        try {
            var turn = work.turn;
            if (turn >= 0) {
                while (servedTurn != turn && !deliveryClosed) {
                    deliveryTurn.awaitUninterruptibly();
                }
                if (servedTurn != turn) {
                    work.turn = -1;
                    return;
                }
            }
            try {
                if (emptyCount > 0) {
                    var empty = emptyPacketReceiver;
                    for (var index = 0; index < emptyCount; index++) {
                        empty.accept(work.empty[index]);
                    }
                }
                var current = receiver;
                var transform = packetTransform;
                if (transform == FrameTransform.NONE) {
                    for (var index = 0; index < count; index++) {
                        current.accept(work.delivery(index));
                    }
                } else {
                    for (var index = 0; index < count; index++) {
                        var transformed = transform(transform, work.delivery(index));
                        if (transformed != null) {
                            current.accept(transformed);
                        }
                    }
                }
            } finally {
                if (turn >= 0) {
                    work.turn = -1;
                    passTurn();
                }
            }
        } finally {
            deliveryLock.unlock();
        }
    }

    /// {@return a packet whose payload went through the transform, over [#transformScratch], or `null` when the
    /// transform dropped it, threw, or returned a range outside the room it declared}
    ///
    /// The header is copied as it is, the payload after it with the transform's headroom in between, and the header
    /// moved to sit right before the result, its padding bit cleared, since the padding is not copied; it is read
    /// again with the session's extension layout, as the packet was, so elements under a private profile stay
    /// readable. Called holding [#deliveryLock].
    private RtpPacket transform(FrameTransform transform, RtpPacket packet) {
        try {
            var headroom = transform.headroom();
            var tailroom = transform.tailroom();
            var source = packet.backingBuffer();
            var at = packet.offset();
            var headerLength = packet.headerLength();
            var payloadLength = packet.payloadLength();
            var needed = (long) headerLength + headroom + payloadLength + tailroom;
            if (headroom < 0 || tailroom < 0 || needed > Integer.MAX_VALUE - 8) {
                transformDrops++;
                return null;
            }
            if (transformScratch.length < needed) {
                transformScratch = new byte[(int) Math.max(needed,
                        Math.min(Integer.MAX_VALUE - 8, 2L * transformScratch.length))];
                transformBuffer = ByteBuffer.wrap(transformScratch);
            }
            var start = headerLength + headroom;
            source.get(at, transformScratch, 0, headerLength);
            source.get(at + headerLength, transformScratch, start, payloadLength);
            var range = transform.transform(packet.ssrc(), packet.timestamp(), transformBuffer, start, payloadLength);
            if (!FrameTransform.isWithin(range, start, payloadLength, headroom, tailroom)) {
                transformDrops++;
                return null;
            }
            var offset = FrameTransform.offsetOf(range);
            var headerStart = offset - headerLength;
            System.arraycopy(transformScratch, 0, transformScratch, headerStart, headerLength);
            transformScratch[headerStart] &= (byte) ~0x20;
            // The parse keeps a view of its own, so the window set on the reused buffer does not outlive the call
            transformBuffer.limit(offset + FrameTransform.lengthOf(range)).position(headerStart);
            try {
                return RtpPacket.parse(transformBuffer, layout());
            } finally {
                transformBuffer.clear();
            }
        } catch (RtpFormatException | RuntimeException exception) {
            transformDrops++;
            return null;
        }
    }

    /// Makes every media packet the stream delivers go through a transform of its payload first, replacing the
    /// previous one; [FrameTransform#NONE] removes it.
    ///
    /// The transform gets each payload, without the header and padding, in a buffer the stream reuses, with the room
    /// it declares around it. It applies from the next packet delivered, and to the stream that replaces this one.
    ///
    /// @param transform the transform; see the class documentation for its thread
    public void setPacketTransform(FrameTransform transform) {
        packetTransform = Objects.requireNonNull(transform, "transform cannot be null");
    }

    /// {@return the transform of the packets the stream delivers, [FrameTransform#NONE] when there is none}
    public FrameTransform packetTransform() {
        return packetTransform;
    }

    /// {@return the packets not delivered because the transform dropped them, threw, or returned a range outside the
    /// room it declared}
    public long transformDrops() {
        deliveryLock.lock();
        try {
            return transformDrops;
        } finally {
            deliveryLock.unlock();
        }
    }

    /// Gives up the turn of sealed work that will not be delivered, so later work does not wait for it; does nothing
    /// for work that was delivered or never sealed. Every path that seals work calls it once the work is handed over
    /// or failed, so a failure between the two never strands the threads delivering later work.
    void abandon(Work work) {
        // Work is confined to the thread that sealed it, which delivers or abandons it, so its turn reads without
        // the lock: the common case, work already delivered, costs no lock
        if (work.turn < 0) {
            return;
        }
        deliveryLock.lock();
        try {
            var turn = work.turn;
            if (turn < 0) {
                return;
            }
            work.turn = -1;
            if (turn == servedTurn) {
                passTurn();
            } else if (turn > servedTurn) {
                abandonedTurns.add(turn);
            }
        } finally {
            deliveryLock.unlock();
        }
    }

    /// Ends the current turn, skipping the abandoned ones after it, and wakes the waiting deliveries. Called with
    /// the delivery lock held.
    private void passTurn() {
        servedTurn++;
        while (!abandonedTurns.isEmpty() && abandonedTurns.first() == servedTurn) {
            abandonedTurns.pollFirst();
            servedTurn++;
        }
        deliveryTurn.signalAll();
    }

    /// Waits until the work of the first `turns` turns has been delivered or abandoned, or delivery closed.
    private void awaitDelivered(long turns) {
        deliveryLock.lock();
        try {
            while (servedTurn < turns && !deliveryClosed) {
                deliveryTurn.awaitUninterruptibly();
            }
        } finally {
            deliveryLock.unlock();
        }
    }

    /// Releases every delivery waiting for its turn, which then drops its work, and makes later ones drop theirs;
    /// the session calls it when it closes. It closes the delivery of a predecessor whose work this stream still
    /// waits for too, which the session no longer knows of.
    void closeDelivery() {
        var before = predecessor;
        if (before != null) {
            before.closeDelivery();
        }
        deliveryLock.lock();
        try {
            deliveryClosed = true;
            deliveryTurn.signalAll();
        } finally {
            deliveryLock.unlock();
        }
    }

    /// Records a sender report from the stream's source. Called under the session lock.
    void onSenderReport(SenderReport report, long arrivalNanos) {
        priorSr = lastSr;
        priorSrArrival = lastSenderReportArrival;
        lastSr = report;
        senderReports++;
        lastSenderReport = NtpTime.compact(report.ntpTimestamp());
        lastSenderReportArrival = arrivalNanos;
        senderClock = new NtpRtpMapping(report.ntpTimestamp(), report.rtpTimestamp(), mediaClockRate, arrivalNanos);
    }

    /// Records a round-trip time measured as a receiver. Called under the session lock.
    void onReceiverRtt(long rttNanos) {
        receiverRttNanos = rttNanos;
        totalReceiverRttNanos += rttNanos;
        receiverRttMeasurements++;
    }

    /// Forgets the last round-trip time measured as a receiver, keeping the totals, because the latest sender report
    /// from the stream's source came without a DLRR block. Called under the session lock.
    void clearReceiverRtt() {
        receiverRttNanos = -1;
    }

    /// Adds the stream's reception report blocks to `out`: one for the media SSRC and one for each repair SSRC (RTX,
    /// FlexFEC) the peer sent on, each while the source sends: a source that said BYE, or sent nothing for
    /// `ReceptionStatistics.REPORT_TIMEOUT_NANOS`, is left out until it sends again. Called under the session lock.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4 RFC 3550 section 6.4: Sender and Receiver Reports
    /// @spec https://www.rfc-editor.org/rfc/rfc4588.html#section-8 RFC 4588 section 8: Session Description Protocol (SDP) Considerations
    void reportBlocks(long nowNanos, List<ReceptionReport> out) {
        if (statistics.reportable(nowNanos) && mediaSsrc >= 0) {
            out.add(statistics.report(mediaSsrc, lastSenderReport, nowNanos - lastSenderReportArrival, nowNanos));
        }
        for (var repair : new RepairSource[]{rtxSource, fecSource}) {
            if (repair != null && repair.statistics.reportable(nowNanos)) {
                out.add(repair.statistics.report(repair.ssrc, repair.lastSenderReport,
                        nowNanos - repair.lastSenderReportArrival, nowNanos));
            }
        }
    }

    /// Records a sender report from a repair SSRC of the stream, whose `LSR` its report block then echoes. Called
    /// under the session lock.
    void onRepairSenderReport(SenderReport report, long arrivalNanos) {
        for (var repair : new RepairSource[]{rtxSource, fecSource}) {
            if (repair != null && repair.ssrc == report.ssrc()) {
                repair.lastSenderReport = NtpTime.compact(report.ntpTimestamp());
                repair.lastSenderReportArrival = arrivalNanos;
            }
        }
    }

    /// A packet held by the reorder delay and when it arrived, in session nanoseconds.
    private record Held(RtpPacket packet, long arrivalNanos) {
    }

    /// The reception state of a repair SSRC: the RFC 3550 statistics of the packets as they arrived on it, before
    /// RTX restoration or FEC recovery, and its last sender report.
    private static final class RepairSource {
        private final long ssrc;
        private final ReceptionStatistics statistics = new ReceptionStatistics();
        /// The `LSR` of the last sender report from [#ssrc], `0` before any.
        private long lastSenderReport;
        /// When that sender report arrived, in nanoseconds of the session's clock.
        private long lastSenderReportArrival;

        private RepairSource(long ssrc) {
            this.ssrc = ssrc;
        }

        /// {@return `current` when it follows `ssrc`, else a fresh state for `ssrc`, as for a new source}
        static RepairSource of(RepairSource current, long ssrc) {
            return current != null && current.ssrc == ssrc ? current : new RepairSource(ssrc);
        }
    }

    /// {@return the clock rate of a payload type, or of the media in use for one that is not a media payload type
    /// (RED, padding)}
    private int clockRateOf(int payloadType) {
        // A get and a null check, not getOrDefault, which would box the default rate on every packet
        var rate = config.payloadTypes().get(payloadType);
        return rate == null ? mediaClockRate : rate;
    }

    /// Makes a media payload type's clock rate the stream's; any other payload type leaves it unchanged.
    private void learnClockRate(int payloadType) {
        var rate = config.payloadTypes().get(payloadType);
        if (rate != null) {
            mediaClockRate = rate;
        }
    }

    /// Takes over the state of `previous`, a stream that this one replaces for a new configuration of the same
    /// source, in the same session or, once `previous` is no longer routed, in another: the media and RTX SSRCs it
    /// follows, its RFC 3550 sequence, loss and jitter state, the packets it holds for reordering, its sender reports
    /// and round-trip times, and every counter, so the source keeps one set of statistics across the change. The NACK
    /// and FEC state carry over when the new configuration keeps that mechanism unchanged. Its deliveries wait for
    /// the work `previous` sealed, so the receivers see the source's packets one call at a time and in order across
    /// the change. Called under the lock of the session of `previous`, before this stream is routed.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    void continueFrom(RtpReceiveStream previous) {
        if (packetTransform == FrameTransform.NONE) {
            packetTransform = previous.packetTransform;
        }
        predecessorTurns = previous.nextTurn;
        predecessor = previous;
        if (previous.mediaSsrc >= 0) {
            mediaSsrc = previous.mediaSsrc;
            lastMediaSsrcNanos = previous.lastMediaSsrcNanos;
            mediaSsrcEnded = previous.mediaSsrcEnded;
        }
        ssrcChanges = previous.ssrcChanges;
        sourceFirstSequence = previous.sourceFirstSequence;
        sourceHighestSequence = previous.sourceHighestSequence;
        if (config.rtxSsrc().isEmpty()) {
            rtxSsrc = previous.rtxSsrc;
        }
        statistics = previous.statistics;
        retransmissionsReceived = previous.retransmissionsReceived;
        rtxSource = previous.rtxSource;
        fecSource = previous.fecSource;
        unwrapper = previous.unwrapper;
        if (nack != null && previous.nack != null && previous.config.nackPolicy().equals(config.nackPolicy())) {
            nack = previous.nack;
        }
        fecDiscarded = previous.fecDiscarded;
        var sameFec = previous.config.fec().equals(config.fec());
        if (sameFec && previous.customFec != null) {
            customFec = previous.customFec;
        } else if (sameFec && previous.fecDecoder != null) {
            fecDecoder = previous.fecDecoder;
        } else {
            if (previous.fecDecoder != null) {
                // The payloads the old decoder still waited with were made under the old configuration
                fecDiscarded += previous.fecDecoder.discardedCount() + previous.fecDecoder.pendingCount();
            }
            fecDecoder = null;
            if (mediaSsrc >= 0) {
                createFecDecoder();
            }
        }
        previous.fecDecoder = null;
        previous.customFec = null;
        System.arraycopy(previous.delivered, 0, delivered, 0, delivered.length);
        System.arraycopy(previous.nacked, 0, nacked, 0, nacked.length);
        highestDelivered = previous.highestDelivered;
        held.putAll(previous.held);
        previous.held.clear();
        nextExpected = previous.nextExpected;
        packetTicks = previous.packetTicks;
        lastTimingSequence = previous.lastTimingSequence;
        lastTimingTimestamp = previous.lastTimingTimestamp;
        System.arraycopy(previous.seen, 0, seen, 0, seen.length);
        System.arraycopy(previous.seenTimestamps, 0, seenTimestamps, 0, seenTimestamps.length);
        heldSinceNanos = previous.heldSinceNanos;
        firSequence = previous.firSequence;
        lastKeyFrameRequestNanos = previous.lastKeyFrameRequestNanos;
        keyFrameNeededAfter = previous.keyFrameNeededAfter;
        mediaClockRate = previous.mediaClockRate;
        senderClock = previous.senderClock;
        lastSenderReport = previous.lastSenderReport;
        lastSenderReportArrival = previous.lastSenderReportArrival;
        lastSr = previous.lastSr;
        priorSr = previous.priorSr;
        priorSrArrival = previous.priorSrArrival;
        senderReports = previous.senderReports;
        bytesReceived = previous.bytesReceived;
        headerBytesReceived = previous.headerBytesReceived;
        lastPacketNanos = previous.lastPacketNanos;
        duplicated = previous.duplicated;
        discarded = previous.discarded;
        retransmittedPackets = previous.retransmittedPackets;
        retransmittedBytes = previous.retransmittedBytes;
        fecPackets = previous.fecPackets;
        fecBytes = previous.fecBytes;
        recovered = previous.recovered;
        nackCount = previous.nackCount;
        pliCount = previous.pliCount;
        firCount = previous.firCount;
        receiverRttNanos = previous.receiverRttNanos;
        totalReceiverRttNanos = previous.totalReceiverRttNanos;
        receiverRttMeasurements = previous.receiverRttMeasurements;
    }

    /// {@return the counters statistics do not expose, for tests}
    Map<String, Long> counters() {
        return Map.of("duplicated", duplicated, "discarded", discarded, "recovered", recovered,
                "retransmitted", retransmittedPackets, "fec", fecPackets, "ssrcChanges", ssrcChanges);
    }

    @Override
    public String toString() {
        return "RtpReceiveStream[mid=" + config.mid().orElse("-") + config.rid().map(rid -> ", rid=" + rid).orElse("")
                + ", ssrc=" + (mediaSsrc < 0 ? "?" : mediaSsrc) + "]";
    }
}
