package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.collect.LongRing;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.SequenceNumbers;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.extension.RepairedRtpStreamId;
import com.github.auties00.parley.rtp.extension.RtpStreamId;
import com.github.auties00.parley.rtp.fec.FecEncoder;
import com.github.auties00.parley.rtp.fec.FecFormat;
import com.github.auties00.parley.rtp.fec.FecMaskType;
import com.github.auties00.parley.rtp.fec.Red;
import com.github.auties00.parley.rtp.fec.RedEncoder;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.SenderReport;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

/// One outgoing RTP stream of a session: a sequence number space, an SSRC, its retransmission history and its
/// repair streams (RTX, RED, ULPFEC, FlexFEC or a custom [FecScheme]), as negotiated in its [SendStreamConfig].
///
/// [#send(List, long, OutgoingPacketScheduler.Priority)] turns already packetized payloads into RTP packets: it
/// assigns sequence numbers, writes the MID, RID and caller-supplied header extensions, reserves the transport-wide
/// sequence number and absolute send time the session stamps at send time, wraps them in RED when configured, stores
/// them for retransmission, generates FEC at the end of each frame, and hands everything to the session's
/// [OutgoingPacketScheduler]. [#forward(RtpPacket, int, Map, boolean, long)] does the same for packets an SFU
/// forwards without decoding them, RED and FEC included.
/// [#send(EncodedFrame, Packetizer, OutgoingPacketScheduler.Priority)] packetizes a frame first.
///
/// # Transforms
///
/// A [FrameTransform] changes the media bytes in place before they are sent: [#setFrameTransform(FrameTransform)] on
/// each frame given to [#send(EncodedFrame, Packetizer, OutgoingPacketScheduler.Priority)], before packetization, and
/// [#setPacketTransform(FrameTransform)] on each media payload, after packetization, for audio or any stream whose
/// receiver transforms packet by packet. Retransmissions, RED and FEC carry the transformed bytes; forwarded packets,
/// telephone events and padding are not transformed. A transform that drops a frame or payload drops the whole
/// frame, which [#transformDrops()] counts.
///
/// NACKs from the peer are served from the history without involving the application: as RTX when negotiated, as
/// FlexFEC retransmissions when that scheme was chosen, otherwise by resending the original packet; a packet already
/// resent within the last round trip is not resent again, and the packets resent over a window as long as the history
/// (at least a second, and as long as the longest the round trip stretched it to) plus a ninth of it never add up to
/// more bytes than the media sent over that window, however many packets the peer NACKs, so every packet still in
/// the history stays paid for by the media sent with it. PLI and FIR requests reach the configuration's
/// [SendStreamConfig#keyFrameRequestListener()].
///
/// # Reconfiguration
///
/// [#reconfigure(UnaryOperator)] changes the loss repair of the running stream, from any thread, atomically between
/// two frames: the [RetransmissionPolicy], the key frame request listener, the redundancy of RED audio (its distance,
/// payload size limit and [RedundancySelector]) and the protection of FEC (its rate and, for FlexFEC, its scheme), as
/// a deployment that tunes repair to the loss it measures does. Everything else in the [SendStreamConfig] is fixed for
/// the stream's life: the SSRCs, MID and RID identify it, and the payload types, extensions, feedback mechanisms and
/// the presence of RTX, RED and FEC were negotiated with the peer.
///
/// # Lifecycle
///
/// [RtpSession#removeSendStream(RtpSendStream)] removes the stream under the session's lock; from then on every send
/// is dropped (and counted in [#droppedPackets()]), and so is every packet the scheduler still held for it, so no
/// packet follows the BYE that announced its departure. An
/// SSRC collision (RFC 3550 section 8.2) or [#changeSsrc(long)] moves the stream to a new SSRC: the old one is
/// announced in a BYE, the counters the sender reports restart, and the history is cleared.
///
/// # Threading
///
/// Every method is thread-safe. A send returns once the session's [OutgoingPacketScheduler] took its packets; a
/// scheduler that sends a packet on the calling thread, as [OutgoingPacketScheduler#immediate()] does and a pacer does
/// for unpaced audio with nothing queued ahead, runs the whole send path below the session before the send returns,
/// so the send blocks for as long as that path does (protection, the transport, and any association or DTLS layer it
/// writes through, waiting on their locks). The key frame listener is called on the transport's RTCP reader thread
/// and must not block.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
/// @spec https://www.rfc-editor.org/rfc/rfc5104.html RFC 5104: Codec Control Messages in the RTP Audio-Visual Profile with Feedback (AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
/// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
/// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
/// @spec https://www.rfc-editor.org/rfc/rfc7667.html RFC 7667: RTP Topologies
public final class RtpSendStream {
    /// The most padding bytes one padding-only packet carries.
    static final int MAX_PADDING = 255;

    /// The empty payload of padding-only packets.
    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

    /// The window the frame rate is measured over.
    static final long FRAME_RATE_WINDOW_NANOS = 1_000_000_000L;

    /// The requesters whose last FIR sequence number is remembered; the SSRCs are the peer's to choose.
    static final int MAX_FIR_REQUESTERS = 64;

    /// The mean run length of NACKed sequence numbers above which losses count as bursty.
    static final double BURSTY_RUN_LENGTH = 1.5;

    /// The clock rate of video payload types, whose forwarded packets are paced as video.
    private static final int VIDEO_CLOCK_RATE = 90_000;

    /// How many times the average frame size a huge frame is at least, as webrtc-stats defines `hugeFramesSent`.
    static final double HUGE_FRAME_RATIO = 2.5;

    /// The frames the average a huge frame is measured against spans.
    static final int HUGE_FRAME_WINDOW = 30;

    /// The longest a stream goes without `abs-capture-time`, the interval webrtc.org's sender keeps, well within
    /// the 5 s a receiver extrapolates a value along the RTP clock.
    static final long ABS_CAPTURE_TIME_INTERVAL_NANOS = 1_000_000_000L;

    /// How far a receiver's extrapolation of the last `abs-capture-time` may drift from a frame's capture time before
    /// the frame carries its own value, webrtc.org's interpolation error bound.
    static final long ABS_CAPTURE_TIME_MAX_ERROR_NANOS = 1_000_000L;

    /// The oldest capture time, before the session's wall clock reads it, that anchors the sender report clock; an
    /// older one is taken to be on another clock than the session's, and the frame is anchored on its send time.
    static final Duration MAX_CAPTURE_AGE = Duration.ofSeconds(10);

    private final RtpSession session;
    /// Serializes the methods that build the stream's media packets (the `send` overloads,
    /// [#sendWithPayloadType], [#forward], [#drop]), media-SSRC padding and SSRC changes, so a frame keeps its
    /// packets, sequence numbers and FEC together while the session lock is let go between them, and every packet
    /// numbered in the media sequence space reaches the scheduler before the next number is taken. Taken before the
    /// session lock, never while holding it.
    private final ReentrantLock frameLock = new ReentrantLock();

    /// The transform of the frames given to [#send(EncodedFrame, Packetizer, OutgoingPacketScheduler.Priority)].
    private volatile FrameTransform frameTransform = FrameTransform.NONE;

    /// The transform of every media payload.
    private volatile FrameTransform packetTransform = FrameTransform.NONE;

    /// The frames a transform dropped, guarded by [#frameLock].
    private long transformDrops;

    /// The bytes the payloads of the frame being sent are transformed in, grown on demand and reused, guarded by
    /// [#frameLock].
    private byte[] transformArena = new byte[0];

    /// A writable buffer over [#transformArena], handed to the packet transform.
    private ByteBuffer transformBuffer = ByteBuffer.wrap(transformArena);

    /// A view over [#transformArena], moved to each transformed payload in turn as it is written into its packet.
    private ByteBuffer transformView = ByteBuffer.wrap(transformArena);

    /// The absolute index in [#transformArena] of each transformed payload of the frame being sent.
    private int[] transformedOffsets = new int[8];

    /// The length of each transformed payload of the frame being sent.
    private int[] transformedLengths = new int[8];
    /// Whether a frame is between its first packet and its FEC; guarded by the session lock. Padding then stays off
    /// the media sequence space, which the frame is still numbering.
    private boolean frameInProgress;
    /// Whether packets the stream built are being handed to the transport or the scheduler, from the end of their
    /// build to [#endDispatch()]; guarded by the session lock. A collision met meanwhile is deferred as one met
    /// while a frame is in progress, since the packets still to be sent carry the SSRC it would retire.
    private boolean dispatching;
    /// The local SSRCs of the stream that a collision hit while a frame was in progress or being dispatched, or
    /// `null` for none; guarded by the session lock. The change is made once the frame is with the scheduler, so a
    /// frame never leaves on two SSRCs.
    private List<Long> deferredCollisions;
    /// The mask the FEC encoder uses from its next batch, as the loss pattern sets it; guarded by the session lock.
    /// The encoder is read outside that lock while it computes a frame's repair packets, so it is told only between
    /// frames.
    private FecMaskType fecMaskType = FecMaskType.RANDOM;
    private volatile SendStreamConfig config;
    /// The header extension form of the stream's packets, fixed by its negotiated extensions.
    private final ExtensionForm extensionForm;
    /// The framing of the stream's header extensions: the profile word each form is written under, and whether a
    /// packet without elements carries an empty block.
    private final ExtensionLayout layout;
    /// The header extension every packet of the stream carries in place of its elements, header included, or `null`
    /// when the stream writes its own elements.
    private final byte[] constantExtension;
    /// The stamper of the element of [#stampedId], [SendTimeStamper#NONE] without one.
    private final SendTimeStamper stamper;
    /// The id of the element [#stamper] writes at send time, the first element of every packet that carries it, or
    /// `0` without a stamper.
    private final int stampedId;
    /// Whether the stream carries a raw stream: it has no clock, so it sends no sender report and is never padded.
    private final boolean clockless;
    /// Whether the packet being written is the first of its frame, as the stamper is told; guarded by the session
    /// lock.
    private boolean writingFrameStart;
    /// Whether the packet being written belongs to a key frame, as the stamper is told; guarded by the session lock.
    private boolean writingKeyFrame;
    private final OptionalInt midId;
    private final OptionalInt ridId;
    private final OptionalInt repairedRidId;
    private final OptionalInt transportSequenceId;
    private final OptionalInt absSendTimeId;
    private final OptionalInt absCaptureTimeId;
    private final OptionalInt toffsetId;
    private final OptionalInt videoTimingId;
    private final PacketHistory history;
    /// The `MID` value, encoded once; `null` without the extension. Guarded by the session lock, like every field
    /// below that is not final.
    private byte[] midValue;
    /// The `RtpStreamId` value, encoded once; `null` without a RID or the extension.
    private byte[] ridValue;
    /// The `RepairedRtpStreamId` value, encoded once; `null` without a RID or the extension.
    private byte[] repairedRidValue;
    /// Whether the peer sent a reception report about the media SSRC, so it has bound the SSRC and the media packets
    /// stop carrying the MID and RID; packets on the RTX and FlexFEC SSRCs, whose reports do not reach the stream,
    /// keep carrying them.
    private boolean acknowledged;
    /// The header extensions of the packet being written: ids, lengths, and the value as constant bytes, a buffer,
    /// or neither for a zeroed placeholder the sender stamps later.
    private int[] extensionIds = new int[8];
    /// The value lengths of the packet being written.
    private int[] extensionLengths = new int[8];
    /// The constant values of the packet being written.
    private byte[][] extensionConstants = new byte[8][];
    /// The buffer values of the packet being written.
    private ByteBuffer[] extensionBuffers = new ByteBuffer[8];
    /// The offsets, from the packet's first byte, of the transport-wide sequence number and abs-send-time values of
    /// the packet last written, or `-1` without them.
    private int writtenTransportSequenceOffset;
    /// The offset of the abs-send-time value of the packet last written, or `-1`.
    private int writtenAbsSendTimeOffset;
    /// The offset of the transmission time offset value of the packet last written, or `-1`.
    private int writtenToffsetOffset;
    /// The length of the transmission time offset value of the packet last written.
    private int writtenToffsetLength;
    /// The offset of the `video-timing` value of the packet last written, or `-1`.
    private int writtenVideoTimingOffset;
    /// The length of the `video-timing` value of the packet last written.
    private int writtenVideoTimingLength;
    /// The header length of the packet last written.
    private int writtenHeaderLength;
    /// The payload length of the packet last written.
    private int writtenPayloadLength;
    /// The bytes before the payload of the repair packet last written (its header, and the RED header of a ULPFEC
    /// packet), which the FEC encoder leaves free in the next repair payloads so they are written in place.
    private int fecHeadroom;
    /// The RED encoder, or `null` without RED; replaced by [#reconfigure(UnaryOperator)] holding [#frameLock] and the
    /// session lock, and read under both.
    private RedEncoder redEncoder;
    /// The selector of [#redEncoder], told of every reception report about the stream; `null` without RED. Replaced
    /// with [#redEncoder].
    private RedundancySelector redSelector;
    /// The RED encoder whose header [#write] puts after the prefix of the packet being written, so the redundant
    /// frames go from the history straight into the packet; `null` outside [#buildMedia] of a RED stream.
    private RedEncoder writingRed;
    /// The media payload type of the frame [#writingRed] wraps.
    private int writingRedPayloadType;
    /// The RTP timestamp of the frame [#writingRed] wraps.
    private long writingRedTimestamp;
    private FecEncoder fecEncoder;
    /// The encoder of a custom FEC scheme ([FecConfig.Custom]), or `null`; replaced, like [#fecEncoder], when the
    /// media SSRC changes.
    private FecScheme.Encoder customFecEncoder;
    /// The block layout of the last forwarded ULPFEC-in-RED packet, reused for every one; guarded by the session
    /// lock, created at the first.
    private Red.Layout forwardedRed;
    /// The block layout of the last redundant audio packet retransmitted over RTX, reused for every one; guarded by
    /// the session lock, created at the first.
    private Red.Layout retransmittedRed;
    private int sequence;
    private int rtxSequence;
    /// The history entries a padding round replays, newest first, reused between rounds; guarded by the session
    /// lock, as [#padding(int, List)] is.
    private final PacketHistory.Entry[] paddingCandidates = new PacketHistory.Entry[64];
    /// The original sequence number an RTX packet starts its payload with (RFC 4588), rewritten for each one and
    /// written ahead of the original payload, so the payload is copied once, into the packet; guarded by the session
    /// lock.
    private final ByteBuffer rtxOriginalSequence = ByteBuffer.allocate(2);
    private int flexfecSequence;
    /// The RTP timestamp of the newest packet sent, before the first one the random base RFC 3550 section 5.1 asks
    /// for, from which a forwarded stream anchors the first packet it forwards.
    private long lastRtpTimestamp;
    /// The clock rate of the payload type of the last frame, which the sender report clock advances at.
    private int lastClockRate;
    /// The payload type of the last media frame sent.
    private volatile int lastPayloadType = -1;
    /// The capture instant of the last frame on the session clock, the sender report clock's anchor: the capture time
    /// the frame carries, else its send time; [Long#MIN_VALUE] before the first.
    private long lastCaptureNanos = Long.MIN_VALUE;
    /// The `abs-capture-time` value the next media packet carries, or `null`; set for the first packet of a frame.
    private byte[] pendingAbsCaptureTime;
    /// The RTP timestamp of the last frame that carried `abs-capture-time`.
    private long absCaptureRtpTimestamp;
    /// The capture time of that frame, in nanoseconds since the epoch.
    private long absCaptureEpochNanos;
    /// The clock rate of that frame.
    private int absCaptureClockRate;
    /// When that frame was sent, on the session clock, or [Long#MIN_VALUE] before any.
    private long absCaptureSentNanos = Long.MIN_VALUE;
    private long lastSentNanos = Long.MIN_VALUE;
    /// Set under the session lock; read without it by the sender, which drops the packets a pacer still held unless
    /// the stream was replaced.
    private volatile boolean removed;
    /// The stream that replaced this one for the same source, which takes what this one is asked to send and the
    /// packets its pacer still held, or `null`; set under the session lock before [#removed].
    private volatile RtpSendStream successor;
    private final Map<Long, Integer> lastFirSequence = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, Integer> eldest) {
            return size() > MAX_FIR_REQUESTERS;
        }
    };
    private RtpStreamRewriter rewriter;
    private boolean forwardingKeyFrame;
    /// The payload bytes of the forwarded frame so far.
    private int forwardingFrameBytes;
    /// Whether the newest forwarded video packet left its frame open (no marker bit); guarded by the session lock.
    /// Padding then stays off the media sequence space, as for [#frameInProgress], since the frame's next packets
    /// take the numbers right after it.
    private boolean forwardedFrameOpen;
    private double nackRunLength = 1;

    /// The RTP packets sent on the media and RTX SSRCs: media, retransmissions, padding, and FEC carried in RED.
    private long packetsSent;
    /// The payload bytes of those packets.
    private long bytesSent;
    /// The header and padding bytes of those packets.
    private long headerBytesSent;
    /// The media payload bytes the stream sent, never reset.
    private long mediaPayloadVolume;
    /// The bytes of every packet the stream sent but padding (media, retransmissions and FEC, on any of its SSRCs),
    /// headers included, never reset.
    private long protectedVolume;
    /// The packets sent on the media SSRC, the sender report's packet count.
    private long reportedPackets;
    /// The payload octets of those packets, the sender report's octet count.
    private long reportedOctets;
    /// Bounds what NACKs make the stream resend.
    private final RetransmissionBudget retransmissionBudget;
    /// How many times one packet of the history is resent at most; changed by [#reconfigure(UnaryOperator)] under the
    /// session lock, and read under it.
    private int maxResends;
    /// The NACKed packets not resent because the retransmission budget was spent.
    private long retransmissionsDeclined;
    private long retransmittedPacketsSent;
    private long retransmittedBytesSent;
    private long fecPacketsSent;
    private long paddingPacketsSent;
    private long nackCount;
    private long pliCount;
    private long firCount;
    private long droppedPackets;
    private long framesSent;
    private long keyFramesSent;
    private long hugeFramesSent;
    private long totalEncodedBytesTarget;
    private long totalEncodeTimeNanos;
    private long qpSum;
    private boolean qpReported;
    /// The sizes of the last [#HUGE_FRAME_WINDOW] frames, oldest first, and their sum.
    private final LongRing recentFrameSizes = new LongRing(HUGE_FRAME_WINDOW + 1);
    private long recentFrameBytes;
    private OptionalInt frameWidth = OptionalInt.empty();
    private OptionalInt frameHeight = OptionalInt.empty();
    /// The frames whose size differed from that of the last frame before them whose size was given; written under
    /// the session's lock, read without it by [#frameSizeChanges()].
    private volatile long frameSizeChanges;
    /// When the frames of the last [#FRAME_RATE_WINDOW_NANOS] were sent, oldest first; the ring grows only for a
    /// frame rate above its capacity.
    private final LongRing frameTimes = new LongRing(64);
    private long firstFrameNanos = Long.MIN_VALUE;
    private long totalPacketSendDelayNanos;
    private ReceptionReport lastReport;
    /// The sequence number of the first packet written on the media SSRC, or `-1` before one: the receiver's
    /// extended sequence numbers count from it, so the packets it received follow from its reports.
    private int firstSequence = -1;
    private long reportsReceived;
    private long lastRttNanos = -1;
    /// When [#lastReport] arrived, in nanoseconds of the session's clock.
    private long lastReportNanos;
    private long totalRttNanos;
    private long rttMeasurements;

    /// Creates a stream.
    ///
    /// @param initialSequence        the first sequence number of the media SSRC
    /// @param initialRtxSequence     the first sequence number of the RTX SSRC
    /// @param initialFlexfecSequence the first sequence number of the FlexFEC SSRC
    /// @param initialTimestamp       the RTP timestamp a forwarded stream starts at, an unsigned 32-bit value
    RtpSendStream(RtpSession session, SendStreamConfig config, int initialSequence, int initialRtxSequence,
                  int initialFlexfecSequence, long initialTimestamp) {
        this(session, config, initialSequence, initialRtxSequence, initialFlexfecSequence, initialTimestamp, false);
    }

    /// Creates a stream, with or without a clock.
    ///
    /// @param clockless whether the stream carries a raw stream, which sends no sender report and is never padded
    RtpSendStream(RtpSession session, SendStreamConfig config, int initialSequence, int initialRtxSequence,
                  int initialFlexfecSequence, long initialTimestamp, boolean clockless) {
        this.session = session;
        this.clockless = clockless;
        this.config = config;
        var extensions = config.extensions();
        this.midId = extensions.idOf(HeaderExtensionUris.MID);
        this.ridId = config.rid().isPresent() ? extensions.idOf(HeaderExtensionUris.RTP_STREAM_ID)
                : OptionalInt.empty();
        this.repairedRidId = config.rid().isPresent() ? extensions.idOf(HeaderExtensionUris.REPAIRED_RTP_STREAM_ID)
                : OptionalInt.empty();
        this.transportSequenceId = extensions.idOf(extensions.transportSequenceUri());
        this.absSendTimeId = extensions.idOf(extensions.sendTimeUri());
        this.layout = extensions.layout();
        this.constantExtension = extensions.constantExtension().map(RtpSendStream::bytesOf).orElse(null);
        this.stamper = config.stamper();
        this.stampedId = stamper == SendTimeStamper.NONE ? 0
                : extensions.idOf(extensions.stampedUri().orElseThrow()).orElseThrow();
        this.absCaptureTimeId = extensions.idOf(HeaderExtensionUris.ABS_CAPTURE_TIME);
        this.toffsetId = extensions.idOf(HeaderExtensionUris.TOFFSET);
        this.videoTimingId = extensions.idOf(HeaderExtensionUris.VIDEO_TIMING);
        this.extensionForm = ExtensionForm.of(config);
        var retransmission = config.retransmission();
        this.history = config.feedback().contains(FeedbackMechanism.NACK)
                ? new PacketHistory(retransmission.historyLength().toNanos(), retransmission.maxHistoryPackets())
                : null;
        this.retransmissionBudget = new RetransmissionBudget(retransmission.historyLength().toNanos(),
                retransmission.budgetPercent());
        this.maxResends = retransmission.maxResends();
        this.redSelector = config.red().map(RtpSendStream::createRedSelector).orElse(null);
        this.redEncoder = config.red().map(red -> new RedEncoder(red.distance(), red.maxPayloadSize(),
                redSelector)).orElse(null);
        this.fecEncoder = createFecEncoder(config);
        this.customFecEncoder = createCustomFecEncoder(config);
        encodeConstants(config);
        this.sequence = initialSequence & 0xFFFF;
        this.rtxSequence = initialRtxSequence & 0xFFFF;
        this.flexfecSequence = initialFlexfecSequence & 0xFFFF;
        this.lastRtpTimestamp = initialTimestamp & 0xFFFF_FFFFL;
    }

    /// Encodes the extension values that are the same in every packet of the stream.
    private void encodeConstants(SendStreamConfig config) {
        midValue = midId.isPresent() ? bytesOf(new Mid(config.mid()).encode()) : null;
        ridValue = ridId.isPresent() ? bytesOf(new RtpStreamId(config.rid().orElseThrow()).encode()) : null;
        repairedRidValue = repairedRidId.isPresent()
                ? bytesOf(new RepairedRtpStreamId(config.rid().orElseThrow()).encode()) : null;
    }

    /// {@return the remaining bytes of `buffer`}
    private static byte[] bytesOf(ByteBuffer buffer) {
        var bytes = new byte[buffer.remaining()];
        buffer.get(buffer.position(), bytes);
        return bytes;
    }

    private static FecEncoder createFecEncoder(SendStreamConfig config) {
        return config.fec().map(fec -> switch (fec) {
            case FecConfig.Ulpfec ulpfec -> FecEncoder.create(FecFormat.ULPFEC, config.ssrc(),
                    ulpfec.protectionPercent());
            case FecConfig.Flexfec flexfec -> switch (flexfec.scheme()) {
                case FecConfig.FlexfecScheme.Mask _ -> FecEncoder.create(flexfec.draft03() ? FecFormat.FLEXFEC_03
                        : FecFormat.FLEXFEC, config.ssrc(), flexfec.protectionPercent());
                case FecConfig.FlexfecScheme.RowColumn(var columns, var rows, var rowParity) ->
                        FecEncoder.rowColumn(config.ssrc(), columns, rows, rowParity);
                case FecConfig.FlexfecScheme.Retransmission _ ->
                        FecEncoder.retransmission(config.ssrc(), flexfec.protectionPercent());
            };
            case FecConfig.Custom _ -> null;
        }).orElse(null);
    }

    /// {@return the selector the factory of `red` creates for this stream}
    private static RedundancySelector createRedSelector(RedConfig red) {
        return Objects.requireNonNull(red.selectorFactory().create(), "the selector factory returned no selector");
    }

    /// {@return the encoder of the configuration's custom FEC scheme for its media SSRC, or `null` without one}
    private static FecScheme.Encoder createCustomFecEncoder(SendStreamConfig config) {
        if (config.fec().orElse(null) instanceof FecConfig.Custom custom) {
            return Objects.requireNonNull(custom.scheme().newEncoder(config.ssrc(), custom.protectionPercent()),
                    "the FEC scheme returned no encoder");
        }
        return null;
    }

    /// What the send statistics record of a frame: whether it is a key frame, and what the encoder reports about it
    /// when it does (picture size, the size it aimed for, how long it took, its quantizer).
    ///
    /// @param keyFrame           whether the frame is a key frame
    /// @param width              the picture width in pixels, if known
    /// @param height             the picture height in pixels, if known
    /// @param encodedBytesTarget the size in bytes the encoder aimed for, its target bitrate over its frame rate, if
    ///                           it reports one
    /// @param encodeTime         how long encoding the frame took, if the encoder reports it
    /// @param qp                 the frame's quantizer parameter, in the codec's own scale, if the encoder reports
    ///                           it
    /// @param captureTime        when the frame was captured, on the session's [wall clock][RtpSession#wallClock()],
    ///                           if known: it anchors the RTP to NTP mapping of the sender reports, so a receiver
    ///                           synchronizing streams from them sees each frame at its capture instant whatever
    ///                           its encoder's latency, and it is sent in `abs-capture-time` when the stream
    ///                           negotiated it; without it the frame is anchored on the time it is sent
    /// @spec https://www.w3.org/TR/webrtc-stats/#outboundrtpstats-dict* W3C Identifiers for WebRTC's Statistics API: RTCOutboundRtpStreamStats
    /// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/abs-capture-time/README.md WebRTC: Absolute Capture Time
    public record FrameInfo(boolean keyFrame, OptionalInt width, OptionalInt height, OptionalLong encodedBytesTarget,
                            Optional<Duration> encodeTime, OptionalInt qp, Optional<Instant> captureTime) {
        /// A delta frame of unknown size.
        public static final FrameInfo DELTA = of(false);

        /// Checks the fields.
        ///
        /// @throws IllegalArgumentException if a dimension or the target is not positive, the encode time is
        ///                                  negative, or the quantizer is negative
        public FrameInfo {
            Objects.requireNonNull(width, "width cannot be null");
            Objects.requireNonNull(height, "height cannot be null");
            Objects.requireNonNull(encodedBytesTarget, "encodedBytesTarget cannot be null");
            Objects.requireNonNull(encodeTime, "encodeTime cannot be null");
            Objects.requireNonNull(qp, "qp cannot be null");
            Objects.requireNonNull(captureTime, "captureTime cannot be null");
            if (width.isPresent() && width.getAsInt() <= 0 || height.isPresent() && height.getAsInt() <= 0) {
                throw new IllegalArgumentException("dimensions must be positive");
            }
            if (encodedBytesTarget.isPresent() && encodedBytesTarget.getAsLong() <= 0) {
                throw new IllegalArgumentException("encodedBytesTarget must be positive");
            }
            if (encodeTime.isPresent() && encodeTime.get().isNegative()) {
                throw new IllegalArgumentException("encodeTime cannot be negative");
            }
            if (qp.isPresent() && qp.getAsInt() < 0) {
                throw new IllegalArgumentException("qp cannot be negative");
            }
        }

        /// {@return a copy with the size in bytes the encoder aimed for}
        ///
        /// @param bytes the target, positive
        /// @throws IllegalArgumentException if `bytes` is not positive
        public FrameInfo withEncodedBytesTarget(long bytes) {
            return new FrameInfo(keyFrame, width, height, OptionalLong.of(bytes), encodeTime, qp, captureTime);
        }

        /// {@return a copy with the time encoding took}
        ///
        /// @param time the encode time, not negative
        /// @throws IllegalArgumentException if `time` is negative
        public FrameInfo withEncodeTime(Duration time) {
            return new FrameInfo(keyFrame, width, height, encodedBytesTarget, Optional.of(time), qp, captureTime);
        }

        /// {@return a copy with the quantizer parameter}
        ///
        /// @param value the quantizer, not negative
        /// @throws IllegalArgumentException if `value` is negative
        public FrameInfo withQp(int value) {
            return new FrameInfo(keyFrame, width, height, encodedBytesTarget, encodeTime, OptionalInt.of(value),
                    captureTime);
        }

        /// {@return a copy with the time the frame was captured, on the session's wall clock}
        ///
        /// @param time the capture time
        public FrameInfo withCaptureTime(Instant time) {
            Objects.requireNonNull(time, "time cannot be null");
            return new FrameInfo(keyFrame, width, height, encodedBytesTarget, encodeTime, qp, Optional.of(time));
        }

        /// {@return the information of a frame the encoder reports nothing more about}
        ///
        /// @param keyFrame whether the frame is a key frame
        public static FrameInfo of(boolean keyFrame) {
            return new FrameInfo(keyFrame, OptionalInt.empty(), OptionalInt.empty(), OptionalLong.empty(),
                    Optional.empty(), OptionalInt.empty(), Optional.empty());
        }

        /// {@return a copy with the picture size}
        ///
        /// @param width  the width in pixels, positive
        /// @param height the height in pixels, positive
        /// @throws IllegalArgumentException if a dimension is not positive
        public FrameInfo withSize(int width, int height) {
            return new FrameInfo(keyFrame, OptionalInt.of(width), OptionalInt.of(height), encodedBytesTarget,
                    encodeTime, qp, captureTime);
        }

        /// {@return a key frame of a known size}
        ///
        /// @param width  the width in pixels
        /// @param height the height in pixels
        public static FrameInfo ofKeyFrame(int width, int height) {
            return of(true).withSize(width, height);
        }
    }

    /// {@return the configuration, with the SSRCs the stream uses now}
    public SendStreamConfig config() {
        return config;
    }

    /// {@return the RTP timestamp at which another source sent on the stream now continues it: the timestamp of the
    /// newest packet sent, advanced by the wall time elapsed since, at least one tick of the stream's clock, or the
    /// stream's random initial timestamp before it sent anything}
    ///
    /// A sender that moves the stream from one source of timestamps to another (packets it forwards, frames it
    /// encodes, RFC 4733 events) starts the new one here, so all of them share the stream's timestamp base. After
    /// the stream was replaced, the stream that replaced it answers.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1 RFC 3550 section 5.1: RTP Fixed Header Fields
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html#section-2.5.1.2 RFC 4733 section 2.5.1.2: Event Timestamps
    public long continuationTimestamp() {
        RtpSendStream next;
        var lock = session.lock();
        lock.lock();
        try {
            next = removed ? successor : null;
            if (next == null) {
                return forwardingAnchorTimestamp(session.now());
            }
        } finally {
            lock.unlock();
        }
        return next.continuationTimestamp();
    }

    /// Sends payloads that carry their own marker bits and header extension values, as a packetizer produces them,
    /// counted as one delta frame of unknown size.
    ///
    /// FEC is generated after a payload whose marker bit is set, the end of a frame. After the stream was removed
    /// the payloads are dropped.
    ///
    /// @param payloads     the payloads, in order, at least one
    /// @param rtpTimestamp the RTP timestamp, an unsigned 32-bit value
    /// @param priority     the scheduling priority
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if `payloads` is empty or `rtpTimestamp` is out of range
    /// @throws IllegalStateException    if the session is closed
    public void send(List<PacketizedPayload> payloads, long rtpTimestamp, OutgoingPacketScheduler.Priority priority)
            throws IOException {
        send(payloads, rtpTimestamp, priority, FrameInfo.DELTA);
    }

    /// Sends the payloads of one frame, recording it in the frame counters of the statistics.
    ///
    /// FEC is generated after a payload whose marker bit is set, the end of a frame. After the stream was removed
    /// the payloads are dropped.
    ///
    /// @param payloads     the payloads, in order, at least one
    /// @param rtpTimestamp the RTP timestamp, an unsigned 32-bit value
    /// @param priority     the scheduling priority
    /// @param frame        what the statistics record of the frame
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if `payloads` is empty or `rtpTimestamp` is out of range
    /// @throws IllegalStateException    if the session is closed
    public void send(List<PacketizedPayload> payloads, long rtpTimestamp, OutgoingPacketScheduler.Priority priority,
                     FrameInfo frame) throws IOException {
        send(payloads, rtpTimestamp, priority, frame, config.payloadType());
    }

    /// Sends the payloads of one frame with the media payload type or one of the configured
    /// [alternatives][SendStreamConfig#alternatives()], recording it in the frame counters of the statistics.
    ///
    /// The frame is sent as one of the media payload type is: wrapped in RED or protected by FEC when configured,
    /// kept for retransmission, and moving the sender report clock, which then advances at the payload type's clock
    /// rate. A retransmission of its packets takes the RTX payload type whose `apt` is the payload type. After the
    /// stream was removed the payloads are dropped.
    ///
    /// @param payloads     the payloads, in order, at least one
    /// @param rtpTimestamp the RTP timestamp, an unsigned 32-bit value, in the payload type's clock rate
    /// @param priority     the scheduling priority
    /// @param frame        what the statistics record of the frame
    /// @param payloadType  the media payload type or an alternative
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if `payloads` is empty, `rtpTimestamp` is out of range or the stream does
    ///                                  not send `payloadType`
    /// @throws IllegalStateException    if the session is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
    public void send(List<PacketizedPayload> payloads, long rtpTimestamp, OutgoingPacketScheduler.Priority priority,
                     FrameInfo frame, int payloadType) throws IOException {
        Objects.requireNonNull(payloads, "payloads cannot be null");
        Objects.requireNonNull(priority, "priority cannot be null");
        Objects.requireNonNull(frame, "frame cannot be null");
        if (payloads.isEmpty()) {
            throw new IllegalArgumentException("payloads cannot be empty");
        }
        checkTimestamp(rtpTimestamp);
        var clockRate = config.clockRateOf(payloadType);
        if (clockRate < 0) {
            throw new IllegalArgumentException("the stream does not send payload type " + payloadType);
        }
        var outgoing = new ArrayList<RtpSession.Outgoing>(payloads.size() + 2);
        RtpSendStream next;
        int built;
        frameLock.lock();
        try {
            try {
                var transform = packetTransform;
                var transformed = transform != FrameTransform.NONE;
                if (transformed && !transformPayloads(transform, payloads, rtpTimestamp)) {
                    transformDrops++;
                    return;
                }
                built = buildFrame(payloads, rtpTimestamp, priority, frame, payloadType, clockRate, transformed,
                        outgoing);
                next = built < payloads.size() ? successor : null;
                if (built == payloads.size() || next != null) {
                    // Still under the frame lock, so media-SSRC padding cannot take a number between the frame's
                    // numbers and the moment the scheduler holds its packets
                    session.dispatch(outgoing);
                }
            } finally {
                endDispatch();
            }
        } finally {
            frameLock.unlock();
        }
        if (next != null) {
            next.handOff(payloads.subList(built, payloads.size()), rtpTimestamp, priority, frame, payloadType);
        }
    }

    /// Transforms the payloads of one frame with the packet transform, each its header followed by its body, into
    /// [#transformArena], recording where each result lies. Called holding [#frameLock].
    ///
    /// @return whether every payload was transformed; `false` when the transform dropped one, or returned a range
    ///         outside the room it declared
    private boolean transformPayloads(FrameTransform transform, List<PacketizedPayload> payloads, long rtpTimestamp) {
        var headroom = transform.headroom();
        var tailroom = transform.tailroom();
        if (headroom < 0 || tailroom < 0) {
            return false;
        }
        var count = payloads.size();
        var needed = 0L;
        for (var index = 0; index < count; index++) {
            needed += (long) headroom + payloads.get(index).length() + tailroom;
        }
        if (needed > Integer.MAX_VALUE - 8) {
            return false;
        }
        if (transformArena.length < needed) {
            var grown = Math.max(needed, Math.min(Integer.MAX_VALUE - 8, 2L * transformArena.length));
            transformArena = new byte[(int) grown];
            transformBuffer = ByteBuffer.wrap(transformArena);
            transformView = ByteBuffer.wrap(transformArena);
        }
        if (transformedOffsets.length < count) {
            transformedOffsets = new int[Math.max(count, 2 * transformedOffsets.length)];
            transformedLengths = new int[transformedOffsets.length];
        }
        var ssrc = config.ssrc();
        var cursor = 0;
        for (var index = 0; index < count; index++) {
            var payload = payloads.get(index);
            var start = cursor + headroom;
            var header = payload.header();
            var headerLength = header.remaining();
            header.get(header.position(), transformArena, start, headerLength);
            var body = payload.body();
            var bodyLength = body.remaining();
            body.get(body.position(), transformArena, start + headerLength, bodyLength);
            var length = headerLength + bodyLength;
            var range = transform.transform(ssrc, rtpTimestamp, transformBuffer, start, length);
            if (!FrameTransform.isWithin(range, start, length, headroom, tailroom)) {
                return false;
            }
            transformedOffsets[index] = FrameTransform.offsetOf(range);
            transformedLengths[index] = FrameTransform.lengthOf(range);
            cursor = start + length + tailroom;
        }
        return true;
    }

    /// Packetizes and sends one frame of the media payload type, recording it in the frame counters of the
    /// statistics as a key or delta frame with the frame's capture time.
    ///
    /// The frame first goes through the [frame transform][#setFrameTransform(FrameTransform)], if one is set, then
    /// through `packetizer`, and its payloads are sent as [#send(List, long, OutgoingPacketScheduler.Priority,
    /// FrameInfo, int)] sends them, at the frame's RTP timestamp.
    ///
    /// @param frame      the frame
    /// @param packetizer the packetizer of the stream's payload format
    /// @param priority   the scheduling priority
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if the packetizer rejects the frame
    /// @throws IllegalStateException    if the session is closed
    public void send(EncodedFrame frame, Packetizer packetizer, OutgoingPacketScheduler.Priority priority)
            throws IOException {
        Objects.requireNonNull(frame, "frame cannot be null");
        var info = FrameInfo.of(frame.keyFrame());
        if (frame.captureTime().isPresent()) {
            info = info.withCaptureTime(frame.captureTime().get());
        }
        send(frame, packetizer, priority, info, config.payloadType());
    }

    /// Packetizes and sends one frame with the media payload type or one of the configured
    /// [alternatives][SendStreamConfig#alternatives()], recording it in the frame counters of the statistics.
    ///
    /// The frame first goes through the [frame transform][#setFrameTransform(FrameTransform)], if one is set, then
    /// through `packetizer`, and its payloads are sent as [#send(List, long, OutgoingPacketScheduler.Priority,
    /// FrameInfo, int)] sends them, at the frame's RTP timestamp. Frames are transformed, packetized and sent one at
    /// a time, in the order of the calls.
    ///
    /// @implNote This implementation copies a transformed frame into one new array with the transform's room around
    ///           it, which the payloads then slice, so they stay valid however long the scheduler holds them; an
    ///           untransformed frame is packetized as it is.
    /// @param frame       the frame
    /// @param packetizer  the packetizer of the payload type's format
    /// @param priority    the scheduling priority
    /// @param info        what the statistics record of the frame
    /// @param payloadType the media payload type or an alternative
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if the packetizer rejects the frame or the stream does not send
    ///                                  `payloadType`
    /// @throws IllegalStateException    if the session is closed
    public void send(EncodedFrame frame, Packetizer packetizer, OutgoingPacketScheduler.Priority priority,
                     FrameInfo info, int payloadType) throws IOException {
        Objects.requireNonNull(frame, "frame cannot be null");
        Objects.requireNonNull(packetizer, "packetizer cannot be null");
        Objects.requireNonNull(priority, "priority cannot be null");
        Objects.requireNonNull(info, "info cannot be null");
        frameLock.lock();
        try {
            var sent = transformed(frame);
            if (sent != null) {
                send(packetizer.packetize(sent), frame.rtpTimestamp(), priority, info, payloadType);
            }
        } finally {
            frameLock.unlock();
        }
    }

    /// {@return a frame through the stream's [frame transform][#setFrameTransform(FrameTransform)]: the frame itself
    /// when there is none, the transformed frame over a new array, or an empty optional when the transform dropped
    /// it, which [#transformDrops()] counts}
    ///
    /// For an application that packetizes the frame itself, or adds to its payloads before they are sent; the
    /// frames it transforms here are transformed one at a time, as those of
    /// [#send(EncodedFrame, Packetizer, OutgoingPacketScheduler.Priority)] are.
    ///
    /// @param frame the frame
    public Optional<EncodedFrame> transformFrame(EncodedFrame frame) {
        Objects.requireNonNull(frame, "frame cannot be null");
        frameLock.lock();
        try {
            return Optional.ofNullable(transformed(frame));
        } finally {
            frameLock.unlock();
        }
    }

    /// {@return a frame through the frame transform, or `null` when it dropped the frame}; called holding
    /// [#frameLock]
    private EncodedFrame transformed(EncodedFrame frame) {
        var transform = frameTransform;
        if (transform == FrameTransform.NONE) {
            return frame;
        }
        var headroom = transform.headroom();
        var tailroom = transform.tailroom();
        var data = frame.data();
        var length = data.remaining();
        if (headroom < 0 || tailroom < 0 || (long) headroom + length + tailroom > Integer.MAX_VALUE - 8) {
            transformDrops++;
            return null;
        }
        var array = new byte[headroom + length + tailroom];
        data.get(data.position(), array, headroom, length);
        var range = transform.transform(config.ssrc(), frame.rtpTimestamp(), ByteBuffer.wrap(array), headroom, length);
        if (!FrameTransform.isWithin(range, headroom, length, headroom, tailroom)) {
            transformDrops++;
            return null;
        }
        return frame.withData(ByteBuffer.wrap(array, FrameTransform.offsetOf(range), FrameTransform.lengthOf(range)));
    }

    /// Makes every frame given to [#send(EncodedFrame, Packetizer, OutgoingPacketScheduler.Priority)] go through a
    /// transform before it is packetized, replacing the previous one; [FrameTransform#NONE] removes it.
    ///
    /// The transform applies from the next frame sent, and to the stream that replaces this one after an SSRC
    /// change, unless that stream has a transform of its own. The packetizer reads the transformed frame, so a
    /// transform leaves the bytes the payload format reads as they were
    /// ([the frame transform contract][FrameTransform##frames-and-payload-formats-heading] names them).
    ///
    /// @param transform the transform
    public void setFrameTransform(FrameTransform transform) {
        frameTransform = Objects.requireNonNull(transform, "transform cannot be null");
    }

    /// {@return the transform of the frames the stream packetizes, [FrameTransform#NONE] when there is none}
    public FrameTransform frameTransform() {
        return frameTransform;
    }

    /// Makes every media payload the stream sends go through a transform after packetization, before it is written
    /// into its packet, replacing the previous one; [FrameTransform#NONE] removes it.
    ///
    /// The transform gets each payload, its payload header included, in a buffer the stream reuses, with the room it
    /// declares around it, and the packet carries the result, so a packet grows by up to the transform's headroom and
    /// tailroom: a packetizer that fills the path's packet size leaves that much room
    /// ([com.github.auties00.parley.payload.PacketizerConfig]). It applies from the next frame sent, and to the stream
    /// that replaces this one after an SSRC change, unless that stream has a transform of its own.
    ///
    /// @param transform the transform
    public void setPacketTransform(FrameTransform transform) {
        packetTransform = Objects.requireNonNull(transform, "transform cannot be null");
    }

    /// {@return the transform of the payloads the stream sends, [FrameTransform#NONE] when there is none}
    public FrameTransform packetTransform() {
        return packetTransform;
    }

    /// {@return the frames not sent because a transform dropped them or returned a range outside the room it
    /// declared}
    public long transformDrops() {
        frameLock.lock();
        try {
            return transformDrops;
        } finally {
            frameLock.unlock();
        }
    }

    /// Sends, on the stream that replaced its predecessor, the payloads of a frame the predecessor was asked to send
    /// after the replacement: the payload type must be one this stream sends, or the payloads are dropped.
    private void handOff(List<PacketizedPayload> payloads, long rtpTimestamp,
                         OutgoingPacketScheduler.Priority priority, FrameInfo frame, int payloadType)
            throws IOException {
        if (config.clockRateOf(payloadType) < 0) {
            countDropped(payloads.size());
            return;
        }
        send(payloads, rtpTimestamp, priority, frame, payloadType);
    }

    /// Counts packets dropped unsent.
    private void countDropped(int packets) {
        var lock = session.lock();
        lock.lock();
        try {
            droppedPackets += packets;
        } finally {
            lock.unlock();
        }
    }

    /// Builds the packets of one frame into `outgoing`. Called holding [#frameLock], not the session lock.
    ///
    /// The session lock is held for one packet at a time, and not while the FEC encoder computes the frame's repair
    /// packets, so the transport's receive path, which takes the same lock for every packet it routes, never waits
    /// behind a whole frame being copied and protected.
    ///
    /// @return the payloads built: all of them, or those before the stream was removed, the rest counted as
    ///         dropped unless a stream replaced this one and takes them
    ///
    /// @param transformed whether the payloads were transformed into [#transformArena], whose ranges replace their
    ///                    headers and bodies
    private int buildFrame(List<PacketizedPayload> payloads, long rtpTimestamp,
                               OutgoingPacketScheduler.Priority priority, FrameInfo frame, int payloadType,
                               int clockRate, boolean transformed, List<RtpSession.Outgoing> outgoing) {
        var lock = session.lock();
        var flushes = payloads.getLast().marker();
        var frameBytes = 0;
        var now = 0L;
        try {
            for (var index = 0; index < payloads.size(); index++) {
                var payload = payloads.get(index);
                lock.lock();
                try {
                    session.checkOpen();
                    if (removed) {
                        if (successor == null) {
                            droppedPackets += payloads.size() - index;
                        }
                        return index;
                    }
                    if (index == 0) {
                        now = session.now();
                        frameInProgress = true;
                        lastRtpTimestamp = rtpTimestamp;
                        lastClockRate = clockRate;
                        lastPayloadType = payloadType;
                        lastCaptureNanos = captureNanosOf(frame, now);
                        reserveOwnSequences(payloads.size());
                        if (frame.captureTime().isPresent()) {
                            stampAbsCaptureTime(frame.captureTime().get(), rtpTimestamp, clockRate,
                                    frame.keyFrame(), now);
                        }
                    }
                    ByteBuffer header;
                    ByteBuffer body;
                    if (transformed) {
                        header = EMPTY;
                        var offset = transformedOffsets[index];
                        body = transformView.clear().position(offset).limit(offset + transformedLengths[index]);
                    } else {
                        header = payload.header();
                        body = payload.body();
                    }
                    frameBytes += body.remaining();
                    var seq = sequence;
                    sequence = (sequence + 1) & 0xFFFF;
                    writingFrameStart = index == 0;
                    writingKeyFrame = frame.keyFrame();
                    buildMedia(header, body, payload.marker(), payload.extensions(), List.of(),
                            payloadType, seq, rtpTimestamp, priority, now, flushes, outgoing);
                } finally {
                    pendingAbsCaptureTime = null;
                    writingFrameStart = false;
                    writingKeyFrame = false;
                    lock.unlock();
                }
                if (payload.marker()) {
                    protectFrame(rtpTimestamp, now, outgoing);
                }
            }
            lock.lock();
            try {
                onFrame(frame, now, frameBytes);
            } finally {
                lock.unlock();
            }
            return payloads.size();
        } finally {
            lock.lock();
            try {
                frameInProgress = false;
                dispatching = true;
            } finally {
                lock.unlock();
            }
        }
    }

    /// Ends the dispatch of the packets the stream built, then makes the SSRC changes of the collisions deferred
    /// meanwhile. Called holding [#frameLock], not the session lock.
    private void endDispatch() {
        var lock = session.lock();
        boolean deferred;
        lock.lock();
        try {
            dispatching = false;
            deferred = deferredCollisions != null;
        } finally {
            lock.unlock();
        }
        if (deferred) {
            session.applyDeferredCollisions(this);
        }
    }

    /// Appends the FEC packets of the batch a frame's marker packet ended. Called holding [#frameLock], not the
    /// session lock: the repair payloads are computed outside it, from an encoder only the frame builders use; one
    /// replaced meanwhile (by an SSRC change) protects packets of the old SSRC, so its payloads are left out.
    private void protectFrame(long rtpTimestamp, long now, List<RtpSession.Outgoing> outgoing) {
        var lock = session.lock();
        FecEncoder encoder;
        FecScheme.Encoder custom;
        int headroom;
        int tailroom;
        lock.lock();
        try {
            encoder = fecEncoder;
            custom = customFecEncoder;
            if (encoder == null && custom == null) {
                return;
            }
            headroom = fecHeadroom;
            tailroom = session.tailroom();
            if (encoder != null) {
                encoder.setMaskType(fecMaskType);
                encoder.reserve(headroom, tailroom);
            } else {
                custom.lossPattern(fecMaskType == FecMaskType.BURSTY);
            }
        } finally {
            lock.unlock();
        }
        var payloads = encoder != null ? encoder.flush() : RepairPayloads.flush(custom, headroom, tailroom);
        if (payloads.isEmpty()) {
            return;
        }
        lock.lock();
        try {
            if ((encoder != null ? encoder == fecEncoder : custom == customFecEncoder) && !removed) {
                writeFec(payloads, rtpTimestamp, now, false, outgoing);
            }
        } finally {
            lock.unlock();
        }
    }

    /// {@return the RTP timestamp the first forwarded packet maps to: the last timestamp the stream sent advanced by
    /// the wall time since that frame's capture, at least one tick of the stream's clock, or the last timestamp
    /// unchanged before the stream sent anything}
    private long forwardingAnchorTimestamp(long now) {
        if (lastCaptureNanos == Long.MIN_VALUE) {
            return lastRtpTimestamp;
        }
        var clockRate = lastClockRate > 0 ? lastClockRate : config.clockRate();
        var elapsed = Math.max(0, now - lastCaptureNanos);
        var ticks = Math.max(1, (elapsed / 1_000_000_000L) * clockRate
                + (elapsed % 1_000_000_000L) * clockRate / 1_000_000_000L);
        return (lastRtpTimestamp + ticks) & 0xFFFFFFFFL;
    }

    /// {@return the capture instant of a frame on the session clock: its capture time moved back from `now` by its
    /// age on the session's wall clock, or `now` without one, for one later than the wall clock reads, or for one
    /// older than [#MAX_CAPTURE_AGE]}
    private long captureNanosOf(FrameInfo frame, long now) {
        if (frame.captureTime().isEmpty()) {
            return now;
        }
        var age = Duration.between(frame.captureTime().get(), session.wallClock().instant());
        return age.isNegative() || age.compareTo(MAX_CAPTURE_AGE) > 0 ? now : now - age.toNanos();
    }

    /// Makes the first packet of a frame carry its capture time in `abs-capture-time`, when the stream negotiated
    /// the extension and the frame is a key frame, the first, a second after the last value, or captured more than
    /// [#ABS_CAPTURE_TIME_MAX_ERROR_NANOS] away from where a receiver extrapolates the last value to. The value is
    /// the 8-byte form: this sender is the capturer, so there is no clock offset to estimate.
    private void stampAbsCaptureTime(Instant capture, long rtpTimestamp, int clockRate, boolean keyFrame, long now) {
        if (absCaptureTimeId.isEmpty()) {
            return;
        }
        var epochNanos = capture.getEpochSecond() * 1_000_000_000L + capture.getNano();
        var due = keyFrame || absCaptureSentNanos == Long.MIN_VALUE || clockRate != absCaptureClockRate
                || now - absCaptureSentNanos >= ABS_CAPTURE_TIME_INTERVAL_NANOS;
        if (!due) {
            // The receiver extrapolates along the signed 32-bit distance, as it does
            var ticks = (long) (int) (rtpTimestamp - absCaptureRtpTimestamp);
            var predicted = absCaptureEpochNanos + ticks * 1_000_000_000L / clockRate;
            due = Math.abs(predicted - epochNanos) > ABS_CAPTURE_TIME_MAX_ERROR_NANOS;
        }
        if (!due) {
            return;
        }
        absCaptureRtpTimestamp = rtpTimestamp;
        absCaptureEpochNanos = epochNanos;
        absCaptureClockRate = clockRate;
        absCaptureSentNanos = now;
        var ntp = NtpTime.fromInstant(capture);
        var value = new byte[8];
        for (var index = 0; index < 8; index++) {
            value[index] = (byte) (ntp >>> (56 - 8 * index));
        }
        pendingAbsCaptureTime = value;
    }

    /// Sends payloads of another payload type on this stream's source and sequence space, without RED, FEC or the
    /// sender report clock update, as RFC 4733 telephone events need: they share the audio source and its sequence
    /// numbers but have their own payload type and timestamps. After the stream was removed the payloads are
    /// dropped.
    ///
    /// @param payloadType  the payload type of the packets, `0..127`
    /// @param payloads     the payloads, in order, at least one
    /// @param rtpTimestamp the RTP timestamp, an unsigned 32-bit value
    /// @param priority     the scheduling priority
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if `payloads` is empty or a value is out of range
    /// @throws IllegalStateException    if the session is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
    public void sendWithPayloadType(int payloadType, List<PacketizedPayload> payloads, long rtpTimestamp,
                                    OutgoingPacketScheduler.Priority priority) throws IOException {
        RtpSendStream next;
        frameLock.lock();
        try {
            try {
                next = sendWithPayloadTypeLocked(payloadType, payloads, rtpTimestamp, priority);
            } finally {
                endDispatch();
            }
        } finally {
            frameLock.unlock();
        }
        if (next != null) {
            next.sendWithPayloadType(payloadType, payloads, rtpTimestamp, priority);
        }
    }

    /// Sends payloads of another payload type, holding [#frameLock].
    ///
    /// @return the stream that replaced this one, which the payloads are for instead, or `null` once they were
    ///         sent or dropped
    private RtpSendStream sendWithPayloadTypeLocked(int payloadType, List<PacketizedPayload> payloads,
                                                    long rtpTimestamp, OutgoingPacketScheduler.Priority priority)
            throws IOException {
        Objects.requireNonNull(payloads, "payloads cannot be null");
        Objects.requireNonNull(priority, "priority cannot be null");
        if (payloads.isEmpty()) {
            throw new IllegalArgumentException("payloads cannot be empty");
        }
        SessionChecks.payloadType(payloadType, "payloadType");
        checkTimestamp(rtpTimestamp);
        var outgoing = new ArrayList<RtpSession.Outgoing>(payloads.size());
        var lock = session.lock();
        lock.lock();
        try {
            session.checkOpen();
            if (removed) {
                if (successor != null) {
                    return successor;
                }
                droppedPackets += payloads.size();
                return null;
            }
            var now = session.now();
            var ssrc = config.ssrc();
            reserveOwnSequences(payloads.size());
            for (var payload : payloads) {
                var seq = sequence;
                sequence = (sequence + 1) & 0xFFFF;
                var packet = writePacket(ssrc, payloadType, seq, rtpTimestamp, payload.marker(),
                        payload.extensions(), List.of(), payload.header(), payload.body(), ridId,
                        session.tailroom());
                if (history != null) {
                    history.store(packet, now, priority);
                }
                outgoing.add(outgoing(packet, priority, ssrc, RtpSession.PacketKind.MEDIA, now, history != null));
            }
            dispatching = true;
        } finally {
            lock.unlock();
        }
        session.dispatch(outgoing);
        return null;
    }

    /// Sends one packet of a raw stream: `payload` under `payloadType`, with the fixed `rtpTimestamp`, built and handed
    /// to the scheduler without the list and payload records a frame takes, since a raw stream sends packets one by
    /// one. After the stream was removed the packet is dropped.
    ///
    /// @param extensions the element values by URI; empty for none
    /// @throws IOException           if the scheduler sends at once and the transport fails
    /// @throws IllegalStateException if the session is closed
    void sendRaw(int payloadType, ByteBuffer payload, boolean marker, Map<URI, ByteBuffer> extensions,
                 long rtpTimestamp, OutgoingPacketScheduler.Priority priority) throws IOException {
        SessionChecks.payloadType(payloadType, "payloadType");
        frameLock.lock();
        try {
            try {
                RtpSession.Outgoing outgoing;
                var lock = session.lock();
                lock.lock();
                try {
                    session.checkOpen();
                    if (removed) {
                        droppedPackets++;
                        return;
                    }
                    var now = session.now();
                    var seq = sequence;
                    sequence = (sequence + 1) & 0xFFFF;
                    var packet = writePacket(config.ssrc(), payloadType, seq, rtpTimestamp, marker, extensions,
                            List.of(), EMPTY, payload, ridId, session.tailroom());
                    outgoing = outgoing(packet, priority, config.ssrc(), RtpSession.PacketKind.MEDIA, now, false);
                    dispatching = true;
                } finally {
                    lock.unlock();
                }
                session.dispatch(outgoing);
            } finally {
                endDispatch();
            }
        } finally {
            frameLock.unlock();
        }
    }

    /// Sends a packet an SFU forwards from another stream, without decoding it.
    ///
    /// The packet's payload, marker bit and CSRCs are sent unchanged; everything else is this stream's: its SSRC,
    /// its MID and RID, `extensions` written with this stream's negotiated ids (values whose URI was not negotiated
    /// are not written), and the transport-wide sequence number and absolute send time stamped at send time. The
    /// sequence numbers and timestamps continue this stream's own spaces: gaps from loss upstream are kept, so the
    /// receiver NACKs them, a packet left out on purpose is passed to [#drop(RtpPacket)] so it leaves none, and a
    /// switch to another source (another simulcast layer, another publisher) neither
    /// jumps nor rewinds them. A packet of a new source starts the switch; the switch takes effect at the first
    /// packet of that source with `switchPoint` set (the first packet of a key frame), and until then the packets
    /// of the old source keep flowing and the new source's are dropped. A source packet more than
    /// [RtpStreamRewriter#MAX_LATENESS] sequence numbers behind the newest of its source is dropped, and so is one
    /// already forwarded (a duplicate from the network), which would otherwise be sent and protected twice.
    ///
    /// Forwarded packets are protected like the stream's own media: wrapped in RED with the configured distance
    /// (RFC 2198), and covered by the configured ULPFEC or FlexFEC repair packets generated at each marker bit (RFC
    /// 5109, RFC 8627). ULPFEC packets take sequence numbers in the media space right after the newest forwarded
    /// packet, and the forwarded packets that follow move up to make room for them, while a late packet keeps the
    /// number of its gap. A packet whose `payloadType` is the stream's RED payload type is taken as already
    /// protected upstream and sent as it is. ULPFEC from upstream is not forwarded, since it names the source's
    /// sequence numbers and timestamps: a packet of the stream's ULPFEC payload type, or of its ULPFEC RED payload
    /// type whose primary block is ULPFEC, is left out as [#drop(RtpPacket)] leaves a packet out, and the media
    /// packet that RED wraps is forwarded as its primary block alone, with the block's payload type, and protected
    /// by this stream's own ULPFEC. Forwarded packets are stored for retransmission, served to NACKs as RTX
    /// when negotiated, paced as video at the 90 kHz video clock rate and as audio otherwise (repair packets in the
    /// FEC queue), and counted in the statistics (a frame at each marker bit, a key frame when it started with
    /// `switchPoint`).
    ///
    /// @param packet       the packet as received from its source; its bytes are copied
    /// @param payloadType  the payload type this stream negotiated for the packet's codec, `0..127`
    /// @param extensions   the header extension values to write, by URI
    /// @param switchPoint  whether a decoder can start at the packet
    /// @param arrivalNanos when the packet arrived, on the session's clock; it times source switches
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if `payloadType` is out of range
    /// @throws IllegalStateException    if the session is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc7667.html RFC 7667: RTP Topologies
    /// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
    /// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
    /// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
    public void forward(RtpPacket packet, int payloadType, Map<URI, ByteBuffer> extensions, boolean switchPoint,
                        long arrivalNanos) throws IOException {
        RtpSendStream next;
        frameLock.lock();
        try {
            try {
                next = forwardLocked(packet, payloadType, extensions, switchPoint, arrivalNanos);
            } finally {
                endDispatch();
            }
        } finally {
            frameLock.unlock();
        }
        if (next != null) {
            next.forward(packet, payloadType, extensions, switchPoint, arrivalNanos);
        }
    }

    /// Sends a forwarded packet, holding [#frameLock].
    ///
    /// @return the stream that replaced this one, which the packet is for instead, or `null` once it was sent or
    ///         dropped
    private RtpSendStream forwardLocked(RtpPacket packet, int payloadType, Map<URI, ByteBuffer> extensions,
                                        boolean switchPoint, long arrivalNanos) throws IOException {
        Objects.requireNonNull(packet, "packet cannot be null");
        Objects.requireNonNull(extensions, "extensions cannot be null");
        SessionChecks.payloadType(payloadType, "payloadType");
        var outgoing = new ArrayList<RtpSession.Outgoing>(1);
        var lock = session.lock();
        lock.lock();
        try {
            session.checkOpen();
            if (removed) {
                if (successor != null) {
                    return successor;
                }
                droppedPackets++;
                return null;
            }
            if (rewriter == null) {
                rewriter = RtpStreamRewriter.create(config.ssrc(), config.clockRate());
            }
            // Until a packet is forwarded the anchor follows the stream's own packets sent meanwhile, advanced by the
            // wall time since the last of them: the first forwarded picture is another picture, which must not share
            // its timestamp
            rewriter.startAt(sequence, forwardingAnchorTimestamp(session.now()));
            var active = rewriter.activeSource();
            if (active.isEmpty() || active.getAsLong() != packet.ssrc()) {
                rewriter.switchTo(packet.ssrc());
            }
            var payload = packet.payload();
            if (config.fec().orElse(null) instanceof FecConfig.Ulpfec ulpfec
                    && (payloadType == ulpfec.redPayloadType() || payloadType == ulpfec.ulpfecPayloadType())) {
                // Upstream ULPFEC names the upstream sequence numbers and timestamps, which the rewriter changes, so
                // it can never repair a forwarded packet: it is left out, and the media it wraps in RED is
                // forwarded bare, to be wrapped and protected again by this stream's own encoders
                var primary = payloadType == ulpfec.redPayloadType() ? forwardedRedPrimary(payload) : -1;
                if (primary == ulpfec.ulpfecPayloadType()
                        || (primary < 0 && payloadType == ulpfec.ulpfecPayloadType())) {
                    rewriter.drop(packet);
                    return null;
                }
                if (primary >= 0) {
                    var last = forwardedRed.count() - 1;
                    payload = payload.slice(forwardedRed.start(last), forwardedRed.length(last));
                    payloadType = primary;
                }
            }
            var mapped = rewriter.map(packet, switchPoint, arrivalNanos,
                    lastClockRate > 0 ? lastClockRate : config.clockRate());
            if (mapped.isEmpty()) {
                droppedPackets++;
                return null;
            }
            if (mapped.get().repeated()) {
                return null;
            }
            var seq = mapped.get().sequence();
            var timestamp = mapped.get().timestamp();
            var now = session.now();
            if (SequenceNumbers.isNewer(seq, (sequence - 1) & 0xFFFF)) {
                sequence = (seq + 1) & 0xFFFF;
                forwardedFrameOpen = config.clockRate() == VIDEO_CLOCK_RATE && !packet.marker();
                // A packet reordered upstream is older than the anchor, and would step the sender report clock back
                lastRtpTimestamp = timestamp;
                var forwardedClockRate = config.clockRateOf(payloadType);
                lastClockRate = forwardedClockRate > 0 ? forwardedClockRate : config.clockRate();
                lastCaptureNanos = now;
            }
            lastPayloadType = payloadType;
            var priority = config.clockRate() == VIDEO_CLOCK_RATE ? OutgoingPacketScheduler.Priority.VIDEO
                    : OutgoingPacketScheduler.Priority.AUDIO;
            if (isRepairPayloadType(payloadType)) {
                var ssrc = config.ssrc();
                var built = writePacket(ssrc, payloadType, seq, timestamp, packet.marker(), extensions,
                        packet.csrcs(), EMPTY, packet.payload(), ridId, session.tailroom());
                if (history != null) {
                    history.store(built, now, priority);
                }
                outgoing.add(outgoing(built, priority, ssrc, RtpSession.PacketKind.MEDIA, now, history != null));
            } else {
                buildMedia(EMPTY, payload, packet.marker(), extensions, packet.csrcs(), payloadType, seq,
                        timestamp, priority, now, packet.marker(), outgoing);
                if (packet.marker() && (fecEncoder != null || customFecEncoder != null)) {
                    buildFec(timestamp, now, true, outgoing);
                }
            }
            if (switchPoint) {
                forwardingKeyFrame = true;
            }
            forwardingFrameBytes += payload.remaining();
            if (packet.marker()) {
                onFrame(forwardingKeyFrame ? FrameInfo.of(true)
                        : FrameInfo.DELTA, now, forwardingFrameBytes);
                forwardingKeyFrame = false;
                forwardingFrameBytes = 0;
            }
            dispatching = true;
        } finally {
            lock.unlock();
        }
        session.dispatch(outgoing);
        return null;
    }

    /// Leaves out a packet an SFU would otherwise [forward][#forward(RtpPacket, int, Map, boolean, long)], as when
    /// it thins the stream to the temporal or spatial layers the receiver can take, closing its sequence number so
    /// the receiver sees no gap: it would NACK one the stream's history cannot serve, since the packet was never
    /// sent.
    ///
    /// The packet's number is closed only when it is newer than every packet of its source forwarded or dropped
    /// before, and the source is the one currently forwarded; the dropped packet must be dropped again whenever it
    /// is seen again, or it would take the number of the packet after it. Payload descriptors are left to the
    /// caller, as for `forward`.
    ///
    /// @param packet the packet as received from its source; it is not kept
    /// @return whether its number was closed; `false` when the packet leaves a gap, or when no packet was
    ///         forwarded yet
    /// @throws IllegalStateException if the session is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc7667.html RFC 7667: RTP Topologies
    public boolean drop(RtpPacket packet) {
        Objects.requireNonNull(packet, "packet cannot be null");
        RtpSendStream next;
        frameLock.lock();
        try {
            var lock = session.lock();
            lock.lock();
            try {
                session.checkOpen();
                if (!removed) {
                    return rewriter != null && rewriter.drop(packet);
                }
                next = successor;
            } finally {
                lock.unlock();
            }
        } finally {
            frameLock.unlock();
        }
        return next != null && next.drop(packet);
    }

    /// Makes the source currently [forwarded][#forward(RtpPacket, int, Map, boolean, long)] start again, as an SFU
    /// does when a source it stopped forwarding for a while comes back: its packets are left out until one passed as
    /// a switch point, from which the stream continues its own sequence and timestamp spaces, so the packets of the
    /// source written meanwhile, which the stream never saw, leave no gap the receiver would NACK. Does nothing
    /// before a packet was forwarded.
    ///
    /// @throws IllegalStateException if the session is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc7667.html RFC 7667: RTP Topologies
    public void restartSource() {
        RtpSendStream next;
        frameLock.lock();
        try {
            var lock = session.lock();
            lock.lock();
            try {
                session.checkOpen();
                if (!removed) {
                    if (rewriter != null) {
                        rewriter.restart();
                    }
                    return;
                }
                next = successor;
            } finally {
                lock.unlock();
            }
        } finally {
            frameLock.unlock();
        }
        if (next != null) {
            next.restartSource();
        }
    }

    /// Moves the stream to a new media SSRC, as after an SSRC collision: the old SSRC is announced in an RTCP BYE
    /// (with a receiver report and the CNAME, RFC 3550 section 8.2), the counters the sender reports and every
    /// counter of [#statistics()] restart, the history is cleared, and the session's SSRC change listener is told.
    ///
    /// @param newSsrc the new SSRC, an unsigned 32-bit value no local stream uses
    /// @throws IOException              if sending the BYE fails; the change is made anyway
    /// @throws IllegalArgumentException if `newSsrc` is out of range or used by a local stream
    /// @throws IllegalStateException    if the session is closed or the stream was removed
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    public void changeSsrc(long newSsrc) throws IOException {
        SessionChecks.ssrc(newSsrc, "newSsrc");
        frameLock.lock();
        try {
            session.changeSsrc(this, config.ssrc(), newSsrc);
        } finally {
            frameLock.unlock();
        }
    }

    /// Changes the loss repair settings of the running stream: applies `update` to the settings in force and installs
    /// the result at once, between two frames, as one change.
    ///
    /// These settings may change:
    ///
    /// - the [RetransmissionPolicy]: packets older than a shorter history length stop being retransmitted, and a
    ///   longer one keeps the packets sent from then on longer (the round trip still stretches it); a lower packet
    ///   bound drops the oldest packets at once; a new resend limit and budget apply to the next NACK, the bytes
    ///   already resent staying charged;
    /// - the key frame request listener, which takes the requests that arrive from then on;
    /// - the [RedConfig] distance, payload size limit and selector factory, its payload type unchanged: the
    ///   redundancy restarts with the next frame, which repeats none of the frames sent before the change; a new
    ///   factory creates a new selector, and the same one keeps the stream's selector;
    /// - the [FecConfig] protection rate and, for FlexFEC, its [FecConfig.FlexfecScheme]: the next frame is
    ///   protected under them, and the packets of a FlexFEC row or column not complete yet stay unprotected. A
    ///   [FecConfig.Custom] keeps its [FecScheme], since the receiver decodes with it; a new rate creates a new
    ///   encoder of the scheme for the next frame.
    ///
    /// Every other setting is fixed for the stream's life, RED and FEC staying on or off as negotiated. Calls from
    /// several threads are applied one after the other, each to the settings the previous one installed; a call made
    /// while a frame is being sent waits for that frame.
    ///
    /// @param update computes the new settings from the ones in force; called once, holding the session's lock, so
    ///               it must be quick and must not call back into the session
    /// @return the settings installed
    /// @throws IllegalArgumentException if the new settings change a fixed setting; nothing changes then
    /// @throws IllegalStateException    if the stream was removed from its session
    public SendStreamConfig reconfigure(UnaryOperator<SendStreamConfig> update) {
        Objects.requireNonNull(update, "update cannot be null");
        frameLock.lock();
        try {
            var lock = session.lock();
            lock.lock();
            try {
                if (removed) {
                    throw new IllegalStateException("the stream was removed from its session");
                }
                var current = config;
                var next = Objects.requireNonNull(update.apply(current), "update returned null");
                checkFixed(current, next);
                // The application's factories run before anything changes, so one that fails leaves the stream as is
                var redChanged = !next.red().equals(current.red());
                var selector = redSelector;
                if (redChanged && next.red().orElseThrow().selectorFactory()
                        != current.red().orElseThrow().selectorFactory()) {
                    selector = createRedSelector(next.red().orElseThrow());
                }
                var fecChanged = !next.fec().equals(current.fec());
                var customEncoder = fecChanged ? createCustomFecEncoder(next) : customFecEncoder;
                config = next;
                var retransmission = next.retransmission();
                if (!retransmission.equals(current.retransmission())) {
                    if (history != null) {
                        if (!retransmission.historyLength().equals(current.retransmission().historyLength())) {
                            retransmissionBudget.cover(history.setMaxAge(retransmission.historyLength().toNanos()));
                        }
                        history.setMaxPackets(retransmission.maxHistoryPackets());
                    }
                    retransmissionBudget.setPercent(retransmission.budgetPercent());
                    maxResends = retransmission.maxResends();
                }
                if (redChanged) {
                    var red = next.red().orElseThrow();
                    redSelector = selector;
                    redEncoder = new RedEncoder(red.distance(), red.maxPayloadSize(), selector);
                }
                if (fecChanged) {
                    fecEncoder = createFecEncoder(next);
                    customFecEncoder = customEncoder;
                }
                return next;
            } finally {
                lock.unlock();
            }
        } finally {
            frameLock.unlock();
        }
    }

    /// Checks that `next` keeps every setting of `current` that [#reconfigure(UnaryOperator)] cannot change.
    ///
    /// @throws IllegalArgumentException if it does not
    private static void checkFixed(SendStreamConfig current, SendStreamConfig next) {
        SessionChecks.fixed(next.mid().equals(current.mid()), "mid");
        SessionChecks.fixed(next.rid().equals(current.rid()), "rid");
        SessionChecks.fixed(next.ssrc() == current.ssrc(), "ssrc");
        SessionChecks.fixed(next.rtxSsrc().equals(current.rtxSsrc()), "rtxSsrc");
        SessionChecks.fixed(next.payloadType() == current.payloadType(), "payloadType");
        SessionChecks.fixed(next.rtxPayloadType().equals(current.rtxPayloadType()), "rtxPayloadType");
        SessionChecks.fixed(next.clockRate() == current.clockRate(), "clockRate");
        SessionChecks.fixed(next.extensions().equals(current.extensions()), "extensions");
        SessionChecks.fixed(next.feedback().equals(current.feedback()), "feedback");
        SessionChecks.fixed(next.alternatives().equals(current.alternatives()), "alternatives");
        SessionChecks.fixed(next.stamper() == current.stamper(), "stamper");
        SessionChecks.fixed(next.red().isPresent() == current.red().isPresent()
                && (next.red().isEmpty() || next.red().get().payloadType() == current.red().get().payloadType()),
                "the RED payload type");
        SessionChecks.fixed(next.fec().isPresent() == current.fec().isPresent()
                && (next.fec().isEmpty() || sameFecIdentity(current.fec().get(), next.fec().get())),
                "the FEC format, payload types, SSRC and custom scheme");
    }

    /// {@return whether two FEC configurations differ at most in their protection rate and FlexFEC scheme}
    ///
    /// A custom configuration keeps its scheme, by identity, since the receiver decodes with it.
    private static boolean sameFecIdentity(FecConfig current, FecConfig next) {
        return switch (current) {
            case FecConfig.Ulpfec ulpfec -> next instanceof FecConfig.Ulpfec other
                    && other.redPayloadType() == ulpfec.redPayloadType()
                    && other.ulpfecPayloadType() == ulpfec.ulpfecPayloadType();
            case FecConfig.Flexfec flexfec -> next instanceof FecConfig.Flexfec other
                    && other.payloadType() == flexfec.payloadType() && other.ssrc() == flexfec.ssrc()
                    && other.draft03() == flexfec.draft03();
            case FecConfig.Custom custom -> next instanceof FecConfig.Custom other
                    && other.payloadType() == custom.payloadType() && other.ssrc() == custom.ssrc()
                    && other.scheme() == custom.scheme();
        };
    }

    /// Defers the SSRC change a collision on `ssrc` calls for while a frame is in progress or its packets are being
    /// dispatched. Called under the session lock.
    ///
    /// @return whether the change was deferred
    boolean deferCollision(long ssrc) {
        if (!frameInProgress && !dispatching) {
            return false;
        }
        if (deferredCollisions == null) {
            deferredCollisions = new ArrayList<>(1);
        }
        if (!deferredCollisions.contains(ssrc)) {
            deferredCollisions.add(ssrc);
        }
        return true;
    }

    /// Takes the SSRCs whose collisions were deferred. Called under the session lock.
    ///
    /// @return the SSRCs, or `null` for none
    List<Long> takeDeferredCollisions() {
        var deferred = deferredCollisions;
        deferredCollisions = null;
        return deferred;
    }

    /// Replaces one of the stream's SSRCs. Called under the session lock.
    void replaceSsrc(long oldSsrc, long newSsrc) {
        var previous = config;
        config = previous.withReplacedSsrc(oldSsrc, newSsrc);
        encodeConstants(config);
        if (previous.ssrc() == oldSsrc) {
            resetSsrcStatistics();
            reportedPackets = 0;
            reportedOctets = 0;
            retransmissionBudget.clear();
            acknowledged = false;
            lastFirSequence.clear();
            if (history != null) {
                history.clear();
            }
            if (fecEncoder != null) {
                fecEncoder = createFecEncoder(config);
            }
            if (customFecEncoder != null) {
                customFecEncoder = createCustomFecEncoder(config);
            }
            rewriter = null;
            forwardedFrameOpen = false;
        }
    }

    /// Restarts every counter [#statistics()] reports for the media SSRC, together: the `outbound-rtp` and
    /// `remote-inbound-rtp` statistics of a new SSRC are new objects, whose subsets (the retransmitted packets and
    /// bytes among those sent, the key frames among the frames) must not start above their totals. Called under the
    /// session lock.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    private void resetSsrcStatistics() {
        packetsSent = 0;
        bytesSent = 0;
        headerBytesSent = 0;
        retransmittedPacketsSent = 0;
        retransmittedBytesSent = 0;
        fecPacketsSent = 0;
        paddingPacketsSent = 0;
        nackCount = 0;
        pliCount = 0;
        firCount = 0;
        framesSent = 0;
        keyFramesSent = 0;
        hugeFramesSent = 0;
        totalEncodedBytesTarget = 0;
        totalEncodeTimeNanos = 0;
        qpSum = 0;
        qpReported = false;
        frameTimes.clear();
        firstFrameNanos = Long.MIN_VALUE;
        totalPacketSendDelayNanos = 0;
        lastReport = null;
        firstSequence = -1;
        reportsReceived = 0;
        lastRttNanos = -1;
        totalRttNanos = 0;
        rttMeasurements = 0;
    }

    private static void checkTimestamp(long rtpTimestamp) {
        if (rtpTimestamp < 0 || rtpTimestamp > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("rtpTimestamp must be an unsigned 32-bit value: " + rtpTimestamp);
        }
    }

    /// Records a frame in the counters. Called under the session lock.
    ///
    /// @param bytes the frame's media payload bytes, before RED and payload descriptors
    private void onFrame(FrameInfo frame, long nowNanos, int bytes) {
        framesSent++;
        if (frame.keyFrame()) {
            keyFramesSent++;
        }
        if (!recentFrameSizes.isEmpty()
                && bytes >= HUGE_FRAME_RATIO * recentFrameBytes / recentFrameSizes.size()) {
            hugeFramesSent++;
        }
        recentFrameSizes.addLast(bytes);
        recentFrameBytes += bytes;
        if (recentFrameSizes.size() > HUGE_FRAME_WINDOW) {
            recentFrameBytes -= recentFrameSizes.pollFirst();
        }
        if (frame.encodedBytesTarget().isPresent()) {
            totalEncodedBytesTarget += frame.encodedBytesTarget().getAsLong();
        }
        if (frame.encodeTime().isPresent()) {
            totalEncodeTimeNanos += frame.encodeTime().get().toNanos();
        }
        if (frame.qp().isPresent()) {
            qpSum += frame.qp().getAsInt();
            qpReported = true;
        }
        if (frame.width().isPresent() && frame.height().isPresent()) {
            if (frameWidth.isPresent() && (frameWidth.getAsInt() != frame.width().getAsInt()
                    || frameHeight.getAsInt() != frame.height().getAsInt())) {
                frameSizeChanges++;
            }
            frameWidth = frame.width();
            frameHeight = frame.height();
        }
        if (firstFrameNanos == Long.MIN_VALUE) {
            firstFrameNanos = nowNanos;
        }
        frameTimes.addLast(nowNanos);
        while (!frameTimes.isEmpty() && nowNanos - frameTimes.peekFirst() >= FRAME_RATE_WINDOW_NANOS) {
            frameTimes.pollFirst();
        }
    }

    /// {@return whether `payloadType` is the stream's RED payload type, so a forwarded packet of it already carries
    /// its redundant data and is sent as it is; a ULPFEC-in-RED packet keeps it only when its payload is not valid
    /// RED}
    private boolean isRepairPayloadType(int payloadType) {
        var current = config;
        if (current.red().isPresent() && current.red().get().payloadType() == payloadType) {
            return true;
        }
        return current.fec().orElse(null) instanceof FecConfig.Ulpfec ulpfec
                && ulpfec.redPayloadType() == payloadType;
    }

    /// Parses the blocks of a forwarded ULPFEC-in-RED payload into [#forwardedRed]. Called under the session lock.
    ///
    /// @return the payload type of its primary block, the last, or `-1` when the payload is not valid RED
    private int forwardedRedPrimary(ByteBuffer payload) {
        if (forwardedRed == null) {
            forwardedRed = new Red.Layout();
        }
        try {
            var count = forwardedRed.parse(payload, payload.position(), payload.limit());
            return forwardedRed.payloadType(count - 1);
        } catch (RtpFormatException exception) {
            return -1;
        }
    }

    /// Writes the packet of one payload, wrapped in RED when configured, feeds the FEC encoder and the history, and
    /// queues it.
    ///
    /// @param mediaHeader the bytes before `mediaPayload`; empty for none
    /// @param csrcs       the contributing sources to list
    /// @param payloadType the payload type of the media itself, before any RED wrapping
    /// @param seq         the sequence number of the packet
    /// @param flushes     whether FEC is flushed before the packets are dispatched, so the FEC encoder may keep the
    ///                    packet itself until then instead of a copy
    private void buildMedia(ByteBuffer mediaHeader, ByteBuffer mediaPayload, boolean marker,
                            Map<URI, ByteBuffer> extensions, List<Long> csrcs, int payloadType, int seq,
                            long timestamp, OutgoingPacketScheduler.Priority priority, long now, boolean flushes,
                            List<RtpSession.Outgoing> out) {
        var ssrc = config.ssrc();
        var ulpfec = fecEncoder != null && config.fec().orElseThrow() instanceof FecConfig.Ulpfec;
        var framePayloadType = payloadType;
        if (redEncoder != null) {
            // The RED block headers and redundant data go from the history straight into the packet, before the
            // frame's payload header and data
            writingRed = redEncoder;
            writingRedPayloadType = payloadType;
            writingRedTimestamp = timestamp;
            payloadType = config.red().orElseThrow().payloadType();
        }
        ByteBuffer sent;
        try {
            sent = writeMedia(mediaHeader, mediaPayload, marker, extensions, csrcs, payloadType, seq, timestamp,
                    flushes, ssrc, ulpfec);
        } finally {
            writingRed = null;
        }
        if (redEncoder != null) {
            redEncoder.remember(framePayloadType, timestamp, mediaHeader, mediaPayload);
        }
        if (history != null) {
            history.store(sent, now, priority);
        }
        out.add(outgoing(sent, priority, ssrc, RtpSession.PacketKind.MEDIA, now, history != null));
    }

    /// Writes the packet of one payload for [#buildMedia] and feeds the FEC encoder.
    ///
    /// @param payloadType the payload type on the wire: RED's when the stream wraps its media in RED
    private ByteBuffer writeMedia(ByteBuffer mediaHeader, ByteBuffer mediaPayload, boolean marker,
                                  Map<URI, ByteBuffer> extensions, List<Long> csrcs, int payloadType, int seq,
                                  long timestamp, boolean flushes, long ssrc, boolean ulpfec) {
        ByteBuffer sent;
        if (ulpfec) {
            // ULPFEC media travels in RED: the packet is written once, for the wire, with the 1-byte RED header of
            // its primary block, and the encoder protects the media packet it wraps by reading it in place
            sent = writePacket(ssrc, ((FecConfig.Ulpfec) config.fec().orElseThrow()).redPayloadType(), seq,
                    timestamp, marker, extensions, csrcs, payloadType, mediaHeader, mediaPayload, ridId,
                    session.tailroom(), false);
            // Every repair packet of the frame is built before the frame is dispatched and protected, so the encoder
            // can read the packet itself rather than a copy
            var unstamped = unstamped(sent);
            if (flushes || unstamped != sent) {
                fecEncoder.addOwnedRed(unstamped);
            } else {
                fecEncoder.addRed(sent);
            }
        } else {
            sent = writePacket(ssrc, payloadType, seq, timestamp, marker, extensions, csrcs, mediaHeader,
                    mediaPayload, ridId, session.tailroom());
            if (fecEncoder != null) {
                var unstamped = unstamped(sent);
                if (flushes || unstamped != sent) {
                    fecEncoder.addOwned(unstamped);
                } else {
                    fecEncoder.add(sent);
                }
            } else if (customFecEncoder != null) {
                // The scheme reads the packet during the call only, so it needs no copy that outlives it
                var unstamped = unstamped(sent);
                customFecEncoder.add(unstamped, unstamped.position(), unstamped.remaining());
            }
        }
        return sent;
    }

    /// {@return the packet [#write] last wrote as the FEC encoder protects it: `packet` itself, or a copy with its
    /// transmission time offset and the `video-timing` bytes from the pacer exit delta on zeroed when any of them is
    /// not zero}
    ///
    /// A libwebrtc sender protects these values before its pacer stamps them, so its receivers, and this library's,
    /// read them as zero in every packet a lost one is rebuilt from: protecting the values the application wrote
    /// would XOR them into every rebuilt packet.
    private ByteBuffer unstamped(ByteBuffer packet) {
        var array = packet.array();
        var toffset = writtenToffsetOffset;
        var toffsetTo = toffset + writtenToffsetLength;
        var timing = writtenVideoTimingOffset;
        var timingFrom = timing + RtpReceiveStream.VIDEO_TIMING_PACER_EXIT_OFFSET;
        var timingTo = timing + writtenVideoTimingLength;
        if (!(toffset >= 0 && !isZero(array, toffset, toffsetTo))
                && !(timing >= 0 && !isZero(array, timingFrom, timingTo))) {
            return packet;
        }
        var copy = Arrays.copyOf(array, packet.limit());
        if (toffset >= 0) {
            Arrays.fill(copy, toffset, toffsetTo, (byte) 0);
        }
        if (timing >= 0 && timingFrom < timingTo) {
            Arrays.fill(copy, timingFrom, timingTo, (byte) 0);
        }
        return ByteBuffer.wrap(copy);
    }

    /// {@return whether the bytes of `array` from `from` to `to` are all zero; `true` when the range is empty}
    private static boolean isZero(byte[] array, int from, int to) {
        for (var index = from; index < to; index++) {
            if (array[index] != 0) {
                return false;
            }
        }
        return true;
    }

    /// {@return the queue entry of `packet`, the packet [#write] last wrote, with the layout it recorded}
    ///
    /// @param retained whether the history keeps the packet, which the transport must then leave unprotected
    private RtpSession.Outgoing outgoing(ByteBuffer packet, OutgoingPacketScheduler.Priority priority, long ssrc,
                                         RtpSession.PacketKind kind, long now, boolean retained) {
        return new RtpSession.Outgoing(packet, priority, ssrc, kind, this, now, writtenHeaderLength,
                writtenPayloadLength, writtenTransportSequenceOffset, writtenAbsSendTimeOffset, retained);
    }

    /// Flushes the FEC encoder at the end of a frame and queues its repair packets.
    ///
    /// @param forwarded whether the frame was forwarded, so ULPFEC packets take the sequence numbers the rewriter
    ///                  reserves after the newest forwarded one rather than the next of the stream's own count
    private void buildFec(long timestamp, long now, boolean forwarded, List<RtpSession.Outgoing> out) {
        List<ByteBuffer> payloads;
        if (fecEncoder != null) {
            fecEncoder.setMaskType(fecMaskType);
            fecEncoder.reserve(fecHeadroom, session.tailroom());
            payloads = fecEncoder.flush();
        } else {
            customFecEncoder.lossPattern(fecMaskType == FecMaskType.BURSTY);
            payloads = RepairPayloads.flush(customFecEncoder, fecHeadroom, session.tailroom());
        }
        if (payloads.isEmpty()) {
            return;
        }
        writeFec(payloads, timestamp, now, forwarded, out);
    }

    /// Takes the next `count` media sequence numbers for packets of the stream's own on a forwarding stream, whose
    /// media sequence space is the rewriter's once it forwarded a packet: they are reserved in it, so the forwarded
    /// packets that follow move past them instead of reusing them. Called under the session lock.
    private void reserveOwnSequences(int count) {
        if (rewriter != null && rewriter.started()) {
            sequence = rewriter.reserve(count);
        }
    }

    /// Writes the FEC packets of computed repair payloads, taking their sequence numbers. Called under the session
    /// lock.
    private void writeFec(List<ByteBuffer> payloads, long timestamp, long now, boolean forwarded,
                          List<RtpSession.Outgoing> out) {
        var fec = config.fec().orElseThrow();
        if (fec instanceof FecConfig.Ulpfec) {
            if (forwarded) {
                sequence = rewriter.reserve(payloads.size());
            } else {
                reserveOwnSequences(payloads.size());
            }
        }
        for (var fecPayload : payloads) {
            switch (fec) {
                case FecConfig.Ulpfec ulpfec -> {
                    var seq = sequence;
                    sequence = (sequence + 1) & 0xFFFF;
                    // The RED header of a primary block alone is its payload type with the F bit clear: one byte,
                    // written as the prefix, so no header buffer is built per packet
                    var packet = writePacket(config.ssrc(), ulpfec.redPayloadType(), seq, timestamp, false, Map.of(),
                            List.of(), ulpfec.ulpfecPayloadType(), EMPTY, fecPayload, ridId, session.tailroom(), true);
                    out.add(outgoing(packet, OutgoingPacketScheduler.Priority.FEC, config.ssrc(),
                            RtpSession.PacketKind.FEC, now, false));
                    fecHeadroom = writtenHeaderLength + 1;
                }
                case FecConfig.Flexfec flexfec -> {
                    out.add(flexfecPacket(flexfec, fecPayload, timestamp, OutgoingPacketScheduler.Priority.FEC,
                            RtpSession.PacketKind.FEC, now));
                    fecHeadroom = writtenHeaderLength;
                }
                case FecConfig.Custom custom -> {
                    out.add(customRepairPacket(custom, fecPayload, timestamp, now));
                    fecHeadroom = writtenHeaderLength;
                }
            }
        }
    }

    /// Wraps a FlexFEC repair payload in a packet of the FlexFEC stream; an RFC 8627 packet lists the protected
    /// SSRC as its CSRC.
    private RtpSession.Outgoing flexfecPacket(FecConfig.Flexfec flexfec, ByteBuffer payload, long timestamp,
                                              OutgoingPacketScheduler.Priority priority, RtpSession.PacketKind kind,
                                              long now) {
        var seq = flexfecSequence;
        flexfecSequence = (flexfecSequence + 1) & 0xFFFF;
        var csrcs = flexfec.draft03() ? List.<Long>of() : List.of(config.ssrc());
        var packet = writePacket(flexfec.ssrc(), flexfec.payloadType(), seq, timestamp, false, Map.of(), csrcs, -1,
                EMPTY, payload, OptionalInt.empty(), session.tailroom(), true);
        return outgoing(packet, priority, flexfec.ssrc(), kind, now, false);
    }

    /// Wraps a repair payload of a custom FEC scheme in a packet of its repair SSRC, which shares the FlexFEC
    /// sequence space, since a stream has at most one repair SSRC.
    private RtpSession.Outgoing customRepairPacket(FecConfig.Custom custom, ByteBuffer payload, long timestamp,
                                                   long now) {
        var seq = flexfecSequence;
        flexfecSequence = (flexfecSequence + 1) & 0xFFFF;
        var packet = writePacket(custom.ssrc(), custom.payloadType(), seq, timestamp, false, Map.of(), List.of(), -1,
                EMPTY, payload, OptionalInt.empty(), session.tailroom(), true);
        return outgoing(packet, OutgoingPacketScheduler.Priority.FEC, custom.ssrc(), RtpSession.PacketKind.FEC, now,
                false);
    }

    /// Writes a packet with the session's reserved extensions (MID, RID or repaired RID, and the zeroed
    /// transport-wide sequence number and abs-send-time the sender stamps) and the payload's own into a new buffer.
    ///
    /// @param header   the first bytes of the payload, written before `payload`
    /// @param tailroom the spare bytes after the packet, for SRTP to protect it in place
    private ByteBuffer writePacket(long ssrc, int payloadType, int seq, long timestamp, boolean marker,
                                   Map<URI, ByteBuffer> values, List<Long> csrcs, ByteBuffer header,
                                   ByteBuffer payload, OptionalInt ridSlot, int tailroom) {
        return writePacket(ssrc, payloadType, seq, timestamp, marker, values, csrcs, -1, header, payload, ridSlot,
                tailroom, false);
    }

    /// Writes a packet as [#writePacket(long, int, int, long, boolean, Map, List, ByteBuffer, ByteBuffer,
    /// OptionalInt, int)] does, its payload starting with one byte before `header`.
    ///
    /// @param prefix the first byte of the payload, such as the RED header of a primary block, or `-1` for none
    /// @param adopt  whether `payload` is a buffer the stream may write the packet around when it has the room, as
    ///               a repair payload the stream's FEC encoder produced
    private ByteBuffer writePacket(long ssrc, int payloadType, int seq, long timestamp, boolean marker,
                                   Map<URI, ByteBuffer> values, List<Long> csrcs, int prefix, ByteBuffer header,
                                   ByteBuffer payload, OptionalInt ridSlot, int tailroom, boolean adopt) {
        if (firstSequence < 0 && ssrc == config.ssrc()) {
            firstSequence = seq & 0xFFFF;
        }
        var count = reserveStamped(writingFrameStart, writingKeyFrame);
        var identified = ssrc != config.ssrc() || !acknowledged;
        if (midValue != null && identified) {
            count = addExtension(count, midId.getAsInt(), midValue, null, midValue.length);
        }
        if (ridSlot.isPresent() && identified) {
            var value = ridSlot.equals(ridId) ? ridValue : repairedRidValue;
            if (value != null) {
                count = addExtension(count, ridSlot.getAsInt(), value, null, value.length);
            }
        }
        var transportSequenceIndex = -1;
        if (transportSequenceId.isPresent()) {
            transportSequenceIndex = count;
            count = addExtension(count, transportSequenceId.getAsInt(), null, null, 2);
        }
        var absSendTimeIndex = -1;
        if (absSendTimeId.isPresent()) {
            absSendTimeIndex = count;
            count = addExtension(count, absSendTimeId.getAsInt(), null, null, 3);
        }
        if (pendingAbsCaptureTime != null && ssrc == config.ssrc()) {
            count = addExtension(count, absCaptureTimeId.getAsInt(), pendingAbsCaptureTime, null, 8);
            pendingAbsCaptureTime = null;
        }
        if (!values.isEmpty()) {
            var map = config.extensions();
            for (var entry : values.entrySet()) {
                var id = map.idOf(entry.getKey());
                if (id.isPresent() && !hasExtension(count, id.getAsInt())) {
                    var value = entry.getValue();
                    count = addExtension(count, id.getAsInt(), null, value, value.remaining());
                }
            }
        }
        return write(ssrc, payloadType, seq, timestamp, marker, csrcs, count, transportSequenceIndex,
                absSendTimeIndex, prefix, header, payload, 0, tailroom, adopt);
    }

    /// Appends an extension to the packet being written.
    ///
    /// @param constant the value as bytes, or `null`
    /// @param buffer   the value between its position and limit, or `null`; with `constant` also `null`, a zeroed
    ///                 placeholder
    /// @return the new extension count
    /// @throws IllegalArgumentException if the value is longer than 255 bytes
    private int addExtension(int count, int id, byte[] constant, ByteBuffer buffer, int length) {
        if (length > 255) {
            throw new IllegalArgumentException("extension value longer than 255 bytes: " + length);
        }
        if (constantExtension != null) {
            // The constant block replaces every element of the stream's packets
            return count;
        }
        if (extensionForm == ExtensionForm.ONE_BYTE && (length == 0 || length > 16)) {
            // The one-byte form cannot carry it, and without a=extmap-allow-mixed the stream cannot switch form
            return count;
        }
        if (count == extensionIds.length) {
            var grown = count * 2;
            extensionIds = Arrays.copyOf(extensionIds, grown);
            extensionLengths = Arrays.copyOf(extensionLengths, grown);
            extensionConstants = Arrays.copyOf(extensionConstants, grown);
            extensionBuffers = Arrays.copyOf(extensionBuffers, grown);
        }
        extensionIds[count] = id;
        extensionLengths[count] = length;
        extensionConstants[count] = constant;
        extensionBuffers[count] = buffer;
        return count + 1;
    }

    /// Reserves the stamped element, zeroed, as the first element of the packet being written, so the session finds it
    /// at send time without walking the block.
    ///
    /// @return the extension count, `1` when the element was reserved, else `0`
    private int reserveStamped(boolean frameStart, boolean keyFrame) {
        if (stampedId == 0) {
            return 0;
        }
        var length = stamper.reservedLength(frameStart, keyFrame);
        return length <= 0 ? 0 : addExtension(0, stampedId, null, null, length);
    }

    /// {@return where the value of the stamped element of `packet` lies, its absolute index shifted left by 32 bits
    /// ORed with its length, or `-1` when the packet does not carry it}
    ///
    /// The stream writes the element first in its block ([#reserveStamped(boolean, boolean)]), so it is found by
    /// reading one element header. Called by the session at send time, without the session lock: it reads only final
    /// fields and the packet.
    ///
    /// @param packet the plain packet, positioned at its first byte
    long stampedRange(ByteBuffer packet) {
        if (stampedId == 0) {
            return -1;
        }
        var start = packet.position();
        var first = packet.get(start) & 0xFF;
        if ((first & 0x10) == 0) {
            return -1;
        }
        var cursor = start + RtpPacket.FIXED_HEADER_LENGTH + 4 * (first & 0x0F);
        var profile = (packet.get(cursor) & 0xFF) << 8 | packet.get(cursor + 1) & 0xFF;
        var words = (packet.get(cursor + 2) & 0xFF) << 8 | packet.get(cursor + 3) & 0xFF;
        if (words == 0) {
            return -1;
        }
        var element = cursor + 4;
        if (profile == layout.oneByteProfile()) {
            var header = packet.get(element) & 0xFF;
            return header >>> 4 == stampedId ? (long) (element + 1) << 32 | (header & 0x0F) + 1 : -1;
        }
        if (profile == layout.twoByteProfile() && (packet.get(element) & 0xFF) == stampedId) {
            return (long) (element + 2) << 32 | packet.get(element + 1) & 0xFF;
        }
        return -1;
    }

    /// {@return the stamper of the stream's stamped element, [SendTimeStamper#NONE] without one}
    SendTimeStamper stamper() {
        return stamper;
    }

    /// {@return whether the stream carries a raw stream, which has no clock}
    boolean isClockless() {
        return clockless;
    }

    /// {@return whether the packet being written already has an extension of `id`}
    private boolean hasExtension(int count, int id) {
        for (var index = 0; index < count; index++) {
            if (extensionIds[index] == id) {
                return true;
            }
        }
        return false;
    }

    /// Writes a packet with the first `count` extensions of the scratch arrays straight into one new array, in the
    /// layout [RtpPacketWriter] produces (in the stream's [ExtensionForm]; with `a=extmap-allow-mixed`, the one-byte
    /// form unless an id is above 14 or a value is empty or longer than 16 bytes, values in the order added), and
    /// records the layout in the `written` fields.
    ///
    /// @param transportSequenceIndex the index of the transport-wide sequence number placeholder, or `-1`
    /// @param absSendTimeIndex       the index of the abs-send-time placeholder, or `-1`
    /// @param prefix                 the first byte of the payload, or `-1` for none; the RED header of
    ///                               [#writingRed], when set, follows it
    /// @param header                 the bytes of the payload before `payload`, after the prefix and the RED header
    /// @param tailroom               the spare bytes after the packet
    /// @param adopt                  whether the packet may be written around `payload` in its own array, which
    ///                               happens when the payload's position is exactly the packet's header length (a
    ///                               repair payload the encoder produced with that headroom), saving its copy
    private ByteBuffer write(long ssrc, int payloadType, int seq, long timestamp, boolean marker, List<Long> csrcs,
                             int count, int transportSequenceIndex, int absSendTimeIndex, int prefix,
                             ByteBuffer header, ByteBuffer payload, int padding, int tailroom, boolean adopt) {
        var twoByte = extensionForm == ExtensionForm.TWO_BYTE;
        var data = 0;
        for (var index = 0; index < count; index++) {
            var length = extensionLengths[index];
            if (extensionForm == ExtensionForm.MIXED && (extensionIds[index] > 14 || length == 0 || length > 16)) {
                twoByte = true;
            }
            data += length;
        }
        data = (data + count * (twoByte ? 2 : 1) + 3) & ~3;
        var csrcCount = csrcs.size();
        var block = constantExtension;
        // With the layout's always-write, a packet without elements carries an empty block, so the extension bit is
        // set on every packet
        var extensionBytes = block != null ? block.length
                : count > 0 || layout.alwaysWriteExtension() ? 4 + data : 0;
        var headerLength = RtpPacket.FIXED_HEADER_LENGTH + 4 * csrcCount + extensionBytes;
        var prefixBytes = prefix < 0 ? 0 : 1;
        var red = writingRed;
        var headerBytes = header.remaining();
        var redBytes = red == null ? 0 : red.headerLength(writingRedTimestamp, headerBytes + payload.remaining());
        var payloadLength = prefixBytes + redBytes + headerBytes + payload.remaining();
        var total = headerLength + payloadLength + padding;
        // In place, the bytes before the payload are still the zeros the encoder allocated, as the extension padding
        // needs
        var inPlace = adopt && payload.hasArray() && !payload.isReadOnly() && payload.arrayOffset() == 0
                && payload.position() == headerLength + prefixBytes + redBytes + headerBytes
                && payload.capacity() - payload.limit() >= padding + tailroom;
        var array = inPlace ? payload.array() : new byte[total + tailroom];
        array[0] = (byte) (0x80 | (padding > 0 ? 0x20 : 0) | (extensionBytes > 0 ? 0x10 : 0) | csrcCount);
        array[1] = (byte) ((marker ? 0x80 : 0) | payloadType);
        array[2] = (byte) (seq >>> 8);
        array[3] = (byte) seq;
        putInt(array, 4, timestamp);
        putInt(array, 8, ssrc);
        var cursor = RtpPacket.FIXED_HEADER_LENGTH;
        for (var index = 0; index < csrcCount; index++) {
            putInt(array, cursor, csrcs.get(index));
            cursor += 4;
        }
        writtenTransportSequenceOffset = -1;
        writtenAbsSendTimeOffset = -1;
        writtenToffsetOffset = -1;
        writtenVideoTimingOffset = -1;
        if (block != null) {
            System.arraycopy(block, 0, array, cursor, block.length);
            cursor += block.length;
        } else if (extensionBytes > 0) {
            // An empty block, written only for the layout's always-write, takes the one-byte profile
            var profile = twoByte && count > 0 ? layout.twoByteProfile() : layout.oneByteProfile();
            array[cursor] = (byte) (profile >>> 8);
            array[cursor + 1] = (byte) profile;
            array[cursor + 2] = (byte) (data / 4 >>> 8);
            array[cursor + 3] = (byte) (data / 4);
            cursor += 4;
            var dataStart = cursor;
            for (var index = 0; index < count; index++) {
                var length = extensionLengths[index];
                if (twoByte) {
                    array[cursor++] = (byte) extensionIds[index];
                    array[cursor++] = (byte) length;
                } else {
                    array[cursor++] = (byte) (extensionIds[index] << 4 | (length - 1));
                }
                if (index == transportSequenceIndex) {
                    writtenTransportSequenceOffset = cursor;
                } else if (index == absSendTimeIndex) {
                    writtenAbsSendTimeOffset = cursor;
                } else if (toffsetId.isPresent() && extensionIds[index] == toffsetId.getAsInt()) {
                    writtenToffsetOffset = cursor;
                    writtenToffsetLength = length;
                } else if (videoTimingId.isPresent() && extensionIds[index] == videoTimingId.getAsInt()) {
                    writtenVideoTimingOffset = cursor;
                    writtenVideoTimingLength = length;
                }
                var constant = extensionConstants[index];
                var buffer = extensionBuffers[index];
                if (constant != null) {
                    System.arraycopy(constant, 0, array, cursor, length);
                    extensionConstants[index] = null;
                } else if (buffer != null) {
                    buffer.get(buffer.position(), array, cursor, length);
                    extensionBuffers[index] = null;
                }
                cursor += length;
            }
            // The padding to a whole word is already zero
            cursor = dataStart + data;
        }
        if (prefix >= 0) {
            array[cursor++] = (byte) prefix;
        }
        if (red != null) {
            red.writeHeader(writingRedPayloadType, writingRedTimestamp, headerBytes + payload.remaining(),
                    ByteBuffer.wrap(array, cursor, redBytes));
            cursor += redBytes;
        }
        header.get(header.position(), array, cursor, headerBytes);
        if (!inPlace) {
            payload.get(payload.position(), array, cursor + headerBytes,
                    payloadLength - prefixBytes - redBytes - headerBytes);
        }
        if (padding > 0) {
            array[total - 1] = (byte) padding;
        }
        writtenHeaderLength = headerLength;
        writtenPayloadLength = payloadLength;
        return ByteBuffer.wrap(array, 0, total);
    }

    /// Writes the low 32 bits of `value` big-endian at `offset`.
    private static void putInt(byte[] array, int offset, long value) {
        array[offset] = (byte) (value >>> 24);
        array[offset + 1] = (byte) (value >>> 16);
        array[offset + 2] = (byte) (value >>> 8);
        array[offset + 3] = (byte) value;
    }

    /// {@return what the stream has sent since it was created, padding excluded}
    ///
    /// Neither count restarts with a new SSRC, so the difference of two readings gives the share of the stream's
    /// sending rate the encoder's output takes, the rest being RTP headers and extensions, retransmissions and FEC.
    public SendVolume sentVolume() {
        var lock = session.lock();
        lock.lock();
        try {
            return new SendVolume(mediaPayloadVolume, protectedVolume);
        } finally {
            lock.unlock();
        }
    }

    /// What a send stream has sent since it was created, padding excluded.
    ///
    /// @param mediaPayloadBytes the payload bytes of its media packets, the encoder's output with its payload
    ///                          descriptors
    /// @param sentBytes         the bytes of its media, retransmission and FEC packets, RTP headers included
    public record SendVolume(long mediaPayloadBytes, long sentBytes) {
    }

    /// {@return the frames sent whose size differed from that of the last frame before them whose size was given,
    /// the [SendStreamStatistics#frameSizeChanges()] of the next snapshot}
    ///
    /// It reads no lock, so a caller may poll it on every bitrate update.
    public long frameSizeChanges() {
        return frameSizeChanges;
    }

    /// {@return a snapshot of the stream's counters}
    public SendStreamStatistics statistics() {
        var lock = session.lock();
        lock.lock();
        try {
            var current = config;
            Optional<SendStreamStatistics.RemoteReception> remote = Optional.empty();
            if (lastReport != null) {
                // RFC 3550 section 6.4.1: the jitter is in timestamp units of the payload type being sent
                var jitterClockRate = lastClockRate > 0 ? lastClockRate : current.clockRate();
                var jitter = Duration.ofNanos(lastReport.jitter() * 1_000_000_000L / jitterClockRate);
                // webrtc-stats: the extended highest sequence number minus the cumulative lost, minus the first
                // sequence number sent, plus one
                var received = firstSequence < 0 ? 0 : Math.max(0, lastReport.extendedHighestSequence()
                        - lastReport.cumulativeLost() - firstSequence + 1);
                remote = Optional.of(new SendStreamStatistics.RemoteReception(lastReport.fractionLost(),
                        lastReport.cumulativeLost(), lastReport.extendedHighestSequence(), received, jitter,
                        lastRttNanos < 0 ? Optional.empty() : Optional.of(Duration.ofNanos(lastRttNanos)),
                        Duration.ofNanos(totalRttNanos), rttMeasurements, reportsReceived, lastReportNanos));
            }
            var now = session.now();
            while (!frameTimes.isEmpty() && now - frameTimes.peekFirst() >= FRAME_RATE_WINDOW_NANOS) {
                frameTimes.pollFirst();
            }
            var framesPerSecond = firstFrameNanos == Long.MIN_VALUE
                    || now - firstFrameNanos < FRAME_RATE_WINDOW_NANOS
                    ? OptionalDouble.empty()
                    : OptionalDouble.of(frameTimes.size() * 1e9 / FRAME_RATE_WINDOW_NANOS);
            return new SendStreamStatistics(current.ssrc(), current.rtxSsrc(), current.rid(), packetsSent, bytesSent,
                    headerBytesSent, retransmittedPacketsSent, retransmittedBytesSent, fecPacketsSent,
                    paddingPacketsSent, nackCount, pliCount, firCount, framesSent, keyFramesSent, frameWidth,
                    frameHeight, framesPerSecond, Duration.ofNanos(totalPacketSendDelayNanos), droppedPackets,
                    remote, hugeFramesSent, totalEncodedBytesTarget, Duration.ofNanos(totalEncodeTimeNanos),
                    qpReported ? OptionalLong.of(qpSum) : OptionalLong.empty(), frameSizeChanges);
        } finally {
            lock.unlock();
        }
    }

    /// {@return the packets dropped because the stream was removed, or because a forwarded source was not switched
    /// to}
    public long droppedPackets() {
        var lock = session.lock();
        lock.lock();
        try {
            return droppedPackets;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the session the stream sends on}
    RtpSession session() {
        return session;
    }

    long ssrc() {
        return config.ssrc();
    }

    /// {@return every SSRC the stream sends on: media, RTX and the repair SSRC of FlexFEC or a custom FEC scheme}
    List<Long> ssrcs() {
        var current = config;
        var out = new ArrayList<Long>(3);
        out.add(current.ssrc());
        current.rtxSsrc().ifPresent(out::add);
        var repair = RepairSsrcs.ssrcOf(current.fec());
        if (repair >= 0) {
            out.add(repair);
        }
        return out;
    }

    /// {@return whether the stream sends on `ssrc`, as its media, RTX or repair SSRC}
    boolean ownsSsrc(long ssrc) {
        var current = config;
        if (current.ssrc() == ssrc) {
            return true;
        }
        var rtx = current.rtxSsrc();
        if (rtx.isPresent() && rtx.getAsLong() == ssrc) {
            return true;
        }
        var repair = RepairSsrcs.ssrcOf(current.fec());
        return repair >= 0 && repair == ssrc;
    }

    /// {@return the media, RTX and repair SSRCs in the order of [#nextSequences()], `-1` for a role the stream has
    /// no SSRC for} Called under the session lock.
    long[] sequenceSsrcs() {
        var current = config;
        return new long[]{current.ssrc(), current.rtxSsrc().orElse(-1L), RepairSsrcs.ssrcOf(current.fec())};
    }

    /// {@return the next media, RTX and repair sequence numbers} Called under the session lock.
    int[] nextSequences() {
        return new int[]{sequence, rtxSequence, flexfecSequence};
    }

    /// Continues the sequence spaces [#nextSequences()] returned for a stream of the same source. Called under the
    /// session lock, before the stream sends.
    void continueSequences(int[] next) {
        sequence = next[0];
        rtxSequence = next[1];
        flexfecSequence = next[2];
    }

    /// Takes over the sequence numbers, the sender report clock, the state of the peer's binding and the statistics
    /// of the stream this one replaces, which has the same source, and, at the same clock rate, the source it was
    /// forwarding, so forwarding goes on without waiting for a switch point. Called under the session lock, before
    /// the stream sends.
    void continueFrom(RtpSendStream previous) {
        continueSequences(previous.nextSequences());
        if (previous.rewriter != null && previous.config.clockRate() == config.clockRate()) {
            rewriter = previous.rewriter;
            forwardingKeyFrame = previous.forwardingKeyFrame;
            forwardingFrameBytes = previous.forwardingFrameBytes;
        }
        lastRtpTimestamp = previous.lastRtpTimestamp;
        lastClockRate = previous.lastClockRate;
        lastPayloadType = previous.lastPayloadType;
        lastCaptureNanos = previous.lastCaptureNanos;
        absCaptureRtpTimestamp = previous.absCaptureRtpTimestamp;
        absCaptureEpochNanos = previous.absCaptureEpochNanos;
        absCaptureClockRate = previous.absCaptureClockRate;
        absCaptureSentNanos = previous.absCaptureSentNanos;
        lastSentNanos = previous.lastSentNanos;
        acknowledged = previous.acknowledged && previous.config.mid().equals(config.mid())
                && previous.config.rid().equals(config.rid());
        packetsSent = previous.packetsSent;
        bytesSent = previous.bytesSent;
        headerBytesSent = previous.headerBytesSent;
        reportedPackets = previous.reportedPackets;
        reportedOctets = previous.reportedOctets;
        retransmissionsDeclined = previous.retransmissionsDeclined;
        retransmittedPacketsSent = previous.retransmittedPacketsSent;
        retransmittedBytesSent = previous.retransmittedBytesSent;
        fecPacketsSent = previous.fecPacketsSent;
        paddingPacketsSent = previous.paddingPacketsSent;
        nackCount = previous.nackCount;
        pliCount = previous.pliCount;
        firCount = previous.firCount;
        droppedPackets = previous.droppedPackets;
        framesSent = previous.framesSent;
        keyFramesSent = previous.keyFramesSent;
        hugeFramesSent = previous.hugeFramesSent;
        totalEncodedBytesTarget = previous.totalEncodedBytesTarget;
        totalEncodeTimeNanos = previous.totalEncodeTimeNanos;
        qpSum = previous.qpSum;
        qpReported = previous.qpReported;
        recentFrameSizes.copyFrom(previous.recentFrameSizes);
        recentFrameBytes = previous.recentFrameBytes;
        frameWidth = previous.frameWidth;
        frameHeight = previous.frameHeight;
        frameSizeChanges = previous.frameSizeChanges;
        frameTimes.copyFrom(previous.frameTimes);
        firstFrameNanos = previous.firstFrameNanos;
        totalPacketSendDelayNanos = previous.totalPacketSendDelayNanos;
        lastReport = previous.lastReport;
        firstSequence = previous.firstSequence;
        lastReportNanos = previous.lastReportNanos;
        reportsReceived = previous.reportsReceived;
        lastRttNanos = previous.lastRttNanos;
        totalRttNanos = previous.totalRttNanos;
        rttMeasurements = previous.rttMeasurements;
    }

    /// Forgets that the peer acknowledged the stream's identifiers, so its packets carry them again. Called under the
    /// session lock, before the stream sends.
    void resetAcknowledgement() {
        acknowledged = false;
    }

    /// Takes over the retransmission history and budget of the stream this one replaces in the same session, when
    /// both serve NACKs, so a NACK for a packet `previous` sent, which names the same SSRC and sequence number, is
    /// still answered. Called under the session lock, before the stream sends.
    void continueHistoryFrom(RtpSendStream previous) {
        if (history == null || previous.history == null) {
            return;
        }
        history.takeOver(previous.history);
        retransmissionBudget.cover(history.ageNanos());
        retransmissionBudget.takeOver(previous.retransmissionBudget);
    }

    /// Marks the stream removed. Called under the session lock.
    void markRemoved() {
        removed = true;
    }

    /// Marks the stream replaced by `next`, a stream of the same source that continues it: what this one is asked to
    /// send from now on, and the packets its pacer still holds, go out as `next`'s. Called under the session lock.
    void markReplaced(RtpSendStream next) {
        successor = next;
        removed = true;
        if (next.frameTransform == FrameTransform.NONE) {
            next.frameTransform = frameTransform;
        }
        if (next.packetTransform == FrameTransform.NONE) {
            next.packetTransform = packetTransform;
        }
    }

    boolean isRemoved() {
        return removed;
    }

    /// {@return the stream that sends for this one's source now: this one, or the last of the streams that replaced
    /// it}
    RtpSendStream live() {
        var stream = this;
        for (var next = stream.successor; next != null; next = stream.successor) {
            stream = next;
        }
        return stream;
    }

    /// Counts a packet the scheduler handed back after the stream was removed. Called under the session lock.
    void onDroppedAfterRemoval() {
        droppedPackets++;
    }

    OptionalInt transportSequenceId() {
        return transportSequenceId;
    }

    OptionalInt absSendTimeId() {
        return absSendTimeId;
    }

    /// Called under the session lock once a packet actually left.
    ///
    /// Every packet on the media or RTX SSRC counts in the sent totals, as webrtc-stats defines them for the
    /// outbound RTP stream (retransmissions included, padding in the header bytes), so they add up to what the
    /// peer's inbound statistics count; FEC on its own FlexFEC SSRC does not. The sender report counts the packets
    /// and payload octets of the media SSRC alone, as RFC 3550 defines them.
    ///
    /// @param ssrc the SSRC the packet went out on
    void onSent(RtpSession.PacketKind kind, long ssrc, int payloadBytes, int headerBytes, long nowNanos,
                long queuedNanos) {
        lastSentNanos = nowNanos;
        var current = config;
        var media = ssrc == current.ssrc();
        if (media || current.rtxSsrc().isPresent() && ssrc == current.rtxSsrc().getAsLong()) {
            packetsSent++;
            bytesSent += payloadBytes;
            headerBytesSent += headerBytes;
        }
        if (media) {
            reportedPackets++;
            reportedOctets += payloadBytes;
        }
        if (kind != RtpSession.PacketKind.PADDING) {
            protectedVolume += payloadBytes + headerBytes;
            if (kind == RtpSession.PacketKind.MEDIA) {
                mediaPayloadVolume += payloadBytes;
            }
        }
        switch (kind) {
            case MEDIA -> {
                totalPacketSendDelayNanos += Math.max(0, queuedNanos);
                retransmissionBudget.onMedia(payloadBytes + headerBytes, nowNanos);
            }
            case RETRANSMISSION -> {
                retransmittedPacketsSent++;
                retransmittedBytesSent += payloadBytes;
            }
            case FEC -> fecPacketsSent++;
            case PADDING -> paddingPacketsSent++;
        }
    }

    /// Takes back the retransmission of `bytes` on the media SSRC that the transport refused to protect, so the
    /// [RetransmissionBudget] is not spent on a packet that never left. Called under the session lock.
    void onRetransmissionRefused(int bytes, long nowNanos) {
        retransmissionBudget.refund(bytes, nowNanos);
    }

    /// {@return whether the stream may carry padding and probes: only a video stream does, since probing an audio
    /// stream would add hundreds of kilobits per second to a call that needs tens}
    boolean canPad() {
        return !clockless && config.clockRate() == VIDEO_CLOCK_RATE;
    }

    /// {@return the NACKed packets not resent because the retransmission budget was spent}
    long retransmissionsDeclined() {
        var lock = session.lock();
        lock.lock();
        try {
            return retransmissionsDeclined;
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the stream sent media since `sinceNanos`}
    boolean sentSince(long sinceNanos) {
        return lastSentNanos != Long.MIN_VALUE && lastSentNanos >= sinceNanos;
    }

    /// Builds the sender report of the stream, or empty before its first packet. Called under the session lock.
    Optional<SenderReport> senderReport(long ntp, long nowNanos, List<ReceptionReport> blocks) {
        // A clockless stream's timestamp maps to no instant, so a report of it would mislead a receiver's A/V sync
        if (clockless || lastCaptureNanos == Long.MIN_VALUE) {
            return Optional.empty();
        }
        var current = config;
        var elapsed = nowNanos - lastCaptureNanos;
        var clockRate = lastClockRate > 0 ? lastClockRate : current.clockRate();
        var ticks = (elapsed / 1_000_000_000L) * clockRate
                + (elapsed % 1_000_000_000L) * clockRate / 1_000_000_000L;
        var rtp = (lastRtpTimestamp + ticks) & 0xFFFFFFFFL;
        return Optional.of(new SenderReport(current.ssrc(), ntp, rtp, reportedPackets & 0xFFFFFFFFL,
                reportedOctets & 0xFFFFFFFFL, blocks));
    }

    /// Serves a NACK from the history and learns the loss pattern from it. Called under the session lock.
    ///
    /// A packet is resent only while the [RetransmissionBudget] allows; the rest are counted in
    /// [#retransmissionsDeclined()] and left for a later NACK. A packet already resent as often as the
    /// [RetransmissionPolicy#maxResends()] allows is not resent again.
    void onNack(Nack nack, long nowNanos, long rttNanos, List<RtpSession.Outgoing> out) {
        nackCount++;
        learnLossPattern(nack);
        if (history == null || removed) {
            return;
        }
        followRoundTrip(rttNanos);
        var minimumInterval = Math.max(rttNanos < 0 ? 0 : rttNanos, 5_000_000L);
        var count = nack.sequences().size();
        for (var index = 0; index < count; index++) {
            var found = history.find(nack.sequence(index), nowNanos);
            if (found.isEmpty()) {
                continue;
            }
            var entry = found.get();
            if (entry.resends >= maxResends
                    || entry.lastResentNanos != Long.MIN_VALUE && nowNanos - entry.lastResentNanos < minimumInterval) {
                continue;
            }
            if (!retransmissionBudget.tryRetransmit(entry.length, nowNanos)) {
                retransmissionsDeclined++;
                continue;
            }
            var packet = retransmission(entry.packet(layout), OutgoingPacketScheduler.Priority.RETRANSMISSION,
                    RtpSession.PacketKind.RETRANSMISSION, nowNanos);
            if (packet == null) {
                continue;
            }
            entry.lastResentNanos = nowNanos;
            entry.resends++;
            out.add(packet);
        }
    }

    /// Follows the mean run length of NACKed sequence numbers and switches the ULPFEC or FlexFEC masks to the
    /// burst-resilient kind when losses come in runs.
    private void learnLossPattern(Nack nack) {
        var count = nack.sequences().size();
        var runs = 1;
        for (var i = 1; i < count; i++) {
            if (((nack.sequence(i) - nack.sequence(i - 1)) & 0xFFFF) != 1) {
                runs++;
            }
        }
        var mean = (double) count / runs;
        nackRunLength = 0.8 * nackRunLength + 0.2 * mean;
        fecMaskType = nackRunLength > BURSTY_RUN_LENGTH ? FecMaskType.BURSTY : FecMaskType.RANDOM;
    }

    /// {@return the retransmission of a sent packet, over RTX when the stream has it, or `null` when its payload
    /// type has no RTX payload type of its own}
    ///
    /// RFC 4588 has the receiver restore the original payload type from the RTX payload type's `apt`, so a packet of
    /// an alternative or of telephone events never takes the RTX payload type of the media one. The RTX payload type
    /// of a redundant audio stream repairs the media payload type, so a RED packet is retransmitted as its primary
    /// block alone, under the RTX payload type of that block's payload type.
    private RtpSession.Outgoing retransmission(RtpPacket original, OutgoingPacketScheduler.Priority priority,
                                               RtpSession.PacketKind kind, long now) {
        var current = config;
        if (current.rtxSsrc().isEmpty()) {
            if (current.fec().orElse(null) instanceof FecConfig.Flexfec flexfec
                    && flexfec.scheme() instanceof FecConfig.FlexfecScheme.Retransmission) {
                return flexfecPacket(flexfec, FecEncoder.retransmissionOf(original), original.timestamp(), priority,
                        kind, now);
            }
            // The history's own bytes, through a read-only view with the layout the history already parsed: the
            // transport protects a repeated index from a copy anyway, and a media-SSRC resend is never stamped again
            var length = original.length();
            var payloadLength = original.payloadLength();
            return new RtpSession.Outgoing(original.buffer(), priority, current.ssrc(), kind, this, now,
                    length - payloadLength, payloadLength, -1, -1, true);
        }
        var payload = original.payload();
        var payloadType = original.payloadType();
        if (current.red().isPresent() && payloadType == current.red().get().payloadType()) {
            if (retransmittedRed == null) {
                retransmittedRed = new Red.Layout();
            }
            try {
                var primary = retransmittedRed.parse(payload, payload.position(), payload.limit()) - 1;
                payloadType = retransmittedRed.payloadType(primary);
                payload.limit(retransmittedRed.start(primary) + retransmittedRed.length(primary))
                        .position(retransmittedRed.start(primary));
            } catch (RtpFormatException exception) {
                return null;
            }
        }
        var rtxPayloadType = rtxPayloadTypeOf(current, payloadType);
        if (rtxPayloadType < 0) {
            return null;
        }
        var transportSequenceIndex = -1;
        var absSendTimeIndex = -1;
        // The stamped element keeps the length it has in the original and is stamped again as the copy leaves
        var stampedRange = stampedId == 0 ? -1 : original.extensionRange(stampedId);
        var count = stampedRange < 0 ? 0 : addExtension(0, stampedId, null, null, (int) stampedRange);
        // The RTX SSRC is never acknowledged to the stream, so its packets carry the MID and repaired RID even when
        // the original, sent after the media SSRC was acknowledged, has neither
        if (midValue != null) {
            count = addExtension(count, midId.getAsInt(), midValue, null, midValue.length);
        }
        if (repairedRidValue != null) {
            count = addExtension(count, repairedRidId.getAsInt(), repairedRidValue, null, repairedRidValue.length);
        }
        // By index, so the copy boxes no id and looks no value up again
        var extensions = original.extensionCount();
        for (var index = 0; index < extensions; index++) {
            var id = original.extensionId(index);
            if (ridId.isPresent() && id == ridId.getAsInt()
                    || midId.isPresent() && id == midId.getAsInt()
                    || repairedRidId.isPresent() && id == repairedRidId.getAsInt()
                    || id == stampedId) {
                continue;
            }
            if (transportSequenceId.isPresent() && id == transportSequenceId.getAsInt()) {
                transportSequenceIndex = count;
                count = addExtension(count, id, null, null, 2);
            } else if (absSendTimeId.isPresent() && id == absSendTimeId.getAsInt()) {
                absSendTimeIndex = count;
                count = addExtension(count, id, null, null, 3);
            } else {
                var value = original.extensionValue(index);
                count = addExtension(count, id, null, value, value.remaining());
            }
        }
        var seq = rtxSequence;
        rtxSequence = (rtxSequence + 1) & 0xFFFF;
        var packet = write(current.rtxSsrc().getAsLong(), rtxPayloadType, seq, original.timestamp(), original.marker(), original.csrcs(), count, transportSequenceIndex,
                absSendTimeIndex, -1, rtxOriginalSequence.putShort(0, (short) original.sequence()),
                payload, 0, session.tailroom(), false);
        return outgoing(packet, priority, current.rtxSsrc().getAsLong(), kind, now, false);
    }


    /// {@return the RTX payload type that repairs packets of `payloadType`: the configured one for the media
    /// payload type and the ULPFEC RED one that wraps it, the alternative's own for an alternative, or `-1`}
    ///
    /// Every retransmission and RTX padding packet asks, so it allocates nothing: no optional chain, and the payload
    /// type key of the alternatives is a cached `Integer`.
    private static int rtxPayloadTypeOf(SendStreamConfig config, int payloadType) {
        if (payloadType == config.payloadType() || config.fec().orElse(null) instanceof FecConfig.Ulpfec ulpfec
                && payloadType == ulpfec.redPayloadType()) {
            return config.rtxPayloadType().orElse(-1);
        }
        var alternative = config.alternatives().get(payloadType);
        return alternative == null ? -1 : alternative.rtxPayloadType().orElse(-1);
    }

    /// {@return the payload type of the last media frame sent, or the configured media payload type before the
    /// first}
    public int lastPayloadType() {
        var payloadType = lastPayloadType;
        return payloadType < 0 ? config.payloadType() : payloadType;
    }

    /// Builds and sends padding on the media SSRC, for a stream without RTX, holding [#frameLock].
    ///
    /// The padding takes the next media sequence numbers and is sent at once, so none is built while the scheduler
    /// still holds a packet of the media SSRC: that packet has a lower number and would leave after the padding.
    /// The packets the frame lock keeps together are all scheduled before it is let go, so the check sees them.
    ///
    /// @return the bytes sent, `0` when the scheduler holds a packet of the stream or the stream was removed
    int sendMediaPadding(int targetBytes) throws IOException {
        var outgoing = new ArrayList<RtpSession.Outgoing>();
        frameLock.lock();
        try {
            if (session.schedulerHolds(config.ssrc())) {
                return 0;
            }
            var lock = session.lock();
            int produced;
            lock.lock();
            try {
                if (removed || session.isClosed()) {
                    return 0;
                }
                produced = padding(targetBytes, outgoing);
            } finally {
                lock.unlock();
            }
            for (var packet : outgoing) {
                session.sendNow(packet, packet.buffer());
            }
            return produced;
        } finally {
            frameLock.unlock();
        }
    }

    /// Builds padding for a probe: RTX copies of the newest packets when RTX and history are available, otherwise
    /// padding-only packets, which the history keeps when they take media sequence numbers. Called under the session
    /// lock.
    int padding(int targetBytes, List<RtpSession.Outgoing> out) {
        var produced = 0;
        var current = config;
        var now = session.now();
        if (current.rtxSsrc().isPresent() && history != null && history.size() > 0) {
            var candidates = history.newest(paddingCandidates);
            for (var index = 0; index < candidates; index++) {
                var entry = paddingCandidates[index];
                paddingCandidates[index] = null;
                if (produced >= targetBytes) {
                    continue;
                }
                var packet = retransmission(entry.packet(layout), OutgoingPacketScheduler.Priority.PADDING,
                        RtpSession.PacketKind.PADDING, now);
                if (packet == null) {
                    continue;
                }
                produced += packet.buffer().remaining();
                out.add(packet);
            }
            if (produced > 0) {
                return produced;
            }
        }
        // On a forwarded stream the media sequence space is the rewriter's: padding on the media SSRC takes numbers
        // it reserves, or the next forwarded packets would reuse them and be discarded as duplicates
        if (current.rtxSsrc().isEmpty() && (frameInProgress || forwardedFrameOpen)) {
            // The frame being built or forwarded still takes media sequence numbers; padding between its packets
            // would split it
            return produced;
        }
        var reserved = current.rtxSsrc().isEmpty() && rewriter != null && rewriter.started();
        var remaining = reserved ? Math.max(1, (targetBytes - produced + MAX_PADDING - 1) / MAX_PADDING) : 0;
        if (reserved) {
            sequence = rewriter.reserve(remaining);
        }
        while (reserved ? remaining-- > 0 : produced < targetBytes) {
            long ssrc;
            int payloadType;
            int seq;
            if (current.rtxSsrc().isPresent()) {
                ssrc = current.rtxSsrc().getAsLong();
                payloadType = current.rtxPayloadType().getAsInt();
                seq = rtxSequence;
                rtxSequence = (rtxSequence + 1) & 0xFFFF;
            } else {
                ssrc = current.ssrc();
                payloadType = current.payloadType();
                seq = sequence;
                sequence = (sequence + 1) & 0xFFFF;
            }
            var count = reserveStamped(false, false);
            if (midValue != null && (ssrc != current.ssrc() || !acknowledged)) {
                count = addExtension(count, midId.getAsInt(), midValue, null, midValue.length);
            }
            var transportSequenceIndex = -1;
            if (transportSequenceId.isPresent()) {
                transportSequenceIndex = count;
                count = addExtension(count, transportSequenceId.getAsInt(), null, null, 2);
            }
            var absSendTimeIndex = -1;
            if (absSendTimeId.isPresent()) {
                absSendTimeIndex = count;
                count = addExtension(count, absSendTimeId.getAsInt(), null, null, 3);
            }
            var packet = write(ssrc, payloadType, seq, lastRtpTimestamp, false, List.of(), count,
                    transportSequenceIndex, absSendTimeIndex, -1, EMPTY, EMPTY, MAX_PADDING, session.tailroom(), false);
            produced += packet.remaining();
            // Padding on the media SSRC takes media numbers, so a receiver NACKs a lost one like media: kept in the
            // history, it is resent rather than left as a gap the receiver ends with a key frame request
            var retained = ssrc == current.ssrc() && history != null;
            if (retained) {
                history.store(packet, now, OutgoingPacketScheduler.Priority.PADDING);
            }
            out.add(outgoing(packet, OutgoingPacketScheduler.Priority.PADDING, ssrc, RtpSession.PacketKind.PADDING,
                    now, retained));
        }
        return produced;
    }

    /// Records a PLI or a FIR entry for this stream. Called under the session lock.
    Optional<KeyFrameRequest> onKeyFrameRequest(KeyFrameMethod method, long requesterSsrc, int firSequence,
                                                long nowNanos) {
        if (method == KeyFrameMethod.FIR) {
            var previous = lastFirSequence.put(requesterSsrc, firSequence);
            if (previous != null && previous == firSequence) {
                return Optional.empty();
            }
            firCount++;
        } else {
            pliCount++;
        }
        return Optional.of(new KeyFrameRequest(method, config.ssrc(), requesterSsrc, nowNanos));
    }

    Consumer<? super KeyFrameRequest> keyFrameListener() {
        return config.keyFrameRequestListener();
    }

    int firRequesters() {
        return lastFirSequence.size();
    }

    /// Records a reception report about this stream, which arrived at `arrivalNanos` on the session's clock. Called
    /// under the session lock.
    void onReceptionReport(ReceptionReport report, long rttNanos, long arrivalNanos) {
        lastReport = report;
        lastReportNanos = arrivalNanos;
        reportsReceived++;
        acknowledged = true;
        if (redSelector != null) {
            redSelector.onReceptionReport(report.fractionLost(), rttNanos);
        }
        if (rttNanos >= 0) {
            lastRttNanos = rttNanos;
            totalRttNanos += rttNanos;
            rttMeasurements++;
            if (history != null) {
                followRoundTrip(rttNanos);
            }
        }
    }

    /// Keeps sent packets, and counts their bytes toward the retransmission budget, for the longer of the configured
    /// history length and a few round trips, so a NACK on a path whose round trip is longer than the history still
    /// finds the packet it names. Called under the session lock on a stream with a history.
    private void followRoundTrip(long rttNanos) {
        retransmissionBudget.cover(history.followRoundTrip(rttNanos));
    }

    @Override
    public String toString() {
        var current = config;
        return "RtpSendStream[mid=" + current.mid() + current.rid().map(rid -> ", rid=" + rid).orElse("") + ", ssrc="
                + current.ssrc() + "]";
    }

    /// The header extension form the packets of a stream use.
    ///
    /// RFC 8285 section 6 lets one stream mix the one-byte and the two-byte forms only when `a=extmap-allow-mixed`
    /// was negotiated, so without it a stream keeps one form: the two-byte one when an extension needs it (an id
    /// above 14, or an extension whose value can be longer than 16 bytes: the dependency descriptor, the color space,
    /// or a mid or RTP stream id longer than 16 bytes), else the one-byte form, in which
    /// a value that cannot be written (empty, or longer than 16 bytes) is left out of its packet.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    enum ExtensionForm {
        /// Either form, per packet: the session negotiated `a=extmap-allow-mixed`.
        MIXED,
        /// The one-byte form (profile `0xBEDE`) in every packet.
        ONE_BYTE,
        /// The two-byte form (profile `0x100X`) in every packet.
        TWO_BYTE;

        /// The extensions whose values can be longer than 16 bytes.
        private static final java.util.Set<URI> LONG_VALUES = java.util.Set.of(
                HeaderExtensionUris.DEPENDENCY_DESCRIPTOR, HeaderExtensionUris.COLOR_SPACE,
                HeaderExtensionUris.VIDEO_LAYERS_ALLOCATION);

        /// {@return the form of the packets of a stream with `config`}
        static ExtensionForm of(SendStreamConfig config) {
            var extensions = config.extensions();
            if (extensions.allowMixed()) {
                return MIXED;
            }
            for (var entry : extensions.entries().entrySet()) {
                if (entry.getKey() > 14 || LONG_VALUES.contains(entry.getValue())) {
                    return TWO_BYTE;
                }
            }
            if (extensions.idOf(HeaderExtensionUris.MID).isPresent() && !fitsOneByte(config.mid())
                    || config.rid().isPresent() && !fitsOneByte(config.rid().get())
                    && (extensions.idOf(HeaderExtensionUris.RTP_STREAM_ID).isPresent()
                    || extensions.idOf(HeaderExtensionUris.REPAIRED_RTP_STREAM_ID).isPresent())) {
                return TWO_BYTE;
            }
            return ONE_BYTE;
        }

        /// {@return whether a string value fits a one-byte element: 1 to 16 bytes}
        private static boolean fitsOneByte(String value) {
            var length = value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
            return length >= 1 && length <= 16;
        }
    }
}
