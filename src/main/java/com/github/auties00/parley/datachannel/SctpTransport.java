package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.bytes.UsvString;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;
import com.github.auties00.sctp.Message;
import com.github.auties00.sctp.MessageHandler;
import com.github.auties00.sctp.Metrics;
import com.github.auties00.sctp.PayloadProtocolId;
import com.github.auties00.sctp.SctpImplementation;
import com.github.auties00.sctp.SctpSocket;
import com.github.auties00.sctp.SctpStream;
import com.github.auties00.sctp.SocketEvent;
import com.github.auties00.sctp.StreamId;
import com.github.auties00.sctp.ZeroChecksumMethod;
import com.github.auties00.sctp.exception.AssociationAbortedException;
import com.github.auties00.sctp.exception.ResetStreamsException;
import com.github.auties00.sctp.exception.SctpException;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/// The SCTP association of a peer connection, run over the application data of its DTLS transport, and the data
/// channels it carries, as the W3C `RTCSctpTransport`.
///
/// The transport is created over a DTLS transport with [#over(DtlsTransport, SctpConfig)] and started with
/// [#start(DtlsRole, int, long, Duration)] once the DTLS handshake is done and the remote description gave the
/// peer's `a=sctp-port` and `a=max-message-size`. Both endpoints initiate the association at once, as RFC 8841
/// prescribes; the SCTP handshake resolves the collision. The DTLS role decides which stream ids this side gives
/// the channels it opens in band: even ids for the DTLS client, odd ones for the server.
///
/// Channels can be created before the transport starts; they open when it connects. Once the remote description is
/// applied, [#negotiate(DtlsRole, long)] records the DTLS role and the peer's `a=max-message-size` ahead of
/// the start, so in-band channels get their stream ids and [#maxMessageSize()] reflects the description at once, as
/// the W3C API requires. Channels the peer opens are taken with [#acceptDataChannel()]; at most
/// [#MAX_PENDING_INCOMING_CHANNELS] wait to be taken, and a `DATA_CHANNEL_OPEN` beyond them is refused by resetting
/// its stream, as is one whose label and protocol would take those of the open channels the peer opened past
/// [#MAX_PEER_CHANNEL_METADATA] characters. Messages that arrive on a stream no channel has yet, as when the peer uses a negotiated channel before
/// this side created it, are kept (at most [#MAX_UNCLAIMED_MESSAGES] messages and [#MAX_UNCLAIMED_BYTES] bytes per
/// stream, for at most [#MAX_UNCLAIMED_STREAMS] streams, within the receive budget) and handed to the channel
/// [#createDataChannel(String, DataChannelInit)] creates for that stream; what does not fit is dropped and counted in
/// [#unclaimedMessagesDropped()].
///
/// # Receive budget
///
/// Besides the bound of each channel, the messages every channel holds unread, unread messages of closed channels
/// included, and those kept for streams without a channel count toward [SctpConfig#maxReceiveBufferedBytesTotal()].
/// A message for a channel that would take them past it first evicts the channel holding the most unread bytes: its
/// unread messages are discarded and it fails with a [DataChannelReceiveOverflowException] and closes, as a channel
/// passing its own bound does. A message that would be kept for a stream without a channel, or for a channel waiting
/// for its stream, evicts nothing and is dropped instead. Memory stays bounded however many channels the peer opens and fills, and a channel the
/// application reads never waits for one it does not, since the association is always read. The channels
/// themselves are bounded by the stream ids the peer may use, about 32,768, and the labels and protocols they keep,
/// up to 65,535 bytes each on the wire, by [#MAX_PEER_CHANNEL_METADATA] characters in total.
///
/// # Closing
///
/// A channel closes by resetting its outgoing stream; the peer answers by resetting its own, as RFC 8831 section 6.7
/// requires, and this side answers a reset the peer starts the same way, in order with the messages that preceded
/// it, even when the reset arrives before the `DATA_CHANNEL_OPEN` of its channel was handled. A peer that does not
/// answer within [#REMOTE_RESET_TIMEOUT] fails the channel, which closes; its stream id stays reserved until the
/// peer's reset arrives, so a new channel never shares a stream with one the peer still holds open. A negotiated
/// channel closed before the association is established has its outgoing stream reset as soon as it is, since the
/// peer opens its side of such a channel by itself.
///
/// An association the peer shuts down gracefully (an SCTP `SHUTDOWN`) closes every channel without an error, while
/// one that is aborted, or whose DTLS transport fails, fails every channel with a [DataChannelEvent.Failed] first.
/// The association never gives up on a peer that stops answering: it retransmits unacknowledged data, 3 seconds
/// after the previous attempt at the latest, until the path returns or the transport is closed.
///
/// # Threading
///
/// Every method is safe to call from any thread, and none blocks on the association but [#start(DtlsRole, int,
/// long, Duration)], [#acceptDataChannel()] and [#close()] (for at most 500 milliseconds). The association
/// processes each packet on the thread the DTLS transport received it on, writes the acknowledgement it answers with
/// from there, and hands each message it completes to its channel on that thread too (the delivery, one message at a
/// time, in order), so a message crosses no thread between the network and the channel's [DataChannel#receive()], or
/// the receiver of a channel's [datagram view][DataChannel#asDatagramTransport(long)], which runs on that thread.
/// Every other thread the transport and its association run comes from the configured
/// [java.util.concurrent.ThreadFactory]: the association's timer, its writer, which writes the packets of the calls
/// that wait for room in its send buffer, one per
/// channel this side closes, which waits for the channel's data to drain and then for the peer's answering reset,
/// one that resets outgoing streams, every stream waiting to be reset going in one batch, so the resets the peer
/// causes cost no thread each, and, while the association's send buffer is full, one that sends the
/// `DATA_CHANNEL_OPEN` and `DATA_CHANNEL_ACK` messages it had no room for, in order; at most
/// [#MAX_PENDING_ACKNOWLEDGEMENTS] acknowledgements wait, and a `DATA_CHANNEL_OPEN` beyond them is refused by
/// resetting its stream. The delivery never waits for a channel, so a channel the application does not read fails
/// on its own (see [DataChannel]) and never stalls the others, nor the DTLS transport's receiving thread. A factory
/// taken from a [ParleyRuntime] (see [SctpConfig#withRuntime(ParleyRuntime)]) starts the association's timer and
/// writer from the runtime's [ParleyThreadRole#TIMER] role, the listener threads from [ParleyThreadRole#LISTENER] and
/// the others, which end on their own, from [ParleyThreadRole#SHORT_LIVED].
///
/// A factory may refuse a thread by returning `null`. The method that needed it then throws an
/// [IllegalStateException], after leaving everything it started consistent, except a close, which never throws: a
/// channel whose closing thread is refused is closed at once, its stream reset without waiting for its data to drain,
/// and the refusal is logged.
///
/// @implNote This implementation runs the association on `com.github.auties00.sctp`, a pure Java port of the
/// dcSCTP library browsers use, through its blocking socket over a one-datagram-per-call adapter of the DTLS
/// application data. No type of that library appears in this API. By default the association offers the RFC 9653
/// zero checksum with DTLS as the alternate error detection method, since its packets always travel inside DTLS
/// records whose authentication already catches every corruption the CRC32C would; [SctpConfig] turns it off, and
/// sets the implementation identity, the packet size and the stream counts the `INIT` carries.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9653.html RFC 9653: Zero Checksum for the Stream Control Transmission Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc8261.html RFC 8261: Datagram Transport Layer Security (DTLS) Encapsulation of SCTP Packets
/// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
/// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
/// @spec https://www.rfc-editor.org/rfc/rfc8832.html RFC 8832: WebRTC Data Channel Establishment Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc9260.html RFC 9260: Stream Control Transmission Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc3758.html RFC 3758: Stream Control Transmission Protocol (SCTP) Partial Reliability Extension
/// @spec https://www.rfc-editor.org/rfc/rfc6525.html RFC 6525: Stream Control Transmission Protocol (SCTP) Stream Reconfiguration
/// @spec https://www.rfc-editor.org/rfc/rfc8260.html RFC 8260: Stream Schedulers and User Message Interleaving for the Stream Control Transmission Protocol
/// @spec https://www.w3.org/TR/webrtc/#rtcsctptransport-interface WebRTC: Real-Time Communication in Browsers, RTCSctpTransport
public final class SctpTransport implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(SctpTransport.class);

    /// The diagnostic context of the association, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("sctp");

    /// Why the association ended abnormally, recorded with its closing, or `null`.
    private volatile String closeReason;

    /// The maximum message size to assume when the remote description has no `a=max-message-size`: 64 KiB.
    public static final long DEFAULT_REMOTE_MAX_MESSAGE_SIZE = 65536;

    /// The largest SCTP packet, chosen to fit an IPv6 minimum MTU after DTLS, UDP and IP headers.
    static final int DEFAULT_MTU = SctpConfig.DEFAULT_MTU;

    /// The smallest SCTP packet the transport is willing to be limited to.
    static final int MIN_MTU = SctpConfig.MIN_MTU;

    /// How long a graceful shutdown may take before [#close()] aborts the association.
    static final Duration SHUTDOWN_TIMEOUT = Duration.ofMillis(500);

    /// The longest the association waits before it retransmits unacknowledged data again, however often the
    /// retransmission timer expired: without a bound the wait doubles up to a minute, so data sent into a path
    /// outage would stay unsent for most of a minute after the path returned. The value is libwebrtc's.
    private static final Duration MAX_RETRANSMISSION_BACKOFF = Duration.ofSeconds(3);

    /// The number of stream ids, `0` to [DataChannelInit#MAX_ID], a data channel can use.
    private static final int STREAM_IDS = DataChannelInit.MAX_ID + 1;

    /// The threshold change the current thread is making, bound only while it does: the crossings of its own stream
    /// are not raised, since the W3C `bufferedamountlow` event does not count them, and those of other streams wait
    /// until [#lock] is released.
    private static final ScopedValue<ThresholdChange> THRESHOLD_CHANGE = ScopedValue.newInstance();

    /// The cancellation condition of a buffered amount wait that only its timeout, the stream's draining or the
    /// association's end ends.
    private static final BooleanSupplier NEVER_CANCELLED = () -> false;

    /// The most messages kept for one stream that has no channel yet.
    public static final int MAX_UNCLAIMED_MESSAGES = 64;

    /// The most bytes kept for one stream that has no channel yet.
    public static final long MAX_UNCLAIMED_BYTES = 1024 * 1024;

    /// The most streams without a channel whose messages are kept at once.
    public static final int MAX_UNCLAIMED_STREAMS = 16;

    /// The most channels the peer opened that wait to be taken with [#acceptDataChannel()]; a `DATA_CHANNEL_OPEN`
    /// beyond them is refused by resetting its stream.
    public static final int MAX_PENDING_INCOMING_CHANNELS = 256;

    /// The most `DATA_CHANNEL_ACK` messages that wait for room in the association's send buffer; a
    /// `DATA_CHANNEL_OPEN` that arrives while that many wait is refused by resetting its stream, so a peer that keeps
    /// the buffer full cannot make this side hold an acknowledgement for each channel it opens.
    public static final int MAX_PENDING_ACKNOWLEDGEMENTS = 256;

    /// The most characters the labels and protocols of the open channels the peer opened may hold together; a
    /// `DATA_CHANNEL_OPEN` that would take them past it is refused by resetting its stream. Each channel keeps its
    /// label and protocol for its whole life, and the protocol allows 65,535 bytes for each, so without a bound a
    /// peer that opens channels until its stream ids run out would make this side keep gigabytes. Four million
    /// characters leave 128 to every channel the peer can open at once.
    public static final long MAX_PEER_CHANNEL_METADATA = 4L * 1024 * 1024;

    /// The most streams this side refused or closed before they opened whose answering reset from the peer has not
    /// arrived yet; a `DATA_CHANNEL_OPEN` that would be refused beyond them is dropped without resetting its stream,
    /// so a peer that opens channels faster than it answers resets cannot make this side track a reset for every
    /// stream id.
    public static final int MAX_UNANSWERED_REFUSALS = 1024;

    /// How long a closing channel waits for the peer to reset its outgoing stream after this side reset its own,
    /// before the channel fails and closes.
    public static final Duration REMOTE_RESET_TIMEOUT = Duration.ofSeconds(10);

    /// The largest text message decoded through the delivery's reused buffer, and so the most that buffer ever holds:
    /// 16 KiB, the message size browsers chunk large transfers into. A larger message, whose size the peer alone
    /// chooses, gets a buffer of its own that lives only while it is decoded, so one large message does not leave its
    /// size allocated on the transport for the life of the association.
    static final int MAX_TEXT_SCRATCH = 16 * 1024;

    private final Supplier<DatagramTransport> lower;
    private final SctpConfig config;
    private final int announcedStreams;
    private final ReentrantLock lock;
    private final Condition changed;
    private final Map<Integer, DataChannel> channels;
    private final List<DataChannel> pending;

    /// The stream ids the channels of [#pending] hold, so whether an id is taken is a lookup, not a scan of
    /// [#pending]; guarded by [#lock].
    private final BitSet pendingIds;

    /// For each parity (even ids at index 0, odd at 1), an id at or below the lowest free id of that parity: every id
    /// of the parity below it is taken, so [#allocateIdLocked()] starts there instead of at the parity's first id,
    /// and a run of allocations takes amortised constant time each; lowered whenever an id is freed; guarded by
    /// [#lock].
    private final int[] freeIdFloor;
    private final ArrayDeque<DataChannel> incoming;
    private final Map<Integer, Unclaimed> unclaimed;

    /// For each stream whose channel is still closing after the peer reset it, the channel the peer opened on the
    /// stream since, which takes the stream once the closing one is forgotten; guarded by [#lock].
    private final Map<Integer, Parked> parked;

    /// The streams without a channel whose outgoing direction this side is resetting, in answer to a reset the peer
    /// started (also one closing a later channel on a stream whose closing channel already saw the peer's reset), or
    /// to close a negotiated channel closed before it opened; their ids are not given to new channels until the reset
    /// completes.
    private final Set<Integer> resettingStreams;

    /// The streams without a channel this side reset first, refusing their `DATA_CHANNEL_OPEN` or closing a
    /// negotiated channel closed before it opened, whose reset by the peer is the answer and is not answered again;
    /// their ids are not given to new channels until that answer arrives, which may follow this side's own reset by
    /// a retransmission timeout and would otherwise close a channel created on the stream in between; guarded by
    /// [#lock].
    private final Set<Integer> refusedStreams;

    /// The streams of negotiated channels closed before the association was established, whose outgoing direction
    /// is reset once it is, since the peer opens its side of a negotiated channel by itself; each is also in
    /// [#resettingStreams], so its id stays taken; guarded by [#lock].
    private final Set<Integer> deferredResets;

    /// The resets the peer started that wait for the delivery to take every message received before them, in
    /// arrival order; guarded by [#lock].
    private final ArrayDeque<PendingReset> pendingResets;

    /// Whether [#pendingResets] may hold a reset; written with [#lock] held, read by the delivery without it.
    private volatile boolean resetsPending;

    /// Whether a channel of the association ever switched to a datagram view; until one does, the delivery hands every
    /// message to its channel without looking for one.
    private volatile boolean datagramViews;

    /// The channel each stream's messages go to when it has a datagram view: every stream of [#channels] that is not
    /// in [#parked], or `null` once either changed. Cleared under [#lock] by every change, which so costs nothing
    /// however many channels there are, and rebuilt whole by the delivery the first time it looks a view up after one;
    /// in between, looking up the view of a message takes no lock and allocates nothing.
    private volatile ChannelRoutes routes;

    /// The messages the delivery took from the association and handled; written by the delivery only.
    private volatile long dispatchedMessages;

    /// What the messages every channel holds unread count toward [SctpConfig#maxReceiveBufferedBytesTotal()].
    private final AtomicLong receiveBuffered;

    /// The channels the receive budget picks the one to evict among: every open channel that has queued a received
    /// message, and every closed one still holding unread messages. A channel joins when it first queues a message and
    /// leaves only once it is closed and drained, both with its lock held, so a reader that takes each message as it
    /// arrives leaves the set untouched instead of adding and removing an entry per message.
    private final Set<DataChannel> holders;

    /// The channels evicted to keep the receive budget; written by the delivery only.
    private volatile long evictedChannels;

    private long unclaimedDropped;
    private long refusedMessages;
    private long refusedChannels;

    /// The characters of label and protocol each open channel the peer opened holds, counted toward
    /// [#MAX_PEER_CHANNEL_METADATA]; guarded by [#lock].
    private final Map<DataChannel, Integer> peerChannelMetadata = new IdentityHashMap<>();

    /// The sum of [#peerChannelMetadata]; guarded by [#lock].
    private long peerChannelMetadataTotal;
    private long associationErrors;
    private long remoteResets;
    private int streamLimit;
    private SctpTransportState state;
    /// The state changes, the W3C `statechange` event; published under [#lock], ended at `CLOSED`.
    private final EventSource<SctpTransportState> stateEvents = new EventSource<>();
    private boolean starting;
    private DtlsRole role;

    /// The largest message a channel may send, `0` before a remote description set it; written under [#lock], volatile
    /// because [#maxMessageSize()] reads it without it for every message a channel sends.
    private volatile long maxMessageSize;

    /// The largest message the association was built to send, `0` before it starts; a later description may lower
    /// [#maxMessageSize] but not raise it past this.
    private long socketMaxMessageSize;

    /// How long a closing channel waits for the peer's reset; [#REMOTE_RESET_TIMEOUT] unless a test shortens it.
    private volatile Duration remoteResetTimeout = REMOTE_RESET_TIMEOUT;

    /// Runs on the starting thread once the association is established and before it is put in place; does nothing
    /// unless a test holds the start there.
    private volatile Runnable establishedHook = () -> {};

    private volatile SctpSocket socket;
    private DatagramChannelAdapter adapter;

    /// The bytes of the last text message the delivery decoded, reused for the next one; only the delivery touches
    /// it.
    private byte[] textScratch = new byte[0];

    /// The adapter of a start in progress, closed by [#close()] to abort it; guarded by [#lock].
    private DatagramChannelAdapter connecting;

    /// The DCEP messages the association's send buffer had no room for, in the order they were refused, which one
    /// thread of the configured factory sends as room appears; guarded by [#lock].
    private final ArrayDeque<QueuedControl> controlQueue = new ArrayDeque<>();

    /// The `DATA_CHANNEL_ACK` messages in [#controlQueue], at most [#MAX_PENDING_ACKNOWLEDGEMENTS]; guarded by
    /// [#lock].
    private int queuedAcknowledgements;

    /// Whether the thread that sends [#controlQueue] runs; guarded by [#lock].
    private boolean controlSenderRunning;

    /// The resets of outgoing streams waiting for the reset worker, in the order asked; guarded by [#lock].
    private final ArrayDeque<OutgoingReset> resetQueue = new ArrayDeque<>();

    /// Whether the reset worker, which takes every reset in [#resetQueue] as one batch, runs; guarded by [#lock].
    private boolean resetWorkerRunning;

    private SctpTransport(Supplier<DatagramTransport> lower, SctpConfig config) {
        this.lower = lower;
        this.config = config;
        this.announcedStreams = config.announcedStreams();
        this.streamLimit = STREAM_IDS;
        this.lock = new ReentrantLock();
        this.changed = lock.newCondition();
        this.channels = new HashMap<>();
        this.pending = new ArrayList<>();
        this.pendingIds = new BitSet();
        this.freeIdFloor = new int[]{0, 1};
        this.incoming = new ArrayDeque<>();
        this.unclaimed = new LinkedHashMap<>();
        this.parked = new HashMap<>();
        this.resettingStreams = new HashSet<>();
        this.refusedStreams = new HashSet<>();
        this.deferredResets = new HashSet<>();
        this.pendingResets = new ArrayDeque<>();
        this.receiveBuffered = new AtomicLong();
        this.holders = ConcurrentHashMap.newKeySet();
        this.state = SctpTransportState.CONNECTING;
    }

    /// Creates a transport over the application data of `dtls`, which is read when the transport starts.
    ///
    /// @param dtls   the DTLS transport, whose handshake completes before [#start(DtlsRole, int, long, Duration)]
    /// @param config the configuration
    /// @return the transport, [SctpTransportState#CONNECTING] and not started
    public static SctpTransport over(DtlsTransport dtls, SctpConfig config) {
        Objects.requireNonNull(dtls, "dtls");
        Objects.requireNonNull(config, "config");
        return new SctpTransport(dtls::applicationData, config);
    }

    /// Creates a transport directly over a datagram transport that already provides DTLS, such as the application
    /// data of a [DtlsTransport] that is attached later, or (in tests) a plain datagram path.
    ///
    /// Data channels can be created before [#start(DtlsRole, int, long, Duration)]; they open once it
    /// completes.
    ///
    /// @param applicationData the datagram transport
    /// @param config          the configuration
    /// @return the transport, [SctpTransportState#CONNECTING] and not started
    public static SctpTransport overDatagrams(DatagramTransport applicationData, SctpConfig config) {
        Objects.requireNonNull(applicationData, "applicationData");
        Objects.requireNonNull(config, "config");
        return new SctpTransport(() -> applicationData, config);
    }

    /// Establishes the association and opens the channels created so far, blocking until it is established, for a
    /// remote description without an `a=max-message-size` attribute, which RFC 8841 reads as
    /// [#DEFAULT_REMOTE_MAX_MESSAGE_SIZE].
    ///
    /// @param role       this side's DTLS role, which decides the parity of in-band stream ids
    /// @param remotePort the peer's `a=sctp-port`, `1` to `65535`
    /// @param timeout    how long to wait for the association; a negative one is zero, which fails unless the
    ///                   association is already up, and one too long to count waits without bound
    /// @throws SctpTransportException  if the association is not established in time or is aborted; the transport
    ///                                 is then [SctpTransportState#CLOSED]
    /// @throws IOException             if the DTLS transport fails
    /// @throws InterruptedException    if the thread is interrupted while waiting; the transport is then closed
    /// @throws IllegalStateException   if the transport was already started or is closed, or if the configured
    ///                                 factory refuses a thread the association needs; the transport is then closed
    /// @throws IllegalArgumentException if `remotePort` is out of range
    /// @see #start(DtlsRole, int, long, Duration)
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    public void start(DtlsRole role, int remotePort, Duration timeout) throws IOException, InterruptedException {
        start(role, remotePort, DEFAULT_REMOTE_MAX_MESSAGE_SIZE, timeout);
    }

    /// Establishes the association and opens the channels created so far, blocking until it is established.
    ///
    /// @param role                 this side's DTLS role, which decides the parity of in-band stream ids
    /// @param remotePort           the peer's `a=sctp-port`, `1` to `65535`
    /// @param remoteMaxMessageSize the peer's `a=max-message-size`, where `0` means the peer accepts any size
    /// @param timeout              how long to wait for the association; a negative one is zero, which fails unless
    ///                             the association is already up, and one too long to count waits without bound
    /// @throws SctpTransportException  if the association is not established in time or is aborted; the transport
    ///                                 is then [SctpTransportState#CLOSED]
    /// @throws IOException             if the DTLS transport fails
    /// @throws InterruptedException    if the thread is interrupted while waiting; the transport is then closed
    /// @throws IllegalStateException   if the transport was already started or is closed, or if the configured
    ///                                 factory refuses a thread the association needs; the transport is then closed
    /// @throws IllegalArgumentException if `remotePort` is out of range or `remoteMaxMessageSize` is negative
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    public void start(DtlsRole role, int remotePort, long remoteMaxMessageSize, Duration timeout)
            throws IOException, InterruptedException {
        Objects.requireNonNull(role, "role");
        Objects.requireNonNull(timeout, "timeout");
        var remoteMax = remoteMaxMessageSize;
        if (remotePort < 1 || remotePort > 0xFFFF) {
            throw new IllegalArgumentException("remotePort must be in 1..65535: " + remotePort);
        }
        if (remoteMax < 0) {
            throw new IllegalArgumentException("remoteMaxMessageSize must not be negative: " + remoteMax);
        }
        var wait = Duration.ofNanos(Timeouts.nanos(timeout));
        var effectiveMax = effectiveMaxMessageSize(remoteMax);
        var sendBuffer = (int) Math.min(Integer.MAX_VALUE, Math.max(config.maxSendBufferSize(), config.maxBufferedAmount()));
        var streamQueue = (int) Math.min(Integer.MAX_VALUE, config.maxBufferedAmount());
        lock.lock();
        try {
            // Claimed before the adapter exists: building it installs it as the DTLS transport's only receiver,
            // which a refused call must leave to the association already running
            if (starting || state != SctpTransportState.CONNECTING) {
                throw new IllegalStateException("transport already started or closed");
            }
            starting = true;
            if (this.role != role) {
                this.role = role;
                reassignPendingIdsLocked();
            }
        } finally {
            lock.unlock();
        }
        DatagramTransport transport;
        DatagramChannelAdapter channel;
        try {
            transport = lower.get();
            channel = new DatagramChannelAdapter(transport);
        } catch (RuntimeException exception) {
            throw failStart("SCTP association failed", exception, null);
        }
        lock.lock();
        try {
            if (state == SctpTransportState.CLOSED) {
                channel.close();
                throw new SctpTransportException("transport closed while connecting");
            }
            connecting = channel;
        } finally {
            lock.unlock();
        }
        var mtu = config.mtu().isPresent() ? config.mtu().getAsInt()
                : transport.maxDatagramSize() > 0 ? Math.clamp(transport.maxDatagramSize(), MIN_MTU, DEFAULT_MTU)
                : DEFAULT_MTU;
        // The window bounds the bytes in flight, so its 5 MiB floor keeps throughput up whatever the message limit;
        // the association drops a message past the limit as its fragments arrive, so a small limit needs no smaller
        // window; the doubling saturates, so a huge limit (Long.MAX_VALUE for none) never overflows below the limit
        var receiveWindow = config.maxMessageSize() >= Integer.MAX_VALUE / 2
                ? Integer.MAX_VALUE
                : (int) Math.max(config.maxMessageSize() * 2, 5_242_880L);
        SctpSocket connected;
        try {
            connected = SctpSocket.builder(channel)
                    .name("parley-sctp")
                    .threadFactory(ParleyRuntime.roleThreads(config.threadFactory(), ParleyThreadRole.TIMER))
                    .clock(config.clock()::nanos)
                    .announcedMaximumIncomingStreams(announcedStreams)
                    .announcedMaximumOutgoingStreams(announcedStreams)
                    .onBufferedAmountLow(this::onBufferedAmountLow)
                    .onError(this::onAssociationError)
                    .localPort(config.localPort())
                    .remotePort(remotePort)
                    .maxMessageSize((int) Math.min(Integer.MAX_VALUE, effectiveMax))
                    .maxReceivedMessageSize((int) Math.min(Integer.MAX_VALUE, config.maxMessageSize()))
                    .maxSendBufferSize(sendBuffer)
                    .perStreamSendQueueLimit(streamQueue)
                    .maxReceiverWindowBufferSize(receiveWindow)
                    .maxTransmissionUnit(mtu)
                    .partialReliability(true)
                    .messageInterleaving(config.messageInterleaving())
                    .zeroChecksumMethod(config.zeroChecksum() ? ZeroChecksumMethod.LOWER_LAYER_DTLS
                            : ZeroChecksumMethod.NONE)
                    .implementation(SctpImplementation.of(config.identity().name(),
                            config.identity().cookieSignature()))
                    // No number of retransmissions or missed heartbeats ends the association, as in browsers: a
                    // path that returns, by itself or through an ICE restart, finds its channels open
                    .maxRetransmissions(Integer.MAX_VALUE)
                    .maxTimerBackoffDuration(MAX_RETRANSMISSION_BACKOFF)
                    .onIncomingStreamsReset(this::onIncomingStreamsReset)
                    .connect(wait);
        } catch (SocketTimeoutException exception) {
            throw failStart("SCTP association not established within " + timeout, exception, channel);
        } catch (IOException exception) {
            throw failStart("SCTP association failed", exception, channel);
        } catch (AssociationAbortedException exception) {
            throw failStart("SCTP association aborted", exception, channel);
        } catch (InterruptedException exception) {
            failStart("interrupted", exception, channel);
            throw exception;
        } catch (RuntimeException exception) {
            throw failStart("SCTP association failed", exception, channel);
        }
        establishedHook.run();
        var limit = connected.capabilities()
                .map(capabilities -> Math.min(capabilities.maximumIncomingStreams(),
                        capabilities.maximumOutgoingStreams()))
                .orElse(STREAM_IDS);
        List<DataChannel> toOpen;
        List<Integer> toReset;
        lock.lock();
        try {
            connecting = null;
            if (state == SctpTransportState.CLOSED) {
                connected.close();
                channel.close();
                throw new SctpTransportException("transport closed while connecting");
            }
            socket = connected;
            adapter = channel;
            socketMaxMessageSize = effectiveMax;
            maxMessageSize = effectiveMax;
            streamLimit = Math.min(limit, STREAM_IDS);
            state = SctpTransportState.CONNECTED;
            stateEvents.publish(SctpTransportState.CONNECTED);
            resolvePendingResetPositionsLocked(connected);
            Diagnostics.sctpAssociation(logContext, SctpTransportState.CONNECTED, null);
            toOpen = new ArrayList<>();
            for (var created : pending) {
                if (created.readyState() != DataChannelState.CONNECTING) {
                    continue;
                }
                var assigned = created.currentId() >= 0 ? created.currentId() : allocateIdLocked();
                if (assigned < 0 || assigned >= streamLimit || channels.containsKey(assigned)) {
                    created.fail(new SctpTransportException(assigned < 0
                            ? "no stream id left for data channel " + created.label()
                            : "stream id " + assigned + " of data channel " + created.label()
                            + " is unavailable on this association, which has " + streamLimit + " streams"),
                            OptionalInt.empty());
                    continue;
                }
                created.assignId(assigned);
                channels.put(assigned, created);
                toOpen.add(created);
            }
            routes = null;
            clearPendingLocked();
            toReset = new ArrayList<>();
            for (var streamId : deferredResets) {
                if (streamId < streamLimit) {
                    toReset.add(streamId);
                } else {
                    resettingStreams.remove(streamId);
                    refusedStreams.remove(streamId);
                    idFreedLocked(streamId);
                }
            }
            deferredResets.clear();
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        connected.startDelivery(new Delivery());
        // A reset the peer started before the association was in place waits for the delivery, which applies it after
        // a message; with no message to follow it, it is applied here
        if (resetsPending) {
            applyDueResets();
        }
        toReset.forEach(this::resetStream);
        for (var created : toOpen) {
            try {
                openOnWire(created);
            } catch (IOException exception) {
                LOGGER.log(System.Logger.Level.WARNING, () -> "Could not open data channel " + created.label(),
                        exception);
                created.terminate();
                forget(created);
            }
        }
    }

    /// Records what the applied remote description fixed for the association, as
    /// [#negotiate(DtlsRole, long)] does, for a description without an `a=max-message-size` attribute, which RFC 8841
    /// reads as [#DEFAULT_REMOTE_MAX_MESSAGE_SIZE].
    ///
    /// @param role this side's DTLS role, which decides the parity of in-band stream ids
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    public void negotiate(DtlsRole role) {
        negotiate(role, DEFAULT_REMOTE_MAX_MESSAGE_SIZE);
    }

    /// Records what the applied remote description fixed for the association: this side's DTLS role and the peer's
    /// `a=max-message-size`. Before the transport starts, the in-band channels created so far, and those created from
    /// then on, get their stream ids at once, and [#maxMessageSize()] reports the peer's limit, as the W3C API does
    /// from the moment the description is applied. Once the association runs, only a lower limit takes effect, since
    /// the association was built for the one it started with, and the role no longer changes.
    ///
    /// @param role                 this side's DTLS role, which decides the parity of in-band stream ids
    /// @param remoteMaxMessageSize the peer's `a=max-message-size`, where `0` means the peer accepts any size
    /// @throws IllegalArgumentException if `remoteMaxMessageSize` is negative
    /// @see #negotiate(DtlsRole)
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    /// @spec https://www.w3.org/TR/webrtc/#rtcsctptransport-interface WebRTC: Real-Time Communication in Browsers, RTCSctpTransport
    public void negotiate(DtlsRole role, long remoteMaxMessageSize) {
        Objects.requireNonNull(role, "role");
        var remoteMax = remoteMaxMessageSize;
        if (remoteMax < 0) {
            throw new IllegalArgumentException("remoteMaxMessageSize must not be negative: " + remoteMax);
        }
        var effectiveMax = effectiveMaxMessageSize(remoteMax);
        lock.lock();
        try {
            switch (state) {
                case CLOSED -> {
                }
                case CONNECTING -> {
                    if (!starting) {
                        maxMessageSize = effectiveMax;
                        if (this.role != role) {
                            this.role = role;
                            reassignPendingIdsLocked();
                        }
                    }
                }
                case CONNECTED -> maxMessageSize = Math.min(effectiveMax, socketMaxMessageSize);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Creates a data channel. On a connected transport an in-band channel gets its stream id and sends its
    /// `DATA_CHANNEL_OPEN` at once and is [DataChannelState#OPEN] when this returns; before the transport
    /// connects the channel is [DataChannelState#CONNECTING] and opens when it does. An in-band channel created
    /// before the transport connects gets its stream id at once when the DTLS role is already known (see
    /// [#negotiate(DtlsRole, long)]), and when the transport connects otherwise.
    ///
    /// @param label the label, at most 65,535 UTF-8 bytes; kept as its WebIDL `USVString`, an unpaired surrogate as
    ///              U+FFFD, as the W3C API converts it
    /// @param init  the options
    /// @return the channel
    /// @throws IllegalArgumentException if `label` is too long
    /// @throws IllegalStateException    if the transport is closed
    /// @throws SctpTransportException   if a negotiated id is already in use or, on a connected transport, not below
    ///                                  [#maxChannels()], if no stream id is left (each the W3C `OperationError` of
    ///                                  `createDataChannel`), or if the `DATA_CHANNEL_OPEN` cannot be sent
    /// @throws IOException              if the association fails
    /// @spec https://www.w3.org/TR/webrtc/#dom-peerconnection-createdatachannel WebRTC: Real-Time Communication in Browsers, createDataChannel
    public DataChannel createDataChannel(String label, DataChannelInit init) throws IOException {
        Objects.requireNonNull(label, "label");
        Objects.requireNonNull(init, "init");
        // The label is a USVString, as the W3C API converts it, so the channel and its peer see the same text
        label = UsvString.toWellFormed(label);
        if (UsvString.utf8Length(label) > 0xFFFF) {
            throw new IllegalArgumentException("label must be at most 65535 UTF-8 bytes");
        }
        var channel = newChannel(label, init);
        lock.lock();
        try {
            if (state == SctpTransportState.CLOSED) {
                throw new IllegalStateException("transport is closed");
            }
            if (init.negotiated()) {
                var id = init.id().orElseThrow();
                if (idTakenLocked(id)) {
                    throw new SctpTransportException("stream id " + id + " is already in use");
                }
            }
            if (state == SctpTransportState.CONNECTING) {
                if (!init.negotiated() && role != null) {
                    var id = allocateIdLocked();
                    if (id < 0) {
                        throw new SctpTransportException("no stream id left for a new data channel");
                    }
                    channel.assignId(id);
                }
                pending.add(channel);
                if (channel.currentId() >= 0) {
                    pendingIds.set(channel.currentId());
                }
                return channel;
            }
            if (init.negotiated() && init.id().orElseThrow() >= streamLimit) {
                throw new SctpTransportException("stream id " + init.id().orElseThrow()
                        + " is not below the association's " + streamLimit + " streams");
            }
            var id = init.negotiated() ? init.id().orElseThrow() : allocateIdLocked();
            if (id < 0) {
                throw new SctpTransportException("no stream id left for a new data channel: the association has "
                        + streamLimit + " streams");
            }
            channel.assignId(id);
            var closed = channels.get(id);
            if (closed != null) {
                // Closed with its stream released, or the id would be taken: the thread that closed it has yet to
                // forget it
                removeChannelLocked(id, closed);
            }
            channels.put(id, channel);
            routes = null;
            var early = takeUnclaimedLocked(id);
            if (early != null) {
                channel.deliver(early.messages);
            }
        } finally {
            lock.unlock();
        }
        try {
            openOnWire(channel);
        } catch (IOException exception) {
            channel.terminate();
            forget(channel);
            throw exception;
        }
        return channel;
    }

    /// Takes the next data channel the peer opened, blocking until one is announced.
    ///
    /// The end of the source follows the
    /// [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading].
    ///
    /// @return the channel, [DataChannelState#OPEN]
    /// @throws ClosedChannelException if the transport is closed and every channel announced before was taken
    /// @throws InterruptedException   if the thread is interrupted while waiting
    public DataChannel acceptDataChannel() throws IOException, InterruptedException {
        lock.lock();
        try {
            while (incoming.isEmpty()) {
                if (state == SctpTransportState.CLOSED) {
                    throw new ClosedChannelException();
                }
                changed.await();
            }
            return incoming.pollFirst();
        } finally {
            lock.unlock();
        }
    }

    /// Takes the next data channel the peer opened, waiting at most `timeout` for one.
    ///
    /// The end of the source follows the
    /// [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading].
    ///
    /// @param timeout the longest wait; a negative one is zero
    /// @return the channel, or empty if none was announced in time
    /// @throws ClosedChannelException  if the transport is closed and every channel announced before was taken
    /// @throws InterruptedException    if the thread is interrupted while waiting
    public Optional<DataChannel> acceptDataChannel(Duration timeout) throws IOException, InterruptedException {
        var remaining = Timeouts.nanos(timeout);
        lock.lock();
        try {
            while (incoming.isEmpty()) {
                if (state == SctpTransportState.CLOSED) {
                    throw new ClosedChannelException();
                }
                if (remaining <= 0) {
                    return Optional.empty();
                }
                remaining = changed.awaitNanos(remaining);
            }
            return Optional.of(incoming.pollFirst());
        } finally {
            lock.unlock();
        }
    }

    /// {@return the largest message a channel may send: the smaller of the peer's `a=max-message-size` (no limit when
    /// the peer accepts any size, [#DEFAULT_REMOTE_MAX_MESSAGE_SIZE] before the remote description is known) and the
    /// largest message this side can send, [SctpConfig#maxBufferedAmount()]}
    ///
    /// @spec https://www.w3.org/TR/webrtc/#sctp-transport-update-mms WebRTC: Real-Time Communication in Browsers, update the data max message size
    public long maxMessageSize() {
        var max = maxMessageSize;
        return max == 0 ? effectiveMaxMessageSize(DEFAULT_REMOTE_MAX_MESSAGE_SIZE) : max;
    }

    /// {@return the largest message a channel may send under the peer's `a=max-message-size` of `remoteMax` (`0` for
    /// any size): never more than a channel can buffer, [SctpConfig#maxBufferedAmount()], since a larger message
    /// could never be sent, nor more than the association takes in one message}
    ///
    /// @spec https://www.w3.org/TR/webrtc/#sctp-transport-update-mms WebRTC: Real-Time Communication in Browsers, update the data max message size
    private long effectiveMaxMessageSize(long remoteMax) {
        var canSendSize = Math.min(config.maxBufferedAmount(), Integer.MAX_VALUE);
        return remoteMax == 0 ? canSendSize : Math.min(remoteMax, canSendSize);
    }

    /// {@return the messages dropped because they arrived on a stream without a channel and its queue, or the number
    /// of such streams, was full, or for a channel that could hold no more while it waited for its stream's previous
    /// channel to close}
    public long unclaimedMessagesDropped() {
        lock.lock();
        try {
            return unclaimedDropped;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the messages dropped because they arrived for a pulled channel with a payload protocol identifier it
    /// does not accept: an unknown one, or one of the deprecated partial-message identifiers 52 and 54, which RFC 8831
    /// section 6.6 replaced by the explicit EOR mode}
    ///
    /// Such a message for a stream whose channel does not exist yet is kept, as any other is, for a channel that may
    /// take it through its [datagram view][DataChannel#asDatagramTransport(long)]; a pulled channel that claims it
    /// drops it and counts it in [DataChannelStatistics#messagesDropped()].
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
    public long refusedMessages() {
        lock.lock();
        try {
            return refusedMessages;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the `DATA_CHANNEL_OPEN` messages refused by resetting their stream: because
    /// [#MAX_PENDING_INCOMING_CHANNELS] channels the peer opened were already waiting to be taken, or
    /// [#MAX_PENDING_ACKNOWLEDGEMENTS] acknowledgements to be sent, or because their label and protocol would take
    /// those of the open channels the peer opened past [#MAX_PEER_CHANNEL_METADATA], or because RFC 8832 section 6
    /// does not allow them
    /// (a malformed OPEN, one whose stream id has this side's parity, one for a stream a channel already uses)}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8832.html#section-6 RFC 8832: WebRTC Data Channel Establishment Protocol, Procedures
    public long refusedChannels() {
        lock.lock();
        try {
            return refusedChannels;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the bytes the messages every channel holds received but not yet taken count toward
    /// [SctpConfig#maxReceiveBufferedBytesTotal()]: each message's payload plus 128 bytes}
    public long receiveBufferedAmount() {
        return receiveBuffered.get();
    }

    /// {@return the channels failed with a [DataChannelReceiveOverflowException] and closed because they held the most
    /// unread bytes when a message would have taken the association past
    /// [SctpConfig#maxReceiveBufferedBytesTotal()]}
    public long evictedChannels() {
        return evictedChannels;
    }

    /// {@return the non-fatal errors the association reported: packets that failed to parse or carried the wrong
    /// verification tag, chunks that arrived in the wrong state, and ERROR chunks from the peer}
    ///
    /// The association stays usable after each of them; a steadily growing count points at a misbehaving peer or
    /// path.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9260.html RFC 9260: Stream Control Transmission Protocol
    public long associationErrors() {
        lock.lock();
        try {
            return associationErrors;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the local SCTP port, for the local description's `a=sctp-port`}
    public int localPort() {
        return config.localPort();
    }

    /// {@return the largest message this side accepts, for the local description's `a=max-message-size`}
    public long localMaxMessageSize() {
        return config.maxMessageSize();
    }

    /// {@return the most channels that can be open at once, from the negotiated stream counts; empty until the
    /// association is established}
    public OptionalInt maxChannels() {
        var current = socket;
        if (current == null) {
            return OptionalInt.empty();
        }
        return current.capabilities()
                .map(capabilities -> OptionalInt.of(Math.min(capabilities.maximumIncomingStreams(),
                        capabilities.maximumOutgoingStreams())))
                .orElse(OptionalInt.empty());
    }

    /// {@return whether the association negotiated RFC 8260 user message interleaving}
    public boolean messageInterleaving() {
        var current = socket;
        return current != null && current.capabilities().map(capabilities -> capabilities.messageInterleaving())
                .orElse(false);
    }

    /// {@return whether the association negotiated the RFC 9653 zero checksum, so its packets carry no CRC32C; only
    /// when the peer offers DTLS as the alternate error detection method too}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9653.html RFC 9653: Zero Checksum for the Stream Control Transmission Protocol
    public boolean zeroChecksum() {
        var current = socket;
        return current != null && current.capabilities().map(capabilities -> capabilities.zeroChecksum())
                .orElse(false);
    }

    /// {@return the transport's state}
    public SctpTransportState state() {
        lock.lock();
        try {
            return state;
        } finally {
            lock.unlock();
        }
    }

    /// {@return a stream of the transport's state changes, the W3C `RTCSctpTransport` `statechange` event: `CONNECTED`
    /// once the association is established, `CLOSED` when it ends, after which the stream ends}
    ///
    /// The first stream opened also gets the changes raised since the transport was created.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    public EventStream<SctpTransportState> events() {
        return stateEvents.open();
    }

    /// Calls `listener` with every state change of [#events()], in order, on a thread of the configured factory;
    /// the first stream or listener of the transport also gets the changes raised before it.
    ///
    /// @param listener the listener; one that throws is logged and keeps receiving the following changes
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if the configured factory refuses to create the thread
    public Subscription addListener(java.util.function.Consumer<? super SctpTransportState> listener) {
        return stateEvents.addListener(listener, config.threadFactory());
    }

    /// {@return the DTLS role the transport was negotiated or started with, empty before
    /// [#negotiate(DtlsRole, long)] or [#start(DtlsRole, int, long, Duration)]}
    public Optional<DtlsRole> role() {
        lock.lock();
        try {
            return Optional.ofNullable(role);
        } finally {
            lock.unlock();
        }
    }

    /// Shuts the association down (gracefully, for at most 500 milliseconds, then by abort) and closes every
    /// channel. The DTLS transport stays open. A [#start(DtlsRole, int, long, Duration)] still establishing
    /// the association is aborted: it stops sending to the peer at once and fails with an [SctpTransportException].
    /// Idempotent, and never throws: a shutdown that fails, as when the DTLS association underneath is already gone,
    /// still closes the socket and detaches from the DTLS transport.
    @Override
    public void close() {
        close(null, true, false);
    }

    /// Closes the association abruptly, as W3C webrtc-pc "close the connection" does: every channel becomes
    /// [DataChannelState#CLOSED] at once without the closing procedure (no stream is reset and no queued message is
    /// sent), and the association is torn down with an SCTP ABORT instead of a graceful SHUTDOWN, so the call never
    /// waits for the peer. The DTLS transport stays open. Idempotent, and never throws; after a [#close()] it has no
    /// effect.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    /// @spec https://www.rfc-editor.org/rfc/rfc9260.html RFC 9260: Stream Control Transmission Protocol
    public void abort() {
        close(null, false, false);
    }

    /// Fails every channel with `cause`, each raising a [DataChannelEvent.Failed] that carries it before it closes,
    /// then closes the association as [#close()] does, as when the session description that negotiated it is
    /// rejected. Idempotent, and never throws.
    ///
    /// @param cause the failure the channels report
    public void fail(IOException cause) {
        Objects.requireNonNull(cause, "cause cannot be null");
        close(cause, true, false);
    }

    /// Closes the association, failing its channels with `cause` first unless it is `null`; a graceful close tries an
    /// SCTP SHUTDOWN for at most [#SHUTDOWN_TIMEOUT] before the abort, an abrupt one aborts at once.
    ///
    /// The channels and the state close on the calling thread. With `releaseElsewhere` the socket and the adapter are
    /// released on a thread of their own (on the calling one when the factory refuses it), as the end of the
    /// association requires: it is reported from inside the socket's own processing, and closing the socket waits for
    /// its writer, which over a synchronous transport may be delivering into the peer's socket, itself ending and
    /// waiting for this one's writer.
    private void close(IOException cause, boolean graceful, boolean releaseElsewhere) {
        SctpSocket current;
        DatagramChannelAdapter currentAdapter;
        DatagramChannelAdapter aborted;
        List<DataChannel> all;
        lock.lock();
        try {
            if (state == SctpTransportState.CLOSED) {
                return;
            }
            state = SctpTransportState.CLOSED;
            stateEvents.publish(SctpTransportState.CLOSED);
            stateEvents.end();
            Diagnostics.sctpAssociation(logContext, SctpTransportState.CLOSED, closeReason);
            current = socket;
            currentAdapter = adapter;
            aborted = connecting;
            connecting = null;
            all = new ArrayList<>(channels.values());
            all.addAll(pending);
            for (var waiting : parked.values()) {
                all.add(waiting.channel);
                receiveBuffered.addAndGet(-waiting.bytes);
            }
            parked.clear();
            channels.clear();
            routes = null;
            peerChannelMetadata.clear();
            peerChannelMetadataTotal = 0;
            clearPendingLocked();
            for (var queued : unclaimed.values()) {
                receiveBuffered.addAndGet(-queued.bytes);
            }
            unclaimed.clear();
            pendingResets.clear();
            deferredResets.clear();
            controlQueue.clear();
            queuedAcknowledgements = 0;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        if (aborted != null) {
            aborted.close();
        }
        if (cause != null) {
            all.forEach(channel -> channel.fail(cause, OptionalInt.empty()));
        }
        all.forEach(DataChannel::terminate);
        Runnable release = () -> release(current, currentAdapter, graceful);
        if (releaseElsewhere) {
            try {
                startThread(release);
                return;
            } catch (IllegalStateException refused) {
                LOGGER.log(System.Logger.Level.DEBUG, "Releasing the SCTP socket on the ending thread: {0}",
                        refused.toString());
            }
        }
        release.run();
    }

    /// Shuts `current` down when `graceful`, then closes it and `currentAdapter`; either may be `null`. Never throws.
    private static void release(SctpSocket current, DatagramChannelAdapter currentAdapter, boolean graceful) {
        try {
            if (current != null && graceful) {
                current.shutdown(SHUTDOWN_TIMEOUT);
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        } catch (IOException | SctpException | RuntimeException exception) {
            LOGGER.log(System.Logger.Level.DEBUG, "SCTP shutdown did not complete: {0}", exception.toString());
        } finally {
            if (current != null) {
                try {
                    current.close();
                } catch (RuntimeException exception) {
                    LOGGER.log(System.Logger.Level.DEBUG, "SCTP socket close failed: {0}", exception.toString());
                }
            }
            if (currentAdapter != null) {
                currentAdapter.close();
            }
        }
    }

    @Override
    public String toString() {
        return "SctpTransport[state=" + state() + ", localPort=" + config.localPort() + "]";
    }

    /// Queues one message on a stream, waiting at most `timeoutNanos` for room in the association's send buffer.
    ///
    /// @param streamId     the stream
    /// @param ppid         the payload protocol identifier
    /// @param payload      the payload, owned by the association once accepted
    /// @param ordered      whether it is delivered in order
    /// @param init         the channel options, for the partial reliability limits
    /// @param timeoutNanos the longest wait, `0` for none
    /// @return whether the association accepted the message; `false` when its send buffer stayed full
    /// @throws IOException          if the association refuses the message or fails
    /// @throws InterruptedException if the thread is interrupted while waiting
    boolean trySendMessage(int streamId, long ppid, ByteBuffer payload, boolean ordered, DataChannelInit init,
                           long timeoutNanos) throws IOException, InterruptedException {
        return trySendMessage(streamId, ppid, payload, ordered, init, timeoutNanos, NEVER_CANCELLED);
    }

    /// Queues one message as [#trySendMessage(int, long, ByteBuffer, boolean, DataChannelInit, long)] does, also
    /// giving up once `cancelled` holds when [#wakeAwaiters(int)] wakes the wait. The association's send buffer is
    /// shared by every channel, so one channel filling it keeps the others' sends waiting here, where no
    /// acknowledgement may come on a stalled path; `cancelled` runs under the association's lock, so it only reads
    /// volatile state.
    ///
    /// @param streamId     the stream
    /// @param ppid         the payload protocol identifier
    /// @param payload      the payload, owned by the association once accepted
    /// @param ordered      whether it is delivered in order
    /// @param init         the channel options, for the partial reliability limits
    /// @param timeoutNanos the longest wait, `0` for none
    /// @param cancelled    the condition that ends the wait early
    /// @return whether the association accepted the message; `false` when its send buffer stayed full until the
    ///         timeout or the cancellation
    /// @throws IOException          if the association refuses the message or fails
    /// @throws InterruptedException if the thread is interrupted while waiting
    boolean trySendMessage(int streamId, long ppid, ByteBuffer payload, boolean ordered, DataChannelInit init,
                           long timeoutNanos, BooleanSupplier cancelled) throws IOException, InterruptedException {
        var current = requireSocket();
        var request = current.selectStream(StreamId.of(streamId))
                .prepareSend(PayloadProtocolId.of(ppid))
                .ordered(ordered);
        if (init.maxRetransmits().isPresent()) {
            request = request.maxRetransmissions(init.maxRetransmits().getAsInt());
        }
        if (init.maxPacketLifeTime().isPresent()) {
            request = request.lifetime(init.maxPacketLifeTime().get());
        }
        try {
            return timeoutNanos <= 0
                    ? request.trySend(payload)
                    : request.trySend(payload, Duration.ofNanos(timeoutNanos), cancelled);
        } catch (AssociationAbortedException exception) {
            throw new SctpTransportException(endedMessage(), exception);
        } catch (SctpException exception) {
            throw new SctpTransportException("SCTP refused the message on stream " + streamId, exception);
        }
    }

    /// {@return why the association took no more messages, for a send that found it ended: closed by this side,
    /// shut down, or aborted}
    private String endedMessage() {
        var reason = closeReason;
        if (reason == null) {
            return state() == SctpTransportState.CLOSED
                    ? "the SCTP transport was closed"
                    : "the SCTP association was aborted";
        }
        return reason.equals("shut down") ? "the SCTP association was shut down" : "the SCTP association was aborted";
    }

    /// Blocks until a stream's buffered amount is at or below `bytes`, `timeoutNanos` elapse, or the association
    /// ends; woken by the association's acknowledgements, never by polling.
    ///
    /// @param streamId     the stream
    /// @param bytes        the buffered amount to wait for
    /// @param timeoutNanos the longest wait
    /// @return `false` only when the wait timed out
    /// @throws InterruptedException if the thread is interrupted while waiting
    boolean awaitBufferedAmount(int streamId, long bytes, long timeoutNanos) throws InterruptedException {
        return awaitBufferedAmount(streamId, bytes, timeoutNanos, NEVER_CANCELLED);
    }

    /// Blocks as [#awaitBufferedAmount(int, long, long)] does, or until `cancelled` holds once [#wakeAwaiters(int)]
    /// wakes the wait; `cancelled` runs under the association's lock, so it only reads volatile state.
    ///
    /// @param streamId     the stream
    /// @param bytes        the buffered amount to wait for
    /// @param timeoutNanos the longest wait
    /// @param cancelled    the condition that ends the wait early
    /// @return `false` when the wait timed out or was cancelled
    /// @throws InterruptedException if the thread is interrupted while waiting
    boolean awaitBufferedAmount(int streamId, long bytes, long timeoutNanos, BooleanSupplier cancelled)
            throws InterruptedException {
        var current = socket;
        if (current == null) {
            return true;
        }
        try {
            return current.selectStream(StreamId.of(streamId))
                    .awaitBufferedAmount((int) Math.min(Integer.MAX_VALUE, bytes), Duration.ofNanos(timeoutNanos),
                            cancelled);
        } catch (AssociationAbortedException exception) {
            return true;
        }
    }

    /// Wakes every wait of [#awaitBufferedAmount(int, long, long, BooleanSupplier)] on the association, so each
    /// checks its cancellation condition again.
    ///
    /// @param streamId the stream of the waits that may now be cancelled
    void wakeAwaiters(int streamId) {
        var current = socket;
        if (current != null && streamId >= 0) {
            current.selectStream(StreamId.of(streamId)).wakeAwaiters();
        }
    }

    /// Applies a channel's [DataChannel#streamBufferedAmountLowThreshold()] to its stream, the threshold at or below
    /// which the stream's buffered amount raises [DataChannelEvent.BufferedAmountLow] on it. Raising the threshold to or
    /// above the buffered amount raises nothing, as in the W3C API.
    ///
    /// Nothing changes unless the channel holds its stream: a closed channel's id may be another channel's by then.
    /// The stream is changed with [#lock] held, so the channel cannot give its id up meanwhile, and the value applied
    /// is the channel's threshold at that moment, so concurrent calls leave the latest one in place.
    ///
    /// @param channel the channel
    void applyBufferedAmountLowThreshold(DataChannel channel) {
        var change = new ThresholdChange(channel.currentId(), new ArrayList<>());
        lock.lock();
        try {
            var current = socket;
            var streamId = change.streamId();
            if (current == null || streamId < 0 || channels.get(streamId) != channel) {
                return;
            }
            var bytes = (int) Math.min(Integer.MAX_VALUE, channel.streamBufferedAmountLowThreshold());
            var stream = current.selectStream(StreamId.of(streamId));
            ScopedValue.where(THRESHOLD_CHANGE, change).run(() -> stream.setBufferedAmountLowThreshold(bytes));
        } finally {
            lock.unlock();
        }
        change.crossed().forEach(this::raiseBufferedAmountLow);
    }

    /// A threshold change in progress.
    ///
    /// @param streamId the stream whose threshold changes
    /// @param crossed  the other streams whose buffered amount crossed their threshold meanwhile, raised once
    ///                 [#lock] is released
    private record ThresholdChange(int streamId, List<Integer> crossed) {
    }

    /// {@return the factory of the threads the transport and its channels start}
    ThreadFactory threadFactory() {
        return config.threadFactory();
    }

    /// {@return the diagnostic context of the association, which its data channels share}
    LogContext logContext() {
        return logContext;
    }

    /// {@return the listener told of every channel's events}
    BiConsumer<? super DataChannel, ? super DataChannelEvent> channelEventListener() {
        return config.channelEventListener();
    }

    /// {@return a channel of this transport, with its bounds from the configuration}
    private DataChannel newChannel(String label, DataChannelInit init) {
        return new DataChannel(this, label, init, config.maxReceiveBufferedBytes(), config.maxBufferedAmount());
    }

    /// {@return the bytes queued for sending on a stream}
    ///
    /// @param streamId the stream
    long bufferedAmount(int streamId) {
        var current = socket;
        return current == null ? 0 : current.selectStream(StreamId.of(streamId)).bufferedAmount();
    }

    /// Resets a channel's outgoing stream once its queued messages left, and closes the channel once both directions
    /// are reset.
    ///
    /// A reset the peer started (`drainFirst` false) of a channel no send is under way on and nothing is queued on
    /// costs no thread: it joins the reset worker's next batch. Otherwise a thread of the configured factory waits for
    /// the channel's sends and data, then for the reset and, when this side started it, for the peer's answering
    /// reset.
    ///
    /// @param channel    the channel, [DataChannelState#CLOSING]
    /// @param drainFirst whether this side started the close, so that a refused closing thread fails it
    /// @throws IllegalStateException if the configured factory refuses the closing thread of a close this side
    ///                               started; the channel is then closed at once and its stream reset without waiting
    ///                               for its data to drain
    void resetOutgoing(DataChannel channel, boolean drainFirst) {
        if (drainFirst || !channel.sendsSettled() || bufferedAmount(channel.currentId()) > 0) {
            try {
                startThread(() -> closeOutgoing(channel));
                return;
            } catch (IllegalStateException refused) {
                if (drainFirst) {
                    abandonOutgoing(channel);
                    throw refused;
                }
                // The peer already reset its side, so the channel closes as soon as this side's reset is done
            }
        }
        try {
            submitReset(new OutgoingReset(channel.currentId(), success -> onOutgoingReset(channel, success)));
        } catch (IllegalStateException refused) {
            // The reset completed as failed, which closed the channel
            LOGGER.log(System.Logger.Level.WARNING, () -> "Could not reset the stream of data channel "
                    + channel.label() + ": " + refused.getMessage());
        }
    }

    /// Waits for a closing channel's sends and data to leave, resets its outgoing stream and waits for the peer's
    /// answering reset; runs on the channel's closing thread.
    private void closeOutgoing(DataChannel channel) {
        var streamId = channel.currentId();
        try {
            // A send that passed its state check before the close may still be queuing its message; a reset
            // prepared before it is queued would discard it, or one queued after would follow the reset
            channel.awaitNoSends();
            var current = socket;
            if (current != null) {
                current.selectStream(StreamId.of(streamId)).awaitBufferedAmount(0, ChronoUnit.FOREVER.getDuration());
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            onOutgoingReset(channel, false);
            return;
        } catch (AssociationAbortedException exception) {
            LOGGER.log(System.Logger.Level.DEBUG, () -> "Stream " + streamId + " did not drain", exception);
            onOutgoingReset(channel, false);
            return;
        }
        var outcome = new ResetOutcome();
        try {
            submitReset(new OutgoingReset(streamId, outcome));
        } catch (IllegalStateException refused) {
            // The reset completed as failed, so the channel closes below
            LOGGER.log(System.Logger.Level.WARNING, () -> "Could not reset stream " + streamId + ": "
                    + refused.getMessage());
        }
        if (channel.onLocalResetDone(outcome.await())) {
            forget(channel);
            return;
        }
        awaitRemoteReset(channel);
    }

    /// Records that a channel's outgoing stream was reset, or could not be, when no thread waits for the peer's
    /// answering reset: the peer's reset already arrived, or the channel closes on a failure.
    private void onOutgoingReset(DataChannel channel, boolean success) {
        if (channel.onLocalResetDone(success)) {
            forget(channel);
        }
    }

    /// Closes a channel at once whose closing thread was refused, and resets its stream without waiting for its data
    /// to drain; the stream id stays taken until the peer's answering reset arrives, which is not answered again, and
    /// for good when the reset cannot be made, since the peer still holds the channel open.
    private void abandonOutgoing(DataChannel channel) {
        var streamId = channel.currentId();
        var reset = false;
        lock.lock();
        try {
            if (streamId >= 0 && channels.get(streamId) == channel) {
                removeChannelLocked(streamId, channel);
                if (state == SctpTransportState.CONNECTED && resettingStreams.add(streamId)) {
                    refusedStreams.add(streamId);
                    reset = true;
                }
            }
        } finally {
            lock.unlock();
        }
        channel.terminate();
        if (reset) {
            resetStream(streamId, true);
        }
    }

    /// Queues the reset of an outgoing stream for the reset worker, starting the worker unless it runs.
    ///
    /// @throws IllegalStateException if the configured factory refuses the worker; every reset queued then completes
    ///                               as failed before this throws
    private void submitReset(OutgoingReset reset) {
        lock.lock();
        try {
            resetQueue.addLast(reset);
            if (resetWorkerRunning) {
                return;
            }
            resetWorkerRunning = true;
        } finally {
            lock.unlock();
        }
        try {
            startThread(this::runResets);
        } catch (IllegalStateException refused) {
            List<OutgoingReset> dropped;
            lock.lock();
            try {
                resetWorkerRunning = false;
                dropped = new ArrayList<>(resetQueue);
                resetQueue.clear();
            } finally {
                lock.unlock();
            }
            completeResets(dropped, null);
            throw refused;
        }
    }

    /// Resets the queued outgoing streams, every stream queued at a time in one call, until the queue is empty; runs
    /// on one thread of the configured factory at a time. The association sends the streams in as few RE-CONFIG
    /// requests as fit in a packet, one at a time, and sends a request the peer answers "In progress" again until the
    /// peer answers otherwise (RFC 6525), so a batch ends once the peer performs or denies each of its requests.
    private void runResets() {
        while (true) {
            List<OutgoingReset> batch;
            lock.lock();
            try {
                if (resetQueue.isEmpty()) {
                    resetWorkerRunning = false;
                    return;
                }
                batch = new ArrayList<>(resetQueue);
                resetQueue.clear();
            } finally {
                lock.unlock();
            }
            completeResets(batch, resetBatch(batch));
        }
    }

    /// {@return the stream ids of a batch whose reset failed, or `null` when every reset failed}
    private Set<Integer> resetBatch(List<OutgoingReset> batch) {
        var current = socket;
        if (current == null || state() != SctpTransportState.CONNECTED) {
            return null;
        }
        var streams = new ArrayList<StreamId>(batch.size());
        for (var reset : batch) {
            streams.add(StreamId.of(reset.streamId()));
        }
        try {
            var failed = current.resetStreams(streams);
            if (failed.isEmpty()) {
                return Set.of();
            }
            var failedIds = new HashSet<Integer>();
            for (var streamId : failed) {
                failedIds.add(streamId.value());
            }
            LOGGER.log(System.Logger.Level.DEBUG, "The peer failed the reset of streams {0}", failedIds);
            return failedIds;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return null;
        } catch (ResetStreamsException | AssociationAbortedException exception) {
            LOGGER.log(System.Logger.Level.DEBUG, () -> "Stream reset of " + streams.size() + " streams failed",
                    exception);
            return null;
        }
    }

    /// Tells each reset of a batch its outcome.
    ///
    /// @param failed the stream ids whose reset failed, or `null` when every one did
    private void completeResets(List<OutgoingReset> batch, Set<Integer> failed) {
        for (var reset : batch) {
            try {
                reset.done().complete(failed != null && !failed.contains(reset.streamId()));
            } catch (RuntimeException exception) {
                LOGGER.log(System.Logger.Level.WARNING, () -> "Completing the reset of stream " + reset.streamId()
                        + " failed", exception);
            }
        }
    }

    /// Starts a thread of the configured factory, or of its runtime's [ParleyThreadRole#SHORT_LIVED] role, that runs
    /// `task` with the association's diagnostic context.
    ///
    /// @throws IllegalStateException if the factory refuses to create the thread
    private void startThread(Runnable task) {
        ContextThreads.start(logContext,
                ParleyRuntime.roleThreads(config.threadFactory(), ParleyThreadRole.SHORT_LIVED), task);
    }

    /// A reset of one outgoing stream waiting for the reset worker.
    ///
    /// @param streamId the stream
    /// @param done     told whether the reset completed, on the worker's thread, or on the submitting thread when the
    ///                 worker is refused; it must not block
    private record OutgoingReset(int streamId, ResetCompletion done) {
    }

    /// What runs once an outgoing reset completed or failed.
    @FunctionalInterface
    private interface ResetCompletion {
        /// Takes the outcome of the reset.
        ///
        /// @param success whether the peer performed the reset
        void complete(boolean success);
    }

    /// The outcome of a reset a thread waits for.
    private static final class ResetOutcome implements ResetCompletion {
        private final CountDownLatch done = new CountDownLatch(1);
        private volatile boolean success;

        @Override
        public void complete(boolean success) {
            this.success = success;
            done.countDown();
        }

        /// {@return whether the reset completed, waiting for its outcome; `false` when the thread is interrupted}
        boolean await() {
            try {
                done.await();
                return success;
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    /// Waits for the peer to reset its side of a channel whose outgoing stream this side reset, at most
    /// [#remoteResetTimeout]; a peer that does not fails the channel, which closes but keeps its stream id until the
    /// peer's reset arrives or the transport closes.
    private void awaitRemoteReset(DataChannel channel) {
        var timeout = remoteResetTimeout;
        try {
            if (channel.awaitClosed(timeout)) {
                return;
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
        LOGGER.log(System.Logger.Level.DEBUG, () -> "The peer did not reset stream " + channel.currentId()
                + " of data channel " + channel.label() + " within " + timeout);
        channel.fail(new SctpTransportException("the peer did not close data channel " + channel.label()
                + " within " + timeout), OptionalInt.empty());
    }

    /// Shortens how long a closing channel waits for the peer's reset, for tests.
    ///
    /// @param timeout the wait, positive
    void setRemoteResetTimeout(Duration timeout) {
        this.remoteResetTimeout = Objects.requireNonNull(timeout, "timeout");
    }

    /// Holds the start, for tests, between the association's establishment and its installation, where the peer's
    /// packets already arrive but find no association in place.
    ///
    /// @param hook run on the starting thread at that point
    void setEstablishedHook(Runnable hook) {
        this.establishedHook = Objects.requireNonNull(hook, "hook");
    }

    /// {@return the packets of the current association the DTLS transport failed to send, which SCTP retransmits; `0`
    /// before it starts}
    long failedSends() {
        lock.lock();
        try {
            return adapter == null ? 0 : adapter.failedSends();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the stream resets the peer started, counted when the association reports them}
    long remoteResets() {
        lock.lock();
        try {
            return remoteResets;
        } finally {
            lock.unlock();
        }
    }

    /// Removes a channel from the transport once it is closed, freeing its stream id.
    ///
    /// @param channel the channel
    void forget(DataChannel channel) {
        Parked next = null;
        var streamId = -1;
        lock.lock();
        try {
            removePendingLocked(channel);
            streamId = channel.currentId();
            if (streamId >= 0 && channels.get(streamId) == channel) {
                removeChannelLocked(streamId, channel);
                next = parked.get(streamId);
                if (next != null && next.channel != channel) {
                    // It stays parked until openParked has delivered its messages, so those that arrive meanwhile
                    // queue behind them
                    channels.put(streamId, next.channel);
                    routes = null;
                } else {
                    next = null;
                }
            }
        } finally {
            lock.unlock();
        }
        if (next != null) {
            openParked(streamId, next);
        }
    }

    /// Opens a channel that waited in [#parked] for its stream, which it now holds: hands it the messages that
    /// arrived for it, acknowledges it and queues it for [#acceptDataChannel()], as [#handleOpen] does for a free
    /// stream, then closes it if the peer reset the stream meanwhile. Runs on the thread that forgot the stream's
    /// previous channel.
    private void openParked(int streamId, Parked next) {
        var channel = next.channel;
        var current = socket;
        if (current == null) {
            return;
        }
        current.selectStream(StreamId.of(streamId)).setPriority(channel.priority().wireValue());
        applyBufferedAmountLowThreshold(channel);
        channel.markOpen();
        while (true) {
            List<ReceivedMessage> queued;
            lock.lock();
            try {
                if (parked.get(streamId) != next) {
                    // The transport closed, and the channel with it
                    return;
                }
                if (next.messages.isEmpty()) {
                    parked.remove(streamId);
                    routes = null;
                    break;
                }
                queued = new ArrayList<>(next.messages);
                next.messages.clear();
                receiveBuffered.addAndGet(-next.bytes);
                next.bytes = 0;
            } finally {
                lock.unlock();
            }
            channel.deliver(queued);
        }
        // Nothing writes the entry once it left the map
        if (next.overflowed) {
            channel.failAndClose(new DataChannelReceiveOverflowException("data channel " + channel.label()
                    + " received more than it may hold unread while its stream's previous channel closed"));
        }
        acknowledge(current, channel);
        lock.lock();
        try {
            incoming.addLast(channel);
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        if (next.reset && channel.onRemoteReset()) {
            resetOutgoing(channel, false);
        }
    }

    /// Removes a channel closed before it opened, freeing its stream id. The peer opens its side of a negotiated
    /// channel by itself once the association is established, so a negotiated channel's outgoing stream is reset
    /// then (at once when the association already is), the stream reset that closes a channel; its id stays taken
    /// until the peer's answering reset arrives, which is not answered again.
    ///
    /// @param channel the channel, [DataChannelState#CLOSED]
    /// @spec https://www.rfc-editor.org/rfc/rfc8831.html#section-6.7 RFC 8831: WebRTC Data Channels, Closing a Data Channel
    void forgetUnopened(DataChannel channel) {
        var resetNow = -1;
        lock.lock();
        try {
            removePendingLocked(channel);
            var streamId = channel.currentId();
            if (streamId >= 0 && channels.get(streamId) == channel) {
                removeChannelLocked(streamId, channel);
            }
            if (!channel.negotiated() || streamId < 0 || state == SctpTransportState.CLOSED
                    || (state == SctpTransportState.CONNECTED && streamId >= streamLimit)
                    || !resettingStreams.add(streamId)) {
                return;
            }
            refusedStreams.add(streamId);
            if (state == SctpTransportState.CONNECTED) {
                resetNow = streamId;
            } else {
                deferredResets.add(streamId);
            }
        } finally {
            lock.unlock();
        }
        if (resetNow >= 0) {
            resetStream(resetNow);
        }
    }

    private SctpTransportException failStart(String message, Exception cause, DatagramChannelAdapter channel) {
        List<DataChannel> all;
        lock.lock();
        try {
            connecting = null;
            if (state == SctpTransportState.CLOSED) {
                message = "transport closed while connecting";
            } else {
                state = SctpTransportState.CLOSED;
                stateEvents.publish(SctpTransportState.CLOSED);
                stateEvents.end();
                Diagnostics.sctpAssociation(logContext, SctpTransportState.CLOSED, message + ": " + cause);
            }
            all = new ArrayList<>(pending);
            clearPendingLocked();
            deferredResets.clear();
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        all.forEach(DataChannel::terminate);
        if (channel != null) {
            channel.close();
        }
        return new SctpTransportException(message, cause);
    }

    private SctpSocket requireSocket() throws IOException {
        var current = socket;
        if (current == null) {
            throw new SctpTransportException("transport not connected");
        }
        return current;
    }

    private void openOnWire(DataChannel channel) throws IOException {
        var current = requireSocket();
        var streamId = channel.currentId();
        current.selectStream(StreamId.of(streamId)).setPriority(channel.priority().wireValue());
        applyBufferedAmountLowThreshold(channel);
        if (channel.negotiated()) {
            channel.markOpen();
            return;
        }
        if (!channel.beginOpen()) {
            return;
        }
        // The channel turns OPEN only once its DATA_CHANNEL_OPEN is queued, so no user message can take the first
        // place on the stream, which RFC 8832 gives the OPEN and libwebrtc enforces by dropping data on a stream it
        // has no channel for. A blocking send would wait for room in the association's send buffer, which other
        // channels may keep full for as long as the path stalls, inside the caller's createDataChannel, so a refused
        // OPEN joins the control queue and the channel stays CONNECTING until it is queued on the association.
        var open = DcepMessage.Open.of(channel.label(), channel.init());
        var encoded = open.encode();
        var length = encoded.remaining();
        boolean accepted;
        try {
            accepted = current.selectStream(StreamId.of(streamId))
                    .prepareSend(PayloadProtocolId.of(PayloadProtocol.DCEP))
                    .ordered(true)
                    .trySend(encoded);
        } catch (SctpException exception) {
            throw new SctpTransportException("SCTP refused a DCEP message on stream " + streamId, exception);
        }
        if (accepted) {
            channel.onControlQueued(length);
            completeOpen(channel);
            return;
        }
        queueControl(new QueuedControl(streamId, open, channel));
    }

    /// Opens a channel whose `DATA_CHANNEL_OPEN` is queued, resetting its stream when it was closed meanwhile.
    private void completeOpen(DataChannel channel) {
        if (channel.completeOpen()) {
            try {
                resetOutgoing(channel, true);
            } catch (IllegalStateException refused) {
                LOGGER.log(System.Logger.Level.WARNING, () -> "Data channel " + channel.label()
                        + " closed without draining: " + refused.getMessage());
            }
        }
    }

    /// Acknowledges a channel the peer opened, from the delivery and without blocking it: when the association's
    /// send buffer has no room, the `DATA_CHANNEL_ACK` joins the control queue, whose length [#handleOpen] bounds.
    ///
    /// @param channel the channel, which holds its stream
    private void acknowledge(SctpSocket current, DataChannel channel) {
        var streamId = channel.currentId();
        var ack = new DcepMessage.Ack();
        var encoded = ack.encode();
        var length = encoded.remaining();
        try {
            if (current.selectStream(StreamId.of(streamId))
                    .prepareSend(PayloadProtocolId.of(PayloadProtocol.DCEP))
                    .ordered(true)
                    .trySend(encoded)) {
                channel.onControlQueued(length);
                return;
            }
        } catch (SctpException exception) {
            LOGGER.log(System.Logger.Level.DEBUG, () -> "Could not acknowledge data channel " + channel.label(),
                    exception);
            return;
        }
        queueControl(new QueuedControl(streamId, ack, channel));
    }

    /// Queues a DCEP message the association's send buffer had no room for, starting the thread that sends the
    /// queue unless it runs.
    private void queueControl(QueuedControl control) {
        lock.lock();
        try {
            if (state == SctpTransportState.CLOSED) {
                return;
            }
            controlQueue.addLast(control);
            if (control.message() instanceof DcepMessage.Ack) {
                queuedAcknowledgements++;
            }
            if (controlSenderRunning) {
                return;
            }
            controlSenderRunning = true;
        } finally {
            lock.unlock();
        }
        try {
            startThread(this::sendControlQueue);
        } catch (RuntimeException exception) {
            lock.lock();
            try {
                controlSenderRunning = false;
            } finally {
                lock.unlock();
            }
            throw exception;
        }
    }

    /// Sends the control queue in order, each message waiting for room in the association's send buffer, until the
    /// queue is empty; runs on one thread of the configured factory at a time. A message for a channel that closed
    /// meanwhile, or whose stream another channel took, is dropped instead.
    private void sendControlQueue() {
        while (true) {
            QueuedControl next;
            SctpSocket current;
            lock.lock();
            try {
                next = controlQueue.pollFirst();
                if (next == null) {
                    controlSenderRunning = false;
                    return;
                }
                current = socket;
                if (current == null || channels.get(next.streamId()) != next.channel()
                        || next.channel().readyState() == DataChannelState.CLOSED) {
                    current = null;
                }
            } finally {
                lock.unlock();
            }
            var sent = false;
            if (current != null) {
                try {
                    sendControl(current, next.streamId(), next.message(), next.channel());
                    sent = true;
                } catch (IOException exception) {
                    LOGGER.log(System.Logger.Level.DEBUG, () -> "Could not send a DCEP message on stream "
                            + next.streamId(), exception);
                }
            }
            switch (next.message()) {
                case DcepMessage.Open _ -> {
                    if (sent) {
                        completeOpen(next.channel());
                    } else {
                        next.channel().terminate();
                        forget(next.channel());
                    }
                }
                case DcepMessage.Ack _ -> {
                    // Counted until sent, so the one being sent is among the acknowledgements that wait
                    lock.lock();
                    try {
                        queuedAcknowledgements = Math.max(0, queuedAcknowledgements - 1);
                    } finally {
                        lock.unlock();
                    }
                }
            }
        }
    }

    /// A DCEP message waiting in the control queue.
    ///
    /// @param streamId the stream it goes on
    /// @param message  the message: this side's `DATA_CHANNEL_OPEN`, or its `DATA_CHANNEL_ACK` of the peer's
    /// @param channel  the channel it belongs to, which must still hold the stream when the message is sent
    private record QueuedControl(int streamId, DcepMessage message, DataChannel channel) {
    }

    /// Sends a DCEP message from the control queue, blocking until the association's send buffer takes it, and tells
    /// its channel the message is queued.
    private void sendControl(SctpSocket current, int streamId, DcepMessage message, DataChannel channel)
            throws IOException {
        var encoded = message.encode();
        var length = encoded.remaining();
        try {
            current.selectStream(StreamId.of(streamId))
                    .prepareSend(PayloadProtocolId.of(PayloadProtocol.DCEP))
                    .ordered(true)
                    .send(encoded);
            channel.onControlQueued(length);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            var interrupted = new InterruptedIOException("interrupted while sending a DCEP message");
            interrupted.initCause(exception);
            throw interrupted;
        } catch (SctpException exception) {
            throw new SctpTransportException("SCTP refused a DCEP message on stream " + streamId, exception);
        }
    }

    /// {@return the next free stream id of this side's parity, or `-1` when none is left}
    ///
    /// The caller holds [#lock] and [#role] is set.
    private int allocateIdLocked() {
        var parity = role == DtlsRole.CLIENT ? 0 : 1;
        for (var id = freeIdFloor[parity]; id < streamLimit; id += 2) {
            if (!idTakenLocked(id)) {
                // Every id of the parity below this one is taken, and the caller takes this one
                freeIdFloor[parity] = id;
                return id;
            }
        }
        return -1;
    }

    /// Lowers the allocation floor of the parity of a stream id that was just freed, so the next allocation of that
    /// parity can take it; the caller holds [#lock].
    private void idFreedLocked(int id) {
        if (id >= 0 && id < freeIdFloor[id & 1]) {
            freeIdFloor[id & 1] = id;
        }
    }

    /// Removes a channel from [#pending], freeing the stream id it held there; the caller holds [#lock].
    private void removePendingLocked(DataChannel channel) {
        if (pending.remove(channel)) {
            var id = channel.currentId();
            if (id >= 0) {
                pendingIds.clear(id);
                idFreedLocked(id);
            }
        }
    }

    /// Empties [#pending], freeing every stream id its channels held; the caller holds [#lock].
    private void clearPendingLocked() {
        pending.clear();
        pendingIds.clear();
        freeIdFloor[0] = 0;
        freeIdFloor[1] = 1;
    }

    /// {@return whether a stream id belongs to a channel, a channel waiting for the transport to start, or a stream
    /// this side is resetting}; the caller holds [#lock]
    ///
    /// A channel that closed with both directions of its stream reset no longer holds its id, though the thread that
    /// closed it has yet to forget it: the channel reports [DataChannelState#CLOSED] first, and an application that
    /// reacts to that may create the next channel at once. The id stays with it while a channel the peer opened on
    /// the stream waits in [#parked] to take it, and a stream in [#refusedStreams] stays taken until the peer's
    /// answering reset arrives.
    private boolean idTakenLocked(int id) {
        var channel = channels.get(id);
        return (channel != null && !(channel.streamReleased() && !parked.containsKey(id)))
                || resettingStreams.contains(id) || refusedStreams.contains(id) || (id >= 0 && pendingIds.get(id));
    }

    /// Gives the in-band channels waiting for the transport to start new stream ids of the parity of [#role]; the
    /// caller holds [#lock].
    private void reassignPendingIdsLocked() {
        for (var waiting : pending) {
            if (!waiting.negotiated()) {
                var id = waiting.currentId();
                if (id >= 0) {
                    pendingIds.clear(id);
                    idFreedLocked(id);
                }
                waiting.assignId(-1);
            }
        }
        if (role == null) {
            return;
        }
        for (var waiting : pending) {
            if (!waiting.negotiated() && waiting.readyState() == DataChannelState.CONNECTING) {
                var id = allocateIdLocked();
                waiting.assignId(id);
                if (id >= 0) {
                    pendingIds.set(id);
                }
            }
        }
    }

    /// Takes the association's messages, on the thread that completed each, one at a time and in order, and hands
    /// each to its channel, applying each reset the peer started once every message received before it was handled;
    /// once the association ends, closes the transport, failing the channels first unless the association was shut
    /// down gracefully.
    private final class Delivery implements MessageHandler {
        /// The association whose messages this takes.
        private final SctpSocket current = socket;

        /// The clock of the association, which stamps each message as it completes.
        private final MonotonicClock clock = config.clock();

        @Override
        public void onMessage(Message message) {
            try {
                handleMessage(current, message, clock.nanos());
            } catch (RuntimeException exception) {
                LOGGER.log(System.Logger.Level.ERROR, "SCTP message delivery failed", exception);
                closeReason = "the message delivery failed: " + exception;
                failChannels(new SctpTransportException("the SCTP message delivery failed", exception),
                        OptionalInt.empty());
                // The graceful close waits for the peer's SHUTDOWN ACK, which this thread receives: it closes on a
                // thread of its own, or abruptly when the factory refuses one
                try {
                    startThread(SctpTransport.this::close);
                } catch (IllegalStateException refused) {
                    abort();
                }
            } finally {
                dispatchedMessages++;
                if (resetsPending) {
                    applyDueResets();
                }
            }
        }

        @Override
        public void onEnd(AssociationAbortedException exception) {
            LOGGER.log(System.Logger.Level.DEBUG, "SCTP association ended: {0}", exception.toString());
            if (exception.isShutdown()) {
                // A SHUTDOWN delivered everything either side sent: the channels close without failing
                closeReason = "shut down";
                close(null, false, true);
                return;
            }
            closeReason = "aborted: " + exception.getMessage();
            var causeCode = exception.causeCodes().isEmpty()
                    ? OptionalInt.empty()
                    : OptionalInt.of(exception.causeCodes().getFirst());
            failChannels(new SctpTransportException("the SCTP association was aborted"
                    + causeCode.stream().mapToObj(code -> " with cause " + code).findFirst().orElse(""), exception),
                    causeCode);
            close(null, false, true);
        }
    }

    /// Hands one message of the association to its channel, or to the DCEP handler, or keeps it for a stream without a
    /// channel yet.
    private void handleMessage(SctpSocket current, Message message, long arrivalNanos) {
        var streamId = message.streamId().value();
        var ppid = message.payloadProtocol().value();
        var payload = message.payload();
        if (ppid == PayloadProtocol.DCEP) {
            handleControl(current, streamId, payload);
            return;
        }
        if (datagramViews) {
            var view = datagramViewOf(streamId);
            if (view != null) {
                view.deliver(ppid, payload, arrivalNanos);
                return;
            }
        }
        var decoded = decode(ppid, payload, arrivalNanos);
        DataChannel channel;
        lock.lock();
        try {
            var waiting = parked.isEmpty() ? null : parked.get(streamId);
            // A message no pulled channel accepts is kept all the same for a stream whose channel is still to come,
            // which may take it through a datagram view
            if (waiting != null && !waiting.reset) {
                keepParkedLocked(waiting, decoded);
                return;
            }
            channel = channels.get(streamId);
            // A channel whose stream the peer reset receives nothing more: what follows is for the stream's next
            // channel
            if (channel == null || waiting != null || channel.remoteResetSeen()) {
                keepUnclaimedLocked(streamId, decoded);
                return;
            }
            if (decoded.foreign() && channel.datagramView() == null) {
                refusedMessages++;
                LOGGER.log(System.Logger.Level.DEBUG, "Refusing a message with PPID {0} on stream {1}", ppid,
                        streamId);
                return;
            }
        } finally {
            lock.unlock();
        }
        // Only a message joining a channel makes room: the kept ones stay within the budget or are dropped
        makeRoom(decoded.cost());
        channel.deliver(List.of(decoded));
    }

    /// {@return the datagram view of the channel that holds `streamId` and receives on it, or `null` when the stream has
    /// no such channel or its channel is pulled}: a message for a channel waiting for its stream, or for one the peer
    /// reset, takes the path of every other message. Runs on the delivery only.
    ///
    /// @param streamId the stream a message arrived on
    private DataChannelDatagramTransport datagramViewOf(int streamId) {
        var current = routes;
        if (current == null) {
            lock.lock();
            try {
                current = routes;
                if (current == null) {
                    current = routesLocked();
                    routes = current;
                }
            } finally {
                lock.unlock();
            }
        }
        var channel = current.channelOf(streamId);
        return channel == null || channel.remoteResetSeen() ? null : channel.datagramView();
    }

    /// {@return the routes of [#channels] and [#parked] as they are}; the caller holds [#lock]
    private ChannelRoutes routesLocked() {
        var count = 0;
        for (var streamId : channels.keySet()) {
            if (!parked.containsKey(streamId)) {
                count++;
            }
        }
        if (count == 0) {
            return ChannelRoutes.EMPTY;
        }
        var streams = new int[count];
        var index = 0;
        for (var streamId : channels.keySet()) {
            if (!parked.containsKey(streamId)) {
                streams[index++] = streamId;
            }
        }
        Arrays.sort(streams);
        var targets = new DataChannel[count];
        for (var at = 0; at < count; at++) {
            targets[at] = channels.get(streams[at]);
        }
        return new ChannelRoutes(streams, targets);
    }

    /// An immutable map from stream id to channel, searched without a lock.
    ///
    /// @param streams  the stream ids, sorted
    /// @param channels the channel of each stream id, at the same index
    private record ChannelRoutes(int[] streams, DataChannel[] channels) {
        /// The map without a stream.
        static final ChannelRoutes EMPTY = new ChannelRoutes(new int[0], new DataChannel[0]);

        /// {@return the channel of `streamId`, or `null` when the map has none}
        DataChannel channelOf(int streamId) {
            var index = Arrays.binarySearch(streams, streamId);
            return index < 0 ? null : channels[index];
        }
    }

    /// Records that a channel of the association switched to a datagram view, so the delivery looks for views from now
    /// on.
    void onDatagramView() {
        datagramViews = true;
    }

    /// Makes room in the receive budget for a message of `bytes` about to join a channel: while it would not fit,
    /// evicts the channel holding the most unread bytes. Runs on the delivery only, holding no lock.
    ///
    /// @param bytes the size of the message
    private void makeRoom(long bytes) {
        var budget = config.maxReceiveBufferedBytesTotal();
        while (receiveBuffered.get() + bytes > budget) {
            DataChannel largest = null;
            var most = 0L;
            for (var holder : holders) {
                var unread = holder.unreadBytes();
                if (unread > most) {
                    most = unread;
                    largest = holder;
                }
            }
            if (largest == null) {
                return;
            }
            if (largest.evict(budget)) {
                evictedChannels++;
            }
        }
    }

    /// Counts bytes a channel queued for the application against the receive budget; the caller holds the channel's
    /// lock.
    ///
    /// @param channel the channel, which now holds unread messages
    /// @param bytes   the bytes queued
    /// @param join    whether the channel is not among [#holders] yet
    void onReceiveBuffered(DataChannel channel, long bytes, boolean join) {
        if (join) {
            holders.add(channel);
        }
        receiveBuffered.addAndGet(bytes);
    }

    /// Releases bytes taken from a channel, or discarded with it, from the receive budget.
    ///
    /// @param bytes the bytes released
    void onReceiveTaken(long bytes) {
        receiveBuffered.addAndGet(-bytes);
    }

    /// Removes a closed channel that holds no unread message anymore from [#holders]; the caller holds the channel's
    /// lock.
    ///
    /// @param channel the channel
    void onReceiveReleased(DataChannel channel) {
        holders.remove(channel);
    }

    /// Keeps a message that arrived on a stream without a channel, within the bounds of the class documentation and
    /// the receive budget, which it never evicts a channel for; the caller holds [#lock].
    private void keepUnclaimedLocked(int streamId, ReceivedMessage message) {
        if (state != SctpTransportState.CONNECTED || streamId > DataChannelInit.MAX_ID) {
            unclaimedDropped++;
            return;
        }
        var queue = unclaimed.get(streamId);
        if (queue == null) {
            if (unclaimed.size() >= MAX_UNCLAIMED_STREAMS) {
                unclaimedDropped++;
                return;
            }
            queue = new Unclaimed();
            unclaimed.put(streamId, queue);
        }
        if (queue.messages.size() >= MAX_UNCLAIMED_MESSAGES || queue.bytes + message.cost() > MAX_UNCLAIMED_BYTES
                || receiveBuffered.get() + message.cost() > config.maxReceiveBufferedBytesTotal()) {
            unclaimedDropped++;
            return;
        }
        queue.messages.add(message);
        queue.bytes += message.cost();
        receiveBuffered.addAndGet(message.cost());
    }

    /// Keeps a message for a channel waiting in [#parked], within what the channel may hold unread once open and the
    /// receive budget; the first message that does not fit and those after it are dropped and counted in
    /// [#unclaimedMessagesDropped()], and the channel fails once it opens, as one that overflows does. The caller
    /// holds [#lock].
    private void keepParkedLocked(Parked waiting, ReceivedMessage message) {
        var cost = message.cost();
        if (waiting.overflowed || waiting.bytes + cost > config.maxReceiveBufferedBytes()
                || receiveBuffered.get() + cost > config.maxReceiveBufferedBytesTotal()) {
            waiting.overflowed = true;
            unclaimedDropped++;
            return;
        }
        waiting.messages.add(message);
        waiting.bytes += cost;
        receiveBuffered.addAndGet(cost);
    }

    /// Fails every channel with a cause and the SCTP cause code it came with, as when the association is aborted;
    /// [#close()] follows.
    private void failChannels(IOException cause, OptionalInt causeCode) {
        List<DataChannel> all;
        lock.lock();
        try {
            all = new ArrayList<>(channels.values());
        } finally {
            lock.unlock();
        }
        for (var channel : all) {
            channel.fail(cause, causeCode);
        }
    }

    /// The messages kept for a stream that has no channel yet.
    private static final class Unclaimed {
        /// The messages, in arrival order.
        private final List<ReceivedMessage> messages = new ArrayList<>();

        /// What they count toward the receive budget, the sum of their [ReceivedMessage#cost()].
        private long bytes;
    }

    /// A channel the peer opened on a stream whose previous channel is still closing; guarded by [#lock].
    private static final class Parked {
        /// The channel, [DataChannelState#CONNECTING] until it takes the stream.
        private final DataChannel channel;

        /// The messages that arrived for the channel, in arrival order.
        private final List<ReceivedMessage> messages = new ArrayList<>();

        /// What [#messages] count toward the receive budget, the sum of their [ReceivedMessage#cost()].
        private long bytes;

        /// Whether a message was dropped for want of room, so the channel fails once it opens.
        private boolean overflowed;

        /// Whether the peer reset the stream again, closing the channel before it took the stream.
        private boolean reset;

        /// Parks a channel.
        private Parked(DataChannel channel) {
            this.channel = channel;
        }
    }

    /// Handles a DCEP message. A `DATA_CHANNEL_OPEN` that cannot be parsed is refused as RFC 8832 section 6 requires;
    /// a message of any other type that cannot be parsed is dropped, since no stream reset answers it.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8832.html#section-6 RFC 8832: WebRTC Data Channel Establishment Protocol, Procedures
    private void handleControl(SctpSocket current, int streamId, ByteBuffer payload) {
        var parsed = DcepMessage.parse(payload);
        if (parsed.isEmpty()) {
            if (payload.hasRemaining() && (payload.get(payload.position()) & 0xFF) == DcepMessage.OPEN_TYPE) {
                LOGGER.log(System.Logger.Level.DEBUG, "Refusing a malformed DATA_CHANNEL_OPEN on stream {0}",
                        streamId);
                refuseOpen(streamId);
            } else {
                LOGGER.log(System.Logger.Level.DEBUG, "Dropping a malformed DCEP message on stream {0}", streamId);
            }
            return;
        }
        switch (parsed.get()) {
            case DcepMessage.Ack _ -> {
                DataChannel channel;
                lock.lock();
                try {
                    channel = channels.get(streamId);
                } finally {
                    lock.unlock();
                }
                if (channel != null) {
                    channel.onAcknowledged();
                }
            }
            case DcepMessage.Open open -> handleOpen(current, streamId, open);
        }
    }

    /// Creates the channel a peer's `DATA_CHANNEL_OPEN` announces, hands it the messages that arrived for its stream
    /// first, acknowledges it and queues it for [#acceptDataChannel()].
    ///
    /// An OPEN RFC 8832 section 6 does not allow is refused without an acknowledgement, by resetting its stream, which
    /// tells the peer its channel failed: one on a stream whose id has this side's parity, one beyond
    /// [#MAX_PENDING_INCOMING_CHANNELS] or [#MAX_PENDING_ACKNOWLEDGEMENTS], and one whose label and protocol would
    /// pass [#MAX_PEER_CHANNEL_METADATA]. One on a stream a channel already uses
    /// closes that channel, as the reset does, unless the peer reset the stream before: that channel is only
    /// finishing its close, the stream is free again for the peer, which need not wait for this side to notice, and
    /// the new channel waits in [#parked] to take the stream from it.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8832.html#section-6 RFC 8832: WebRTC Data Channel Establishment Protocol, Procedures
    private void handleOpen(SctpSocket current, int streamId, DcepMessage.Open open) {
        if (streamId > DataChannelInit.MAX_ID) {
            return;
        }
        var init = open.toInit();
        var channel = newChannel(open.label(), init);
        var metadata = open.label().length() + open.protocol().length();
        List<ReceivedMessage> early;
        DataChannel conflicting;
        lock.lock();
        try {
            if (state != SctpTransportState.CONNECTED) {
                LOGGER.log(System.Logger.Level.DEBUG, "Ignoring DATA_CHANNEL_OPEN for stream {0}: the association is"
                        + " {1}", streamId, state);
                return;
            }
            conflicting = channels.get(streamId);
            var waits = conflicting != null && conflicting.remoteResetSeen() && !parked.containsKey(streamId);
            if (conflicting != null && !waits) {
                LOGGER.log(System.Logger.Level.DEBUG, "Refusing DATA_CHANNEL_OPEN for stream {0}, which data channel"
                        + " {1} uses", streamId, conflicting.label());
                refusedChannels++;
                early = List.of();
            } else if (hasLocalParity(streamId)) {
                LOGGER.log(System.Logger.Level.DEBUG, "Refusing DATA_CHANNEL_OPEN for stream {0}, whose parity is"
                        + " this side's", streamId);
                refuseStreamLocked(streamId);
                return;
            } else if (incoming.size() >= MAX_PENDING_INCOMING_CHANNELS
                    || queuedAcknowledgements >= MAX_PENDING_ACKNOWLEDGEMENTS) {
                LOGGER.log(System.Logger.Level.DEBUG, "Refusing DATA_CHANNEL_OPEN for stream {0}: {1} channels wait"
                        + " to be accepted and {2} acknowledgements to be sent", streamId, incoming.size(),
                        queuedAcknowledgements);
                refuseStreamLocked(streamId);
                return;
            } else if (peerChannelMetadataTotal + metadata > MAX_PEER_CHANNEL_METADATA) {
                LOGGER.log(System.Logger.Level.DEBUG, "Refusing DATA_CHANNEL_OPEN for stream {0}: its {1} characters"
                        + " of label and protocol would take the open channels the peer opened past {2}", streamId,
                        metadata, MAX_PEER_CHANNEL_METADATA);
                refuseStreamLocked(streamId);
                return;
            } else {
                channel.assignId(streamId);
                peerChannelMetadata.put(channel, metadata);
                peerChannelMetadataTotal += metadata;
                var queued = takeUnclaimedLocked(streamId);
                early = queued == null ? List.of() : queued.messages;
                if (waits) {
                    var waiting = new Parked(channel);
                    parked.put(streamId, waiting);
                    routes = null;
                    for (var message : early) {
                        keepParkedLocked(waiting, message);
                    }
                    return;
                }
                channels.put(streamId, channel);
                routes = null;
            }
        } finally {
            lock.unlock();
        }
        if (conflicting != null) {
            closeConflicting(conflicting, streamId);
            return;
        }
        current.selectStream(StreamId.of(streamId)).setPriority(init.priority().wireValue());
        // The stream may have carried an earlier channel, whose threshold it still holds
        applyBufferedAmountLowThreshold(channel);
        channel.markOpen();
        if (!early.isEmpty()) {
            channel.deliver(early);
        }
        acknowledge(current, channel);
        lock.lock();
        try {
            incoming.addLast(channel);
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /// Refuses a peer's `DATA_CHANNEL_OPEN` that cannot be parsed: its stream is reset, and a channel on it closes.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8832.html#section-6 RFC 8832: WebRTC Data Channel Establishment Protocol, Procedures
    private void refuseOpen(int streamId) {
        if (streamId > DataChannelInit.MAX_ID) {
            return;
        }
        DataChannel conflicting;
        lock.lock();
        try {
            if (state != SctpTransportState.CONNECTED) {
                return;
            }
            conflicting = channels.get(streamId);
            if (conflicting == null) {
                refuseStreamLocked(streamId);
                return;
            }
            refusedChannels++;
        } finally {
            lock.unlock();
        }
        closeConflicting(conflicting, streamId);
    }

    /// Removes the channel of a stream from [#channels], releasing what its label and protocol counted toward
    /// [#MAX_PEER_CHANNEL_METADATA] if the peer opened it; the caller holds [#lock].
    private void removeChannelLocked(int streamId, DataChannel channel) {
        channels.remove(streamId);
        routes = null;
        idFreedLocked(streamId);
        var metadata = peerChannelMetadata.remove(channel);
        if (metadata != null) {
            peerChannelMetadataTotal -= metadata;
        }
    }

    /// Refuses a `DATA_CHANNEL_OPEN` for a stream without a channel by resetting the stream, dropping the messages
    /// kept for it; beyond [#MAX_UNANSWERED_REFUSALS] streams waiting for the peer's answering reset, the OPEN is
    /// dropped without one. Counts the refusal; the caller holds [#lock].
    private void refuseStreamLocked(int streamId) {
        refusedChannels++;
        resetRefusedLocked(streamId);
    }

    /// Resets the stream of a refused `DATA_CHANNEL_OPEN`, as [#refuseStreamLocked(int)] does, without counting the
    /// refusal; the caller holds [#lock].
    private void resetRefusedLocked(int streamId) {
        dropUnclaimedLocked(streamId);
        if (refusedStreams.size() >= MAX_UNANSWERED_REFUSALS) {
            LOGGER.log(System.Logger.Level.DEBUG, "Dropping DATA_CHANNEL_OPEN for stream {0}: {1} refused"
                    + " streams wait for the peer's reset", streamId, refusedStreams.size());
            return;
        }
        if (resettingStreams.add(streamId)) {
            refusedStreams.add(streamId);
            resetStream(streamId);
        }
    }

    /// Closes the channel on a stream the peer sent a `DATA_CHANNEL_OPEN` for, failing it first, since the stream
    /// reset that refuses the OPEN closes the stream for both; a channel that closes without resetting its stream,
    /// because it had not opened yet, has the stream reset as a refused one.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8832.html#section-6 RFC 8832: WebRTC Data Channel Establishment Protocol, Procedures
    private void closeConflicting(DataChannel channel, int streamId) {
        channel.failAndClose(new SctpTransportException("the peer sent a DATA_CHANNEL_OPEN for stream " + streamId
                + ", which data channel " + channel.label() + " uses"));
        lock.lock();
        try {
            if (state == SctpTransportState.CONNECTED && !channels.containsKey(streamId)
                    && !resettingStreams.contains(streamId)) {
                resetRefusedLocked(streamId);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Drops the messages kept for a stream without a channel, counting them as dropped; the caller holds [#lock].
    private void dropUnclaimedLocked(int streamId) {
        var queued = takeUnclaimedLocked(streamId);
        if (queued != null) {
            unclaimedDropped += queued.messages.size();
        }
    }

    /// {@return the messages kept for a stream without a channel, released from the receive budget, or `null` when
    /// none were kept}; the caller holds [#lock] and hands them to a channel or drops them
    private Unclaimed takeUnclaimedLocked(int streamId) {
        var queued = unclaimed.remove(streamId);
        if (queued != null) {
            receiveBuffered.addAndGet(-queued.bytes);
        }
        return queued;
    }

    /// Resets this side's outgoing direction of a stream that has no channel, through the reset worker, and frees its
    /// id once done, unless it waits in [#refusedStreams] for the peer's answering reset; the caller added it to
    /// [#resettingStreams]. A refused worker ends the reset at once, as a failed reset does, freeing the id unless the
    /// stream waits in [#refusedStreams].
    private void resetStream(int streamId) {
        resetStream(streamId, false);
    }

    /// Resets this side's outgoing direction of a stream that has no channel, as [#resetStream(int)] does.
    ///
    /// @param keepIfFailed whether a reset that fails keeps the id taken, for a stream the peer still uses
    private void resetStream(int streamId, boolean keepIfFailed) {
        try {
            submitReset(new OutgoingReset(streamId, success -> {
                if (!success && keepIfFailed) {
                    return;
                }
                lock.lock();
                try {
                    resettingStreams.remove(streamId);
                    idFreedLocked(streamId);
                } finally {
                    lock.unlock();
                }
            }));
        } catch (IllegalStateException refused) {
            LOGGER.log(System.Logger.Level.WARNING, () -> "Could not reset stream " + streamId + ": "
                    + refused.getMessage());
        }
    }

    /// {@return whether a stream id has the parity this side gives its in-band channels: even for the DTLS client,
    /// odd for the server; the caller holds [#lock]}
    ///
    /// RFC 8832 section 6 gives each side half of the ids, so an `DATA_CHANNEL_OPEN` from the peer on one of this
    /// side's ids is a protocol violation, and accepting it would let the peer take ids this side is about to use.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8832.html RFC 8832: WebRTC Data Channel Establishment Protocol
    private boolean hasLocalParity(int streamId) {
        return role != null && (streamId % 2 == 0) == (role == DtlsRole.CLIENT);
    }

    /// Tells a stream's channel that its buffered amount fell to its threshold, unless the fall was this thread raising
    /// the threshold, and later when this thread changes another stream's threshold.
    private void onBufferedAmountLow(SctpStream stream) {
        var streamId = stream.id().value();
        if (THRESHOLD_CHANGE.isBound()) {
            var change = THRESHOLD_CHANGE.get();
            if (change.streamId() != streamId) {
                change.crossed().add(streamId);
            }
            return;
        }
        raiseBufferedAmountLow(streamId);
    }

    /// Tells a stream's channel that its buffered amount fell to its threshold.
    private void raiseBufferedAmountLow(int streamId) {
        DataChannel channel;
        lock.lock();
        try {
            channel = channels.get(streamId);
        } finally {
            lock.unlock();
        }
        if (channel != null) {
            channel.onBufferedAmountLow();
        }
    }

    /// Counts a non-fatal error of the association.
    private void onAssociationError(SocketEvent.Error error) {
        LOGGER.log(System.Logger.Level.DEBUG, "SCTP association error ({0}): {1}", error.kind(), error.message());
        Diagnostics.sctpAssociationError(logContext, error.kind(), error.message());
        lock.lock();
        try {
            associationErrors++;
        } finally {
            lock.unlock();
        }
    }

    /// Takes a reset the peer started on some of its outgoing streams (all of them when `streams` is empty), on the
    /// association's thread, and applies it once the delivery has handled every message received before it.
    ///
    /// The association reports the reset once it received every message the peer sent on those streams before
    /// resetting them, so all of them are already counted in its received messages, possibly still queued for the
    /// delivery; applying the reset only after the delivery took that many messages keeps it in order with them,
    /// including the `DATA_CHANNEL_OPEN` of a channel the peer closes right after opening it.
    private void onIncomingStreamsReset(List<SctpStream> streams) {
        var ids = streams.stream().map(stream -> stream.id().value()).toList();
        while (true) {
            var current = socket;
            var position = current == null ? -1 : current.metrics().map(Metrics::receivedMessages).orElse(0L);
            lock.lock();
            try {
                if (state == SctpTransportState.CLOSED) {
                    return;
                }
                if (position < 0 && socket != null) {
                    // The association came in place meanwhile, after the resets waiting for it got their position
                    continue;
                }
                remoteResets++;
                pendingResets.addLast(new PendingReset(position, ids));
                resetsPending = true;
                break;
            } finally {
                lock.unlock();
            }
        }
        applyDueResets();
    }

    /// Gives the resets that arrived before the association was in place a position, now that it is: every message
    /// the association counted so far; the caller holds [#lock].
    private void resolvePendingResetPositionsLocked(SctpSocket connected) {
        if (pendingResets.isEmpty()) {
            return;
        }
        var position = connected.metrics().map(Metrics::receivedMessages).orElse(0L);
        var resolved = new ArrayDeque<PendingReset>();
        for (var reset : pendingResets) {
            resolved.addLast(reset.position() < 0 ? new PendingReset(position, reset.streams()) : reset);
        }
        pendingResets.clear();
        pendingResets.addAll(resolved);
    }

    /// Applies, in arrival order, the resets the peer started whose preceding messages the delivery has all
    /// handled. Called by both the delivery and the association's thread; each reset is applied once.
    private void applyDueResets() {
        List<PendingReset> due = new ArrayList<>();
        lock.lock();
        try {
            var handled = dispatchedMessages;
            while (!pendingResets.isEmpty()) {
                var next = pendingResets.peekFirst();
                if (next.position() < 0 || next.position() > handled) {
                    break;
                }
                due.add(pendingResets.pollFirst());
            }
            resetsPending = !pendingResets.isEmpty();
        } finally {
            lock.unlock();
        }
        for (var reset : due) {
            applyReset(reset.streams());
        }
    }

    /// Closes the channels of streams the peer reset (every channel when `streamIds` is empty), resetting this side's
    /// direction of each as RFC 8831 section 6.7 requires; a stream without a channel is reset too, and the messages
    /// kept for it are dropped, unless the peer's reset answers one this side started by refusing the stream. So is a
    /// stream whose closing channel already saw the peer's reset: the new one closes the peer's later channel on it,
    /// and its answer follows the closing channel's reset.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
    private void applyReset(List<Integer> streamIds) {
        List<DataChannel> affected = new ArrayList<>();
        List<Integer> orphans = new ArrayList<>();
        lock.lock();
        try {
            if (state != SctpTransportState.CONNECTED) {
                return;
            }
            if (streamIds.isEmpty()) {
                affected.addAll(channels.values());
            } else {
                for (var streamId : streamIds) {
                    var waiting = parked.get(streamId);
                    if (waiting != null && !waiting.reset) {
                        // The reset closes the channel waiting for the stream, once it has it
                        waiting.reset = true;
                        continue;
                    }
                    var channel = channels.get(streamId);
                    if (channel != null && !channel.remoteResetSeen()) {
                        affected.add(channel);
                    } else if (channel != null) {
                        // A stream reset twice was refused to the channel the peer opened on it in between: the
                        // second reset answers this side's, and is not the closing channel's
                        if (refusedStreams.remove(streamId)) {
                            idFreedLocked(streamId);
                            continue;
                        }
                        // Otherwise the peer closed a later channel on the stream while the closing one waits for
                        // this side's reset to complete: it is answered like a stream without a channel, by a reset
                        // the worker sends after the one in flight, and the messages kept for that channel dropped
                        dropUnclaimedLocked(streamId);
                        if (resettingStreams.add(streamId)) {
                            orphans.add(streamId);
                        }
                    } else if (streamId <= DataChannelInit.MAX_ID) {
                        dropUnclaimedLocked(streamId);
                        if (refusedStreams.remove(streamId)) {
                            idFreedLocked(streamId);
                        } else if (resettingStreams.add(streamId)) {
                            orphans.add(streamId);
                        }
                    }
                }
            }
        } finally {
            lock.unlock();
        }
        for (var channel : affected) {
            if (channel.onRemoteReset()) {
                resetOutgoing(channel, false);
            } else if (channel.readyState() == DataChannelState.CLOSED) {
                forget(channel);
            }
        }
        orphans.forEach(this::resetStream);
    }

    /// A reset the peer started, waiting for the delivery.
    ///
    /// @param position the received messages that preceded it, as the association counted them; `-1` while the
    ///                 association is not in place yet
    /// @param streams  the streams reset, every stream when empty
    private record PendingReset(long position, List<Integer> streams) {
    }

    /// {@return the message a payload carries, with its size on the wire}; called by the delivery only, since a text
    /// message is decoded through [#textScratch]. A binary message keeps the payload itself and a text message copies
    /// it once, into its string.
    ///
    /// A payload protocol identifier no data channel accepts gives a [foreign][ReceivedMessage#foreign()] message
    /// holding the payload as binary, which only a datagram view of that identifier takes; a pulled channel refuses
    /// it. Among them are the deprecated partial identifiers 52 and 54: each such message is a fragment of a larger
    /// one, which a pulled channel would deliver as a whole message of its own.
    ///
    /// @param ppid         the payload protocol identifier, any but `50`
    /// @param payload      the payload, a read-only buffer the association hands over and never writes to again
    /// @param arrivalNanos when the association completed the message, on its clock
    /// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
    ReceivedMessage decode(long ppid, ByteBuffer payload, long arrivalNanos) {
        var size = payload.remaining();
        if (ppid == PayloadProtocol.STRING) {
            // A read-only buffer gives no access to its array, so the bytes go through a buffer kept for the next
            // message and only the string's own copy is allocated
            var bytes = size <= MAX_TEXT_SCRATCH ? textScratch(size) : new byte[size];
            payload.get(payload.position(), bytes, 0, size);
            return new ReceivedMessage(new DataChannelMessage.Text(new String(bytes, 0, size, StandardCharsets.UTF_8)),
                    size, ppid, arrivalNanos);
        }
        if (ppid == PayloadProtocol.STRING_EMPTY) {
            return new ReceivedMessage(new DataChannelMessage.Text(""), 0, ppid, arrivalNanos);
        }
        if (ppid == PayloadProtocol.BINARY_EMPTY) {
            return new ReceivedMessage(new DataChannelMessage.Binary(ByteBuffer.allocate(0)), 0, ppid, arrivalNanos);
        }
        // The association hands the payload over, so the message keeps it rather than a copy
        return new ReceivedMessage(DataChannelMessage.Binary.adopt(payload), size, ppid, arrivalNanos);
    }

    /// {@return the bytes the delivery's reused text buffer holds, at most [#MAX_TEXT_SCRATCH]}
    int retainedTextScratch() {
        return textScratch.length;
    }

    /// {@return [#textScratch], grown to hold at least `size` bytes, at most [#MAX_TEXT_SCRATCH]}
    private byte[] textScratch(int size) {
        if (textScratch.length < size) {
            textScratch = new byte[Math.max(size, Math.min(MAX_TEXT_SCRATCH, textScratch.length * 2))];
        }
        return textScratch;
    }
}
