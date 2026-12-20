package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.bytes.UsvString;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.Diagnostics;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;
import com.github.auties00.parley.media.Priority;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.timeout.Timeouts;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/// A WebRTC data channel: a bidirectional, message-oriented channel carried on one SCTP stream of an
/// [SctpTransport], as the W3C `RTCDataChannel`.
///
/// On a peer connection, a channel is created with
/// [com.github.auties00.parley.peer.PeerConnection#createDataChannel(String, DataChannelInit)], and each channel the
/// peer opens arrives as a [com.github.auties00.parley.peer.PeerConnectionEvent.RemoteDataChannel] event. A standalone
/// [SctpTransport], run over a DTLS transport of the application's own, creates channels with
/// [SctpTransport#createDataChannel(String, DataChannelInit)] and accepts the peer's with
/// [SctpTransport#acceptDataChannel()]. Messages are text or binary and keep their boundaries; whether they arrive in
/// order and whether lost ones are retransmitted indefinitely follows the channel's [DataChannelInit].
///
/// # Sending
///
/// [#send(DataChannelMessage)] never blocks, as the W3C `send()`: the message joins the channel's send buffer, whose
/// size is [#bufferedAmount()], or the call fails with [DataChannelBufferFullException] when it would take the buffer
/// past [SctpConfig#maxBufferedAmount()] or the association's buffer is full. A producer that would rather wait uses
/// [#send(DataChannelMessage,Duration)], or paces itself with [#awaitBufferedAmountLow(Duration)]. Both wait on this
/// side's send buffer only, which empties as the peer's SCTP stack acknowledges the data, not as the peer's
/// application reads it: an accepted message is delivered to the peer's channel, where a reader slower than the sender
/// loses it once the unread messages reach the peer's bound (see Receiving), on a reliable channel too. A producer
/// that sends faster than the peer may read (a file transfer) bounds what it has sent and the peer has not confirmed
/// with messages of its own protocol, an acknowledgement or a window, or the peer raises its bound.
///
/// # Receiving
///
/// Received messages wait in the channel until [#receive()] takes them, up to [SctpConfig#maxReceiveBufferedBytes()].
/// A message that would pass that bound is dropped and the channel fails with a
/// [DataChannelReceiveOverflowException] and closes, as a browser does for a channel nothing listens to, so a channel
/// the application does not read never holds up the other channels of the association: nothing slows the sender down
/// before the bound, since the association's receive window is shared by every channel. The messages every channel
/// of the association holds also count toward [SctpConfig#maxReceiveBufferedBytesTotal()], unread messages of a closed channel included until they
/// are taken: a message that would pass that budget evicts the channel holding the most unread bytes, whose unread
/// messages are discarded and which fails and closes the same way (see [SctpTransport]). A reader learns of either
/// from [#receive()] itself: once it took the messages received before the loss, the channel throws a
/// [DataChannelReceiveOverflowException] instead of the [ClosedChannelException] of a clean end, and
/// [DataChannelStatistics#messagesDropped()] counts what was lost.
///
/// # Datagram view
///
/// [#asDatagramTransport(long)] turns the channel from pulled to pushed: from then on its messages go to the receiver of
/// the returned [DataChannelDatagramTransport] as they arrive, on the association's delivery thread, and
/// [#receive()] no longer applies. A channel is one or the other, and the switch is for the rest of its life.
///
/// # Lifecycle
///
/// A channel created before its transport connects is [DataChannelState#CONNECTING]; it opens, and receives its
/// stream id, when the transport connects (or as soon as the DTLS role is known). A channel opened in band becomes
/// [DataChannelState#OPEN] only once its `DATA_CHANNEL_OPEN` is queued on the association, so it is the first message
/// of the stream, as RFC 8832 requires: while the association's send buffer is full, the channel stays
/// [DataChannelState#CONNECTING] until there is room for it. [#close()] resets the channel's
/// outgoing stream once everything already sent has left, and the channel is [DataChannelState#CLOSED] once the peer
/// has reset its outgoing stream too, or fails and closes when the peer does not within
/// [SctpTransport#REMOTE_RESET_TIMEOUT]; a reset started by the peer closes the channel the same way. Messages received before the channel closed can
/// still be taken with [#receive()]. Every transition is also a [DataChannelEvent].
///
/// # Threading
///
/// All methods are safe to call from any thread. [#receive()], [#receive(Duration)], [#awaitOpen()],
/// [#awaitOpen(Duration)], [#awaitClosed(Duration)], [#awaitBufferedAmountLow()],
/// [#awaitBufferedAmountLow(Duration)] and [#send(DataChannelMessage,Duration)] block the caller; nothing else does.
///
/// @spec https://www.w3.org/TR/webrtc/#rtcdatachannel WebRTC: Real-Time Communication in Browsers, RTCDataChannel
/// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
/// @spec https://www.rfc-editor.org/rfc/rfc8832.html RFC 8832: WebRTC Data Channel Establishment Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc6525.html RFC 6525: Stream Control Transmission Protocol (SCTP) Stream Reconfiguration
public final class DataChannel implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(DataChannel.class);

    private final SctpTransport transport;
    private final String label;
    private final DataChannelInit init;
    private final ReentrantLock lock;
    private final Condition changed;
    private final ArrayDeque<ReceivedMessage> inbox;
    private final long maxInboxBytes;
    private final long maxBufferedAmount;

    /// The source of this channel's [#events()]; published to with [#lock] held, which keeps events in order.
    private final EventSource<DataChannelEvent> events = new EventSource<>();

    /// [#sendsStopped()] as the condition that cancels a timed send's waits, bound once so a send allocates none.
    private final BooleanSupplier sendsStopped = this::sendsStopped;

    private int id;
    /// Written under [#lock]; volatile because [#sendsStopped()] reads it without it.
    private volatile DataChannelState state;
    private boolean acknowledged;

    /// Whether this side's `DATA_CHANNEL_OPEN` is being queued: the channel stays [DataChannelState#CONNECTING] until
    /// it is, so no user message can take its place as the first message of the stream, and a close in the meantime
    /// is carried out by the opener once the OPEN is queued.
    private boolean openQueuing;

    /// Whether [#close()] ran while the OPEN was queuing, so the opener resets the stream once it is queued.
    private boolean resetAfterOpen;
    private long inboxBytes;
    private long bufferedAmountLowThreshold;
    private boolean localResetStarted;

    /// Whether this side's reset of the stream completed or failed; written under [#lock], volatile because
    /// [#streamReleased()] reads it without it.
    private volatile boolean localResetDone;

    /// Whether the peer reset the stream; written under [#lock], volatile because the association reads it without
    /// it for every message it delivers.
    private volatile boolean remoteResetSeen;

    /// Whether the [#bufferedAmount()] rose above the [#bufferedAmountLowThreshold()] since the last
    /// [DataChannelEvent.BufferedAmountLow] or threshold change, so the next fall of the stream to its threshold is
    /// one the W3C API reports. A fall that drained only bytes the W3C `bufferedAmount` leaves out, a DCEP message or
    /// the placeholder of an empty message, is not.
    private boolean aboveThreshold;

    /// Whether [#aboveThreshold] stands only for sends the association has not taken yet, which recorded the rise
    /// before their messages joined the stream: a send that gives up then takes the rise back, since the
    /// [#bufferedAmount()] never rose.
    private boolean riseOnlySending;

    /// Whether received messages are dropped from now on, since the channel overflowed or was evicted.
    private boolean discardIncoming;

    /// Whether the association counts this channel among the ones its receive budget may evict: set when it first
    /// queues a received message, cleared once it is closed and drained.
    private boolean receiveHolder;

    /// The overflow or eviction that discarded received messages, which [#receive()] reports once the inbox is
    /// drained; `null` while none did.
    private DataChannelReceiveOverflowException receiveLoss;

    /// The first failure the channel raised as [DataChannelEvent.Failed], the cause of the [ClosedChannelException]
    /// [#receive()] reports at its end; `null` while none.
    private IOException failure;
    private long messagesSent;
    private long bytesSent;
    private long messagesReceived;
    private long bytesReceived;
    private long messagesDropped;

    /// The bytes this side queued on the channel's stream: user messages, this side's `DATA_CHANNEL_OPEN` or
    /// `DATA_CHANNEL_ACK`, and the one-byte placeholder of every empty message. Less the stream's buffered amount, it
    /// is how far the stream's queue has drained. A message is counted once the association took it, so while a send
    /// is under way the drained position read is behind the real one, never ahead of it.
    private long streamBytesQueued;

    /// An upper bound of the stream's buffered amount, so a send that finds room under it reads nothing from the
    /// association, whose lock the association's own threads contend for on every packet: set to the amount each time
    /// it is read, and raised by every byte this side queues on the stream as [#streamBytesQueued] is. The amount
    /// otherwise falls as the queue drains, so the bound stays above it; a message still between the association
    /// taking it and being counted is in [#sendingBytes], which every use of the bound adds. A control message joins
    /// it once [#onControlQueued(int)] records it, while the channel is still opening, and an association that rewinds
    /// a partly sent message raises the amount by the part it takes back; until the amount is next read the bound may
    /// then trail it by that much, which the channel's send limit then admits on top of it. Unknown, and so above every
    /// limit, until the amount is first read.
    private long streamBufferedBound = UNKNOWN_STREAM_BUFFERED;

    /// The ranges of the stream's queue the W3C `bufferedAmount` does not count, in queue order, as positions in
    /// [#streamBytesQueued]: this side's DCEP message, which `bufferedAmount` leaves out, and the placeholder byte of
    /// each empty message, since SCTP cannot carry an empty one but `bufferedAmount` counts it as the `0` bytes it
    /// holds. The ranges the queue has drained past are dropped when the amount is next read.
    private final ArrayDeque<UncountedRange> uncounted = new ArrayDeque<>();

    /// The bytes of the ranges in [#uncounted].
    private long uncountedBytes;

    /// The buffered amount when the channel closed, which [#bufferedAmount()] reports from then on: the stream id may
    /// be another channel's once the channel is closed, and the W3C `bufferedAmount` does not reset at close.
    private long closedBufferedAmount;

    /// The datagram view messages are pushed to, `null` while the channel is pulled with [#receive()]; written under
    /// [#lock], volatile because the association reads it without it for every message it delivers.
    private volatile DataChannelDatagramTransport datagramView;

    /// The sends between their state check and the association taking their message; the reset that closes the
    /// stream waits for none to be left ([#awaitNoSends()]), so no message joins the stream once its reset is under
    /// way and a send that succeeds is never discarded by it.
    private int activeSends;

    /// The bytes of the sends counted in [#activeSends], which [#bufferedAmount()] may not count yet: a send whose
    /// message would take the amount above the [#bufferedAmountLowThreshold()] only together with the ones before it
    /// still records the rise, so concurrent sends never miss a [DataChannelEvent.BufferedAmountLow].
    private long sendingBytes;

    /// Creates a channel in the [DataChannelState#CONNECTING] state.
    ///
    /// @param transport         the owning transport
    /// @param label             the label
    /// @param init              the options; a negotiated channel takes its id from them
    /// @param maxInboxBytes     the receive bound
    /// @param maxBufferedAmount the send bound
    DataChannel(SctpTransport transport, String label, DataChannelInit init, long maxInboxBytes,
                long maxBufferedAmount) {
        this.transport = transport;
        this.label = label;
        this.init = init;
        this.maxInboxBytes = maxInboxBytes;
        this.maxBufferedAmount = maxBufferedAmount;
        this.lock = new ReentrantLock();
        this.changed = lock.newCondition();
        this.inbox = new ArrayDeque<>();
        this.id = init.id().orElse(-1);
        this.state = DataChannelState.CONNECTING;
    }

    /// {@return the label the channel was created with}
    public String label() {
        return label;
    }

    /// {@return the SCTP stream id, empty while the channel waits for its transport to assign one}
    public OptionalInt id() {
        lock.lock();
        try {
            return id < 0 ? OptionalInt.empty() : OptionalInt.of(id);
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether messages are delivered in order}
    public boolean ordered() {
        return init.ordered();
    }

    /// {@return the retransmission limit, empty when unlimited}
    public OptionalInt maxRetransmits() {
        return init.maxRetransmits();
    }

    /// {@return the lifetime limit, empty when unlimited}
    public Optional<Duration> maxPacketLifeTime() {
        return init.maxPacketLifeTime();
    }

    /// {@return the sub-protocol, possibly empty}
    public String protocol() {
        return init.protocol();
    }

    /// {@return whether the channel was negotiated out of band}
    public boolean negotiated() {
        return init.negotiated();
    }

    /// {@return the channel's priority}
    public Priority priority() {
        return init.priority();
    }

    /// {@return the options the channel was created with; for a channel the peer opened, the options its
    /// `DATA_CHANNEL_OPEN` announced}
    public DataChannelInit init() {
        return init;
    }

    /// {@return the largest message this channel may send: the smaller of the peer's `a=max-message-size` (no limit
    /// when the peer accepts any size, [SctpTransport#DEFAULT_REMOTE_MAX_MESSAGE_SIZE] before the remote description
    /// is known) and the most bytes the channel can buffer, [SctpConfig#maxBufferedAmount()]}
    ///
    /// @spec https://www.w3.org/TR/webrtc/#sctp-transport-update-mms WebRTC: Real-Time Communication in Browsers, update the data max message size
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    public long maxMessageSize() {
        return transport.maxMessageSize();
    }

    /// {@return the channel's ready state}
    public DataChannelState readyState() {
        lock.lock();
        try {
            return state;
        } finally {
            lock.unlock();
        }
    }

    /// Sends a text message, UTF-8 encoded, without blocking. An unpaired surrogate is sent as U+FFFD, the WebIDL
    /// `USVString` conversion the W3C `send` applies, and counts three bytes.
    ///
    /// @param text the text, possibly empty
    /// @throws DataChannelBufferFullException if the message does not fit in the send buffer
    /// @throws ClosedChannelException         if the channel is [DataChannelState#CLOSING] or
    ///                                        [DataChannelState#CLOSED], as [#receive()] once it has nothing left
    /// @throws IllegalStateException          if the channel is still [DataChannelState#CONNECTING] (the W3C
    ///                                        `InvalidStateError`)
    /// @throws IllegalArgumentException       if the encoded text is larger than [#maxMessageSize()]
    /// @throws IOException                    if the association refuses the message or fails
    public void send(String text) throws IOException {
        Objects.requireNonNull(text, "text");
        var size = UsvString.utf8Length(text);
        var slot = beginSend(size, false, false);
        var sent = -1;
        try {
            transmitNow(slot, encode(text, size));
            sent = size;
        } finally {
            endSend(size, sent);
        }
    }

    /// Sends the remaining bytes of `binary` as a binary message, without blocking. The bytes are copied, so the
    /// buffer may be reused once the call returns; its position is not changed.
    ///
    /// @param binary the message, possibly empty
    /// @throws DataChannelBufferFullException if the message does not fit in the send buffer
    /// @throws ClosedChannelException         if the channel is [DataChannelState#CLOSING] or
    ///                                        [DataChannelState#CLOSED], as [#receive()] once it has nothing left
    /// @throws IllegalStateException          if the channel is still [DataChannelState#CONNECTING] (the W3C
    ///                                        `InvalidStateError`)
    /// @throws IllegalArgumentException       if the message is larger than [#maxMessageSize()]
    /// @throws IOException                    if the association refuses the message or fails
    public void send(ByteBuffer binary) throws IOException {
        Objects.requireNonNull(binary, "binary");
        var size = binary.remaining();
        var slot = beginSend(size, false, false);
        var sent = -1;
        try {
            transmitNow(slot, encode(binary));
            sent = size;
        } finally {
            endSend(size, sent);
        }
    }

    /// Sends `message`, as [#send(String)] or [#send(ByteBuffer)] would, without blocking.
    ///
    /// @param message the message
    /// @throws DataChannelBufferFullException if the message does not fit in the send buffer
    /// @throws ClosedChannelException         if the channel is [DataChannelState#CLOSING] or
    ///                                        [DataChannelState#CLOSED], as [#receive()] once it has nothing left
    /// @throws IllegalStateException          if the channel is still [DataChannelState#CONNECTING] (the W3C
    ///                                        `InvalidStateError`)
    /// @throws IllegalArgumentException       if the message is larger than [#maxMessageSize()]
    /// @throws IOException                    if the association refuses the message or fails
    public void send(DataChannelMessage message) throws IOException {
        Objects.requireNonNull(message, "message");
        var size = message.sizeBytes();
        var slot = beginSend(size, false, false);
        var sent = -1;
        try {
            transmitNow(slot, encode(message, size));
            sent = size;
        } finally {
            endSend(size, sent);
        }
    }

    /// Sends `message`, waiting at most `timeout` for room in the send buffer. The wait is woken by the peer's
    /// acknowledgements and by the channel starting to close, never by polling.
    ///
    /// @param message the message
    /// @param timeout the longest wait; a negative one is zero; zero sends only if there is room now
    /// @return `true` once the message is sent, `false` when the buffer had no room for it in time
    /// @throws ClosedChannelException   if the channel is [DataChannelState#CLOSING] or [DataChannelState#CLOSED], or
    ///                                  starts closing while waiting
    /// @throws IllegalStateException    if the channel is still [DataChannelState#CONNECTING] (the W3C
    ///                                  `InvalidStateError`)
    /// @throws IllegalArgumentException if the message is larger than [#maxMessageSize()], which is never more than
    ///                                  [SctpConfig#maxBufferedAmount()], so a message no wait would make room for
    ///                                  fails here
    /// @throws IOException              if the association refuses the message or fails
    /// @throws InterruptedException     if the thread is interrupted while waiting
    public boolean send(DataChannelMessage message, Duration timeout) throws IOException, InterruptedException {
        Objects.requireNonNull(message, "message");
        var size = message.sizeBytes();
        var deadline = System.nanoTime() + nanos(timeout);
        Encoded encoded = null;
        while (true) {
            var slot = beginSend(size, true, false);
            var remaining = Math.max(0, deadline - System.nanoTime());
            if ((slot & NO_ROOM) == 0) {
                var sent = -1;
                try {
                    if (encoded == null) {
                        encoded = encode(message, size);
                    }
                    // The wait for room in the association's buffer, which every channel shares, counts as a send in
                    // progress, so a close meanwhile resets the stream only after the message joined it or the wait
                    // gave up; the close cancels the wait, and the next pass then throws
                    boolean accepted;
                    try {
                        accepted = transport.trySendMessage((int) slot, encoded.ppid(), encoded.payload(),
                                (slot & ORDERED) != 0, init, remaining, sendsStopped);
                    } catch (SctpTransportException exception) {
                        throw closedIfStopped(exception);
                    }
                    if (accepted) {
                        sent = size;
                        return true;
                    }
                } finally {
                    endSend(size, sent);
                }
                if (!sendsStopped()) {
                    return false;
                }
                continue;
            }
            if (remaining <= 0) {
                return false;
            }
            // Cancelled once the channel starts closing, whose stream drains only on the peer's acknowledgements:
            // the next pass then throws, and one that timed out returns unless room appeared meanwhile
            transport.awaitBufferedAmount((int) slot, streamAmountFor((int) slot, maxBufferedAmount - size),
                    remaining, sendsStopped);
        }
    }

    /// {@return whether the channel is [DataChannelState#CLOSING] or [DataChannelState#CLOSED], so no send starts};
    /// read without [#lock], under the association's, by a send waiting for room
    private boolean sendsStopped() {
        var current = state;
        return current == DataChannelState.CLOSING || current == DataChannelState.CLOSED;
    }

    /// {@return a [ClosedChannelException] caused by `exception` when the channel is [DataChannelState#CLOSING] or
    /// [DataChannelState#CLOSED], else `exception`}: a send that passed its state check and then found the
    /// association ended because the channel's transport closed reports the close, as the next send would
    private IOException closedIfStopped(SctpTransportException exception) {
        if (!sendsStopped()) {
            return exception;
        }
        var closed = new ClosedChannelException();
        closed.initCause(exception);
        return closed;
    }

    /// Wakes the sends of [#send(DataChannelMessage, Duration)] waiting for room in the stream's or the association's
    /// send buffer, once the channel is [DataChannelState#CLOSING] or [DataChannelState#CLOSED]: on a stalled path
    /// nothing the association does would wake them before their timeout. Called without [#lock].
    private void wakeSendWaiters() {
        transport.wakeAwaiters(currentId());
    }

    /// Takes the next received message, blocking until one arrives.
    ///
    /// The end of the source follows the
    /// [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading], unless the channel
    /// discarded received messages: a channel that overflowed or was evicted reports the loss instead, as soon as
    /// the messages it kept are taken, without waiting for its close to finish.
    ///
    /// @return the message
    /// @throws DataChannelReceiveOverflowException if the channel overflowed or was evicted, discarding received
    ///                                             messages, and every message it kept was taken
    /// @throws ClosedChannelException              if the channel is closed and every message received before was
    ///                                             taken; when the channel closed on a failure, the failure
    ///                                             [DataChannelEvent.Failed] carried is the cause
    /// @throws IllegalStateException               if the channel delivers through its datagram view
    /// @throws InterruptedException                if the thread is interrupted while waiting
    public DataChannelMessage receive() throws IOException, InterruptedException {
        lock.lock();
        try {
            requirePulledLocked();
            while (inbox.isEmpty()) {
                if (state == DataChannelState.CLOSED || receiveLoss != null) {
                    throw endOfStreamLocked();
                }
                changed.await();
            }
            return takeLocked();
        } finally {
            lock.unlock();
        }
    }

    /// Takes the next received message, waiting at most `timeout` for one.
    ///
    /// The end of the source follows the
    /// [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading], unless the channel
    /// discarded received messages, which this method reports as [#receive()] does.
    ///
    /// @param timeout the longest wait; a negative one is zero
    /// @return the message, or empty if none arrived in time
    /// @throws DataChannelReceiveOverflowException if the channel overflowed or was evicted, discarding received
    ///                                             messages, and every message it kept was taken
    /// @throws ClosedChannelException              if the channel is closed and every message received before was
    ///                                             taken; when the channel closed on a failure, the failure
    ///                                             [DataChannelEvent.Failed] carried is the cause
    /// @throws IllegalStateException               if the channel delivers through its datagram view
    /// @throws InterruptedException                if the thread is interrupted while waiting
    public Optional<DataChannelMessage> receive(Duration timeout) throws IOException, InterruptedException {
        var remaining = nanos(timeout);
        lock.lock();
        try {
            requirePulledLocked();
            while (inbox.isEmpty()) {
                if (state == DataChannelState.CLOSED || receiveLoss != null) {
                    throw endOfStreamLocked();
                }
                if (remaining <= 0) {
                    return Optional.empty();
                }
                remaining = changed.awaitNanos(remaining);
            }
            return Optional.of(takeLocked());
        } finally {
            lock.unlock();
        }
    }

    /// Switches the channel to push delivery and returns its view as a [DatagramTransport]: from now on every message
    /// the channel receives goes to the view's receiver as it arrives, and each datagram sent on the view is one
    /// message carrying `ppid`.
    ///
    /// The switch is for the rest of the channel's life: [#receive()] throws from then on, and the messages received
    /// before the switch and not taken yet are discarded and counted in [DataChannelStatistics#messagesDropped()].
    /// Calling this method again with the same identifier returns the same view.
    ///
    /// @param ppid the payload protocol identifier of the messages the view sends and receives, `0` to `0xFFFFFFFF`
    ///             (`53` for binary), as [DataChannelDatagramTransport#payloadProtocol()] returns it; any but `50`,
    ///             which the data channel establishment protocol uses
    /// @return the view
    /// @throws IllegalArgumentException if `ppid` is `50` or outside `0` to `0xFFFFFFFF`
    /// @throws IllegalStateException    if the channel already has a view with another identifier
    /// @spec https://www.rfc-editor.org/rfc/rfc8831.html#section-8 RFC 8831: WebRTC Data Channels, IANA Considerations
    public DataChannelDatagramTransport asDatagramTransport(long ppid) {
        if (ppid < 0 || ppid > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("not a payload protocol identifier: " + ppid);
        }
        var identifier = ppid;
        if (identifier == PayloadProtocol.DCEP) {
            throw new IllegalArgumentException("payload protocol identifier 50 belongs to the data channel "
                    + "establishment protocol");
        }
        lock.lock();
        try {
            var current = datagramView;
            if (current != null) {
                if (current.payloadProtocol() != identifier) {
                    throw new IllegalStateException("data channel " + label + " already has a datagram view for "
                            + "payload protocol identifier " + current.payloadProtocol());
                }
                return current;
            }
            var view = new DataChannelDatagramTransport(this, identifier);
            if (!inbox.isEmpty()) {
                messagesDropped += inbox.size();
                transport.onReceiveTaken(inboxBytes);
                inbox.clear();
                inboxBytes = 0;
                releaseIfDoneLocked();
            }
            datagramView = view;
            transport.onDatagramView();
            changed.signalAll();
            return view;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the channel's datagram view, or `null` while it is pulled}; read without [#lock]
    DataChannelDatagramTransport datagramView() {
        return datagramView;
    }

    /// {@return whether the channel is [DataChannelState#CLOSED]}; read without [#lock]
    boolean isClosed() {
        return state == DataChannelState.CLOSED;
    }

    /// Throws when the channel delivers through its datagram view; the caller holds [#lock].
    private void requirePulledLocked() {
        if (datagramView != null) {
            throw new IllegalStateException("data channel " + label + " delivers through its datagram view");
        }
    }

    /// Sends one datagram of the channel's view without blocking and without throwing on a full buffer.
    ///
    /// @param datagram the datagram, its remaining bytes copied; its position is not changed
    /// @param ppid     the payload protocol identifier
    /// @return whether the association took the message; `false` when a send buffer had no room or the channel is
    ///         still [DataChannelState#CONNECTING]
    /// @throws ClosedChannelException   if the channel is [DataChannelState#CLOSING] or [DataChannelState#CLOSED]
    /// @throws IllegalArgumentException if the datagram is empty or larger than [#maxMessageSize()]
    /// @throws IOException              if the association refuses the message or fails
    boolean sendDatagram(ByteBuffer datagram, long ppid) throws IOException {
        var size = datagram.remaining();
        if (size == 0) {
            throw new IllegalArgumentException("SCTP cannot carry an empty datagram");
        }
        var slot = beginSend(size, true, true);
        if ((slot & NO_ROOM) != 0) {
            return false;
        }
        var sent = -1;
        try {
            var copy = new byte[size];
            datagram.get(datagram.position(), copy);
            boolean accepted;
            try {
                accepted = transport.trySendMessage((int) slot, ppid, ByteBuffer.wrap(copy), (slot & ORDERED) != 0,
                        init, 0);
            } catch (SctpTransportException exception) {
                throw closedIfStopped(exception);
            } catch (InterruptedException exception) {
                // Never thrown without a wait; keep the interrupt for the caller
                Thread.currentThread().interrupt();
                throw new java.io.InterruptedIOException("interrupted while sending");
            }
            if (accepted) {
                sent = size;
            }
            return accepted;
        } finally {
            endSend(size, sent);
        }
    }

    /// {@return what a receive on the drained channel throws: a [DataChannelReceiveOverflowException] when received
    /// messages were discarded, else a [ClosedChannelException] caused by the channel's failure, if any}
    ///
    /// Each call creates its exception, so concurrent readers never share a mutable throwable.
    private IOException endOfStreamLocked() {
        if (receiveLoss != null) {
            var loss = new DataChannelReceiveOverflowException(receiveLoss.getMessage());
            if (failure != null && failure != receiveLoss) {
                loss.initCause(failure);
            }
            return loss;
        }
        var closed = new ClosedChannelException();
        if (failure != null) {
            closed.initCause(failure);
        }
        return closed;
    }

    /// {@return the bytes of sent messages the association has not transmitted yet; once the channel is
    /// [DataChannelState#CLOSED], the amount it had when it closed}
    ///
    /// Only the bytes of the messages count: an empty message adds nothing, though SCTP carries it as one byte, and
    /// the channel's own `DATA_CHANNEL_OPEN` or `DATA_CHANNEL_ACK` is never counted.
    ///
    /// @spec https://www.w3.org/TR/webrtc/#dom-datachannel-bufferedamount WebRTC: Real-Time Communication in Browsers, bufferedAmount
    public long bufferedAmount() {
        lock.lock();
        try {
            if (state == DataChannelState.CLOSED) {
                return closedBufferedAmount;
            }
            // Read with the lock held, so the channel cannot close and give its stream id up meanwhile
            return id < 0 ? 0 : userBufferedAmountLocked(id);
        } finally {
            lock.unlock();
        }
    }

    /// {@return the threshold [#awaitBufferedAmountLow()] waits for and [DataChannelEvent.BufferedAmountLow] reports,
    /// `0` by default}
    ///
    /// @spec https://www.w3.org/TR/webrtc/#dom-datachannel-bufferedamountlowthreshold WebRTC: Real-Time Communication in Browsers, bufferedAmountLowThreshold
    public long bufferedAmountLowThreshold() {
        lock.lock();
        try {
            return bufferedAmountLowThreshold;
        } finally {
            lock.unlock();
        }
    }

    /// Sets the threshold [#awaitBufferedAmountLow()] waits for and [DataChannelEvent.BufferedAmountLow] reports.
    /// Changing the threshold raises no event, even when the buffered amount is already at or below the new value;
    /// the event follows the next fall of the buffered amount from above the threshold to at or below it. On a
    /// [DataChannelState#CLOSED] channel only the value [#bufferedAmountLowThreshold()] reports changes.
    ///
    /// @param bytes the threshold, not negative
    /// @throws IllegalArgumentException if `bytes` is negative
    /// @spec https://www.w3.org/TR/webrtc/#dom-datachannel-bufferedamountlowthreshold WebRTC: Real-Time Communication in Browsers, bufferedAmountLowThreshold
    public void setBufferedAmountLowThreshold(long bytes) {
        if (bytes < 0) {
            throw new IllegalArgumentException("bytes must not be negative: " + bytes);
        }
        boolean onStream;
        lock.lock();
        try {
            bufferedAmountLowThreshold = bytes;
            onStream = state == DataChannelState.OPEN || state == DataChannelState.CLOSING;
            // The next fall to the new threshold is reported only from above it, wherever the old one left the data
            var user = onStream && id >= 0 ? userBufferedAmountLocked(id) : 0;
            aboveThreshold = onStream && id >= 0 && user + sendingBytes > bytes;
            riseOnlySending = aboveThreshold && user <= bytes;
        } finally {
            lock.unlock();
        }
        if (onStream) {
            transport.applyBufferedAmountLowThreshold(this);
        }
    }

    /// Blocks until the [#bufferedAmount()] is at or below the [#bufferedAmountLowThreshold()] in force when the call
    /// starts, or the association ends; the W3C `bufferedamountlow` event as a blocking call, for producers that pace
    /// themselves. The wait is woken by the peer's acknowledgements, never by polling. A closed channel's buffered
    /// data drains before its stream is reset, so closing the channel ends the wait too.
    ///
    /// @throws InterruptedException if the thread is interrupted while waiting
    public void awaitBufferedAmountLow() throws InterruptedException {
        awaitBufferedAmountLow(Long.MAX_VALUE);
    }

    /// Blocks until the [#bufferedAmount()] is at or below the [#bufferedAmountLowThreshold()] in force when the call
    /// starts, the association ends, or `timeout` elapses.
    ///
    /// @param timeout the longest wait; a negative one is zero
    /// @return whether the buffered amount is low or the association ended, as opposed to the wait timing out
    /// @throws InterruptedException    if the thread is interrupted while waiting
    public boolean awaitBufferedAmountLow(Duration timeout) throws InterruptedException {
        return awaitBufferedAmountLow(nanos(timeout));
    }

    /// Blocks until the channel is [DataChannelState#OPEN].
    ///
    /// @throws ClosedChannelException if the channel closes before it opens
    /// @throws InterruptedException   if the thread is interrupted while waiting
    public void awaitOpen() throws IOException, InterruptedException {
        awaitOpen(Long.MAX_VALUE);
    }

    /// Blocks until the channel is [DataChannelState#OPEN] or `timeout` elapses.
    ///
    /// @param timeout the longest wait; a negative one is zero
    /// @return whether the channel is open
    /// @throws ClosedChannelException  if the channel closes before it opens
    /// @throws InterruptedException    if the thread is interrupted while waiting
    public boolean awaitOpen(Duration timeout) throws IOException, InterruptedException {
        return awaitOpen(nanos(timeout));
    }

    /// Blocks until the channel is [DataChannelState#CLOSED] or `timeout` elapses.
    ///
    /// @param timeout the longest wait; a negative one is zero
    /// @return whether the channel is closed
    /// @throws InterruptedException    if the thread is interrupted while waiting
    public boolean awaitClosed(Duration timeout) throws InterruptedException {
        var remaining = nanos(timeout);
        lock.lock();
        try {
            while (state != DataChannelState.CLOSED) {
                if (remaining <= 0) {
                    return false;
                }
                remaining = changed.awaitNanos(remaining);
            }
            return true;
        } finally {
            lock.unlock();
        }
    }

    /// {@return a snapshot of the channel's counters}
    public DataChannelStatistics statistics() {
        lock.lock();
        try {
            return new DataChannelStatistics(label, init.protocol(), id < 0 ? OptionalInt.empty() : OptionalInt.of(id),
                    state, messagesSent, bytesSent, messagesReceived, bytesReceived, messagesDropped);
        } finally {
            lock.unlock();
        }
    }

    /// Starts closing the channel: it stops accepting sends at once, and its outgoing stream is reset in the
    /// background once everything already sent has been transmitted. A [#send(DataChannelMessage,Duration)] waiting
    /// for room in a send buffer stops waiting and throws [ClosedChannelException], and its message is never sent; a
    /// message the association took before the close goes out before the reset. Idempotent; it does not wait for the
    /// channel to reach [DataChannelState#CLOSED] (see [#awaitClosed(Duration)]).
    ///
    /// An open channel becomes [DataChannelState#CLOSING] without raising [DataChannelEvent.Closing], which reports
    /// a close this method did not start, as in the W3C API. A channel still [DataChannelState#CONNECTING] closes at
    /// once; when it is negotiated, the peer opens its side of the channel by itself, so its outgoing stream is reset
    /// as soon as the association is established, which closes the peer's side. An in-band channel whose
    /// `DATA_CHANNEL_OPEN` is waiting for room in the association's send buffer becomes [DataChannelState#CLOSING]
    /// instead, and its stream is reset once the OPEN is sent.
    ///
    /// Never throws. When the transport's configured factory refuses the thread that closes the channel, the channel
    /// becomes [DataChannelState#CLOSED] at once and its stream is reset without waiting for the messages still
    /// queued, which are not sent; the refusal is logged.
    ///
    /// @spec https://www.w3.org/TR/webrtc/#data-transport-closing-procedure WebRTC: Real-Time Communication in Browsers, closing procedure
    @Override
    public void close() {
        startClosing(false);
    }

    /// Starts closing the channel, as [#close()] does.
    ///
    /// @param announce whether to raise [DataChannelEvent.Closing]: `true` when the close was not asked for by the
    ///                 application, as when the channel overflowed or was evicted
    private void startClosing(boolean announce) {
        boolean reset;
        lock.lock();
        try {
            if (state == DataChannelState.CLOSING || state == DataChannelState.CLOSED) {
                return;
            }
            if (state == DataChannelState.CONNECTING && openQueuing) {
                // The peer is about to learn of the channel from the OPEN being queued, so its stream is reset once
                // the OPEN is, by the opener
                state = DataChannelState.CLOSING;
                localResetStarted = true;
                resetAfterOpen = true;
                changed.signalAll();
                if (announce) {
                    publishLocked(new DataChannelEvent.Closing());
                } else {
                    Diagnostics.dataChannel(transport.logContext(), label, init.protocol(), id, "CLOSING", null);
                }
                return;
            }
            if (state == DataChannelState.CONNECTING) {
                finishLocked();
                reset = false;
            } else {
                state = DataChannelState.CLOSING;
                localResetStarted = true;
                changed.signalAll();
                if (announce) {
                    publishLocked(new DataChannelEvent.Closing());
                } else {
                    Diagnostics.dataChannel(transport.logContext(), label, init.protocol(), id, "CLOSING", null);
                }
                reset = true;
            }
        } finally {
            lock.unlock();
        }
        if (reset) {
            wakeSendWaiters();
            try {
                transport.resetOutgoing(this, true);
            } catch (IllegalStateException refused) {
                // The channel is closed already, so the caller has nothing left to act on
                LOGGER.log(System.Logger.Level.WARNING, () -> "Data channel " + label + " closed without draining: "
                        + refused.getMessage());
            }
        } else {
            transport.forgetUnopened(this);
        }
    }

    @Override
    public String toString() {
        return "DataChannel[label=" + label + ", id=" + id() + ", state=" + readyState() + "]";
    }

    /// Opens a stream of this channel's events: [DataChannelEvent.Opened], [DataChannelEvent.BufferedAmountLow],
    /// [DataChannelEvent.Failed], [DataChannelEvent.Closing] and [DataChannelEvent.Closed], in the order they happen.
    ///
    /// The first stream opened also gets the events raised since the channel was created, so a channel received from
    /// the peer, or created before its transport connected, still reports its opening. The stream ends after
    /// [DataChannelEvent.Closed].
    ///
    /// @return the stream, which the caller should close when done
    /// @spec https://www.w3.org/TR/webrtc/#rtcdatachannel WebRTC: Real-Time Communication in Browsers, RTCDataChannel
    public EventStream<DataChannelEvent> events() {
        return events.open();
    }

    /// Calls `listener` with every event of [#events()], in order, on a thread of the transport's configured
    /// factory; the first stream or listener of the channel also gets the events raised before it.
    ///
    /// The listener queues at most [EventSource#DEFAULT_CAPACITY] events it has not handled yet: one that
    /// falls further behind (blocked on a signaling write, a decoder or a lock) loses the oldest, which
    /// [Subscription#dropped()] counts.
    ///
    /// @param listener the listener; one that throws a [RuntimeException] is logged and keeps receiving the
    ///                 following events
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if the configured factory refuses to create the thread
    /// @spec https://www.w3.org/TR/webrtc/#rtcdatachannel WebRTC: Real-Time Communication in Browsers, RTCDataChannel
    public Subscription addListener(Consumer<? super DataChannelEvent> listener) {
        return events.addListener(listener, transport.threadFactory());
    }

    /// {@return the stream id, or `-1` while none is assigned}
    int currentId() {
        lock.lock();
        try {
            return id;
        } finally {
            lock.unlock();
        }
    }

    /// Assigns the stream id of a channel opened in band.
    ///
    /// @param streamId the stream id
    void assignId(int streamId) {
        lock.lock();
        try {
            if (id != streamId) {
                streamBufferedBound = UNKNOWN_STREAM_BUFFERED;
            }
            id = streamId;
        } finally {
            lock.unlock();
        }
    }

    /// Opens a channel the peer already knows: a negotiated one, or one the peer opened, so unordered sends may start
    /// at once.
    ///
    /// @return whether the channel was opened; `false` when it was closed first
    boolean markOpen() {
        lock.lock();
        try {
            if (state != DataChannelState.CONNECTING) {
                return false;
            }
            acknowledged = true;
            openLocked();
            return true;
        } finally {
            lock.unlock();
        }
    }

    /// Starts queuing the `DATA_CHANNEL_OPEN` of a channel this side opens in band; the channel stays
    /// [DataChannelState#CONNECTING] until [#completeOpen()].
    ///
    /// @return whether to queue the OPEN; `false` when the channel was closed first or its OPEN is already queuing
    boolean beginOpen() {
        lock.lock();
        try {
            if (state != DataChannelState.CONNECTING || openQueuing) {
                return false;
            }
            openQueuing = true;
            return true;
        } finally {
            lock.unlock();
        }
    }

    /// Opens a channel whose `DATA_CHANNEL_OPEN` the association has queued, so every user message follows it on the
    /// stream, as RFC 8832 requires.
    ///
    /// @return whether the caller must reset the channel's outgoing stream, after what is queued on it: the channel
    ///         was closed while its OPEN was queuing, so the peer is about to open a channel this side already closed
    /// @spec https://www.rfc-editor.org/rfc/rfc8832.html RFC 8832: WebRTC Data Channel Establishment Protocol
    boolean completeOpen() {
        lock.lock();
        try {
            openQueuing = false;
            if (state == DataChannelState.CONNECTING) {
                openLocked();
                return false;
            }
            var reset = resetAfterOpen && state == DataChannelState.CLOSING;
            resetAfterOpen = false;
            return reset;
        } finally {
            lock.unlock();
        }
    }

    private void openLocked() {
        state = DataChannelState.OPEN;
        changed.signalAll();
        publishLocked(new DataChannelEvent.Opened());
    }

    /// Records the peer's `DATA_CHANNEL_ACK`, or any message proving the peer opened the channel.
    void onAcknowledged() {
        lock.lock();
        try {
            acknowledged = true;
        } finally {
            lock.unlock();
        }
    }

    /// Queues received messages, never blocking: a message that would take the inbox past its bound is dropped, and
    /// the channel fails with a [DataChannelReceiveOverflowException] and closes, and a
    /// [foreign][ReceivedMessage#foreign()] one is dropped. A channel with a datagram view hands them to the view
    /// instead.
    ///
    /// @param messages the messages with their sizes, in arrival order
    void deliver(List<ReceivedMessage> messages) {
        var overflow = false;
        var queued = 0L;
        DataChannelDatagramTransport view;
        lock.lock();
        try {
            acknowledged = true;
            // Read under the lock, which the switch to a view holds, so no message joins the inbox after the switch
            view = datagramView;
            for (var message : view != null ? List.<ReceivedMessage>of() : messages) {
                if (state == DataChannelState.CLOSED || overflow || discardIncoming || message.foreign()) {
                    messagesDropped++;
                    continue;
                }
                var cost = message.cost();
                if (inboxBytes + cost > maxInboxBytes) {
                    messagesDropped++;
                    overflow = true;
                    discardIncoming = true;
                    receiveLoss = new DataChannelReceiveOverflowException("data channel " + label + " holds "
                            + inboxBytes + " unread bytes and received a message counting " + cost
                            + ", its limit is " + maxInboxBytes);
                    publishLocked(new DataChannelEvent.Failed(receiveLoss, OptionalInt.empty()));
                    continue;
                }
                inbox.addLast(message);
                inboxBytes += cost;
                queued += cost;
                messagesReceived++;
                bytesReceived += message.size();
            }
            if (queued > 0) {
                transport.onReceiveBuffered(this, queued, !receiveHolder);
                receiveHolder = true;
            }
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        if (view != null) {
            for (var message : messages) {
                view.deliverDecoded(message);
            }
            return;
        }
        if (overflow) {
            startClosing(true);
        }
    }

    /// {@return the bytes the received messages not taken yet count toward the receive bounds, their
    /// [ReceivedMessage#cost()]}
    long unreadBytes() {
        lock.lock();
        try {
            return inboxBytes;
        } finally {
            lock.unlock();
        }
    }

    /// Discards the unread messages to keep the association's receive budget, then fails the channel with a
    /// [DataChannelReceiveOverflowException] and closes it; messages received later are dropped.
    ///
    /// @param budget the association's budget, for the failure's message
    /// @return whether there was anything to discard
    boolean evict(long budget) {
        lock.lock();
        try {
            if (inbox.isEmpty()) {
                return false;
            }
            var discarded = inboxBytes;
            messagesDropped += inbox.size();
            inbox.clear();
            inboxBytes = 0;
            discardIncoming = true;
            transport.onReceiveTaken(discarded);
            releaseIfDoneLocked();
            var loss = new DataChannelReceiveOverflowException("data channel " + label + " held the most unread bytes, "
                    + discarded + ", when the association reached its receive budget of " + budget);
            if (receiveLoss == null) {
                // A closed channel raises no event, but its reader still learns that its unread messages are gone
                receiveLoss = loss;
            }
            if (state != DataChannelState.CLOSED) {
                publishLocked(new DataChannelEvent.Failed(loss, OptionalInt.empty()));
            }
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        startClosing(true);
        return true;
    }

    /// Fails the channel with a cause, then starts closing it as a close the application did not ask for does,
    /// resetting its stream; a channel already closing or closed only closes as it was.
    ///
    /// @param cause the failure, raised as [DataChannelEvent.Failed] unless the channel is closed
    void failAndClose(IOException cause) {
        lock.lock();
        try {
            if (state == DataChannelState.CLOSED) {
                return;
            }
            publishLocked(new DataChannelEvent.Failed(cause, OptionalInt.empty()));
        } finally {
            lock.unlock();
        }
        startClosing(true);
    }

    /// {@return whether the peer reset its outgoing stream, so whatever arrives on the stream from then on belongs to
    /// the next channel on it}; read without [#lock]
    boolean remoteResetSeen() {
        return remoteResetSeen;
    }

    /// {@return whether the channel is [DataChannelState#CLOSED] with both directions of its stream reset, so the
    /// stream id is free for another channel}; read without [#lock], so a listener of [DataChannelEvent.Closed],
    /// which runs under it, does not hold up the answer
    boolean streamReleased() {
        return state == DataChannelState.CLOSED && localResetDone && remoteResetSeen;
    }

    /// Records that the peer reset its outgoing stream.
    ///
    /// @return whether the caller must now reset this side's outgoing stream
    boolean onRemoteReset() {
        lock.lock();
        try {
            remoteResetSeen = true;
            if (state == DataChannelState.CLOSED) {
                return false;
            }
            if (localResetDone) {
                finishLocked();
                return false;
            }
            if (state != DataChannelState.CLOSING) {
                state = DataChannelState.CLOSING;
                publishLocked(new DataChannelEvent.Closing());
            }
            changed.signalAll();
            if (localResetStarted) {
                return false;
            }
            localResetStarted = true;
            return true;
        } finally {
            lock.unlock();
            wakeSendWaiters();
        }
    }

    /// Records that this side's outgoing stream was reset (or could not be).
    ///
    /// @param success whether the reset completed; a failed one closes the channel at once
    /// @return whether the channel is now closed
    boolean onLocalResetDone(boolean success) {
        lock.lock();
        try {
            localResetDone = true;
            if (remoteResetSeen || !success) {
                finishLocked();
                return true;
            }
            return false;
        } finally {
            lock.unlock();
        }
    }

    /// Closes the channel at once, as when its transport closes.
    void terminate() {
        lock.lock();
        try {
            finishLocked();
        } finally {
            lock.unlock();
        }
        wakeSendWaiters();
    }

    /// Fails the channel with a cause, then closes it at once, as when its association is aborted.
    ///
    /// @param cause     the failure
    /// @param causeCode the SCTP cause code the failure came with, if any
    void fail(IOException cause, OptionalInt causeCode) {
        lock.lock();
        try {
            if (state != DataChannelState.CLOSED) {
                publishLocked(new DataChannelEvent.Failed(cause, causeCode));
            }
            finishLocked();
        } finally {
            lock.unlock();
        }
        wakeSendWaiters();
    }

    private void finishLocked() {
        if (state == DataChannelState.CLOSED) {
            return;
        }
        // Only an opened channel has user data on its stream; the id of one that never opened may be another's
        closedBufferedAmount = (state == DataChannelState.OPEN || state == DataChannelState.CLOSING) && id >= 0
                ? userBufferedAmountLocked(id)
                : 0;
        state = DataChannelState.CLOSED;
        releaseIfDoneLocked();
        changed.signalAll();
        publishLocked(new DataChannelEvent.Closed());
    }

    /// Leaves the association's receive holders once the channel is closed and holds no unread message, so the
    /// association keeps no reference to a channel it can neither deliver to nor evict; the caller holds [#lock].
    private void releaseIfDoneLocked() {
        if (receiveHolder && state == DataChannelState.CLOSED && inbox.isEmpty()) {
            receiveHolder = false;
            transport.onReceiveReleased(this);
        }
    }

    /// Tells the association's listener of an event and publishes it to [#events()], ending them after
    /// [DataChannelEvent.Closed]; the caller holds [#lock], which keeps events in order.
    private void publishLocked(DataChannelEvent event) {
        switch (event) {
            case DataChannelEvent.Opened _ -> Diagnostics.dataChannel(transport.logContext(), label, init.protocol(),
                    currentId(), "OPEN", null);
            case DataChannelEvent.Closing _ -> Diagnostics.dataChannel(transport.logContext(), label, init.protocol(),
                    currentId(), "CLOSING", null);
            case DataChannelEvent.Closed _ -> Diagnostics.dataChannel(transport.logContext(), label, init.protocol(),
                    currentId(), "CLOSED", null);
            case DataChannelEvent.Failed error -> {
                if (failure == null) {
                    failure = error.cause();
                }
                Diagnostics.dataChannel(transport.logContext(), label, init.protocol(), currentId(), "ERROR",
                        error.cause());
            }
            default -> {
            }
        }
        try {
            transport.channelEventListener().accept(this, event);
        } catch (RuntimeException exception) {
            LOGGER.log(System.Logger.Level.WARNING,
                    "a data channel event listener failed", exception);
        }
        events.publish(event);
        if (event instanceof DataChannelEvent.Closed) {
            events.end();
        }
    }

    /// A message ready for the wire: its payload protocol identifier, its payload (one zero byte for an empty
    /// message, which SCTP cannot carry), and its size as [#bufferedAmount()] and the statistics count it.
    record Encoded(long ppid, ByteBuffer payload, int size) {
    }

    /// {@return a text message encoded as UTF-8, an unpaired surrogate as U+FFFD}
    ///
    /// @param size the length [UsvString#utf8Length(String)] computed for `text`
    private static Encoded encode(String text, int size) {
        var bytes = UsvString.utf8(text, size);
        return bytes.length == 0
                ? new Encoded(PayloadProtocol.STRING_EMPTY, ByteBuffer.wrap(new byte[1]), 0)
                : new Encoded(PayloadProtocol.STRING, ByteBuffer.wrap(bytes), bytes.length);
    }

    /// {@return a binary message, its remaining bytes copied once, so the caller may reuse the buffer}
    private static Encoded encode(ByteBuffer binary) {
        var length = binary.remaining();
        if (length == 0) {
            return new Encoded(PayloadProtocol.BINARY_EMPTY, ByteBuffer.wrap(new byte[1]), 0);
        }
        var copy = new byte[length];
        binary.get(binary.position(), copy);
        return new Encoded(PayloadProtocol.BINARY, ByteBuffer.wrap(copy), length);
    }

    /// {@return a message encoded for the wire; a binary message's bytes are already immutable, so they are not copied
    /// again, by this method or by the association}
    static Encoded encode(DataChannelMessage message) {
        Objects.requireNonNull(message, "message");
        return encode(message, message.sizeBytes());
    }

    /// {@return a message encoded for the wire, as [#encode(DataChannelMessage)] encodes it}
    ///
    /// @param size the message's [DataChannelMessage#sizeBytes()], which the caller already measured
    private static Encoded encode(DataChannelMessage message, int size) {
        return switch (message) {
            case DataChannelMessage.Text(var text) -> encode(text, size);
            case DataChannelMessage.Binary binary -> size > 0
                    ? new Encoded(PayloadProtocol.BINARY, binary.wire(), size)
                    : new Encoded(PayloadProtocol.BINARY_EMPTY, ByteBuffer.wrap(new byte[1]), 0);
        };
    }

    /// The bit of a [#beginSend(int, boolean, boolean)] result set when the message goes ordered.
    private static final long ORDERED = 1L << 32;

    /// The bit of a [#beginSend(int, boolean, boolean)] result set when the stream's send buffer has no room for the message
    /// yet, so no send started.
    private static final long NO_ROOM = 1L << 33;

    /// The [#streamBufferedBound] before the stream's buffered amount was first read: above every send bound and
    /// threshold, yet far enough from overflow that a message size and the [#sendingBytes] can be added to it.
    private static final long UNKNOWN_STREAM_BUFFERED = Long.MAX_VALUE / 4;

    /// Starts a send of a message of `size` bytes on an open channel, before the message is encoded, so a send that
    /// fails copies nothing. A started send is counted in [#activeSends] until [#endSend(int, int)], which the caller
    /// runs once the association took the message or the send gave up.
    ///
    /// Everything a send needs from the channel is read under one hold of the lock: the state, the room in the
    /// stream's send buffer, and whether the message goes ordered, which is so for an ordered channel and for an
    /// unordered one until the peer is known to have the channel, so the message cannot overtake the
    /// `DATA_CHANNEL_OPEN`. User data is recorded as queued before it joins the buffer, so the fall that follows is
    /// never missed, and only when it takes the [#bufferedAmount()] above the threshold: an empty message never
    /// does. The stream's buffered amount is read from the association only when [#streamBufferedBound] cannot settle
    /// the room or the rise alone, so a channel sending well below its bounds takes no lock of the association.
    ///
    /// @param size the message size, as [#bufferedAmount()] counts it
    /// @param wait     whether the caller waits for room: a buffer without room then gives [#NO_ROOM] instead of an
    ///                 exception
    /// @param datagram whether the send is a datagram of the view, for which a channel still
    ///                 [DataChannelState#CONNECTING] gives [#NO_ROOM] too, as a path not yet up drops a datagram
    /// @return the stream id in the low 32 bits, plus [#ORDERED] when the message goes ordered, or plus [#NO_ROOM]
    ///         when no send started
    /// @throws ClosedChannelException         if the channel is [DataChannelState#CLOSING] or
    ///                                        [DataChannelState#CLOSED]: a close, which the peer may start at any
    ///                                        time, is an I/O condition the caller handles as it does for
    ///                                        [#receive()]
    /// @throws IllegalStateException          if the channel is [DataChannelState#CONNECTING], which only a caller
    ///                                        that did not wait for the channel to open sees, unless `datagram`
    /// @throws IllegalArgumentException       if the message is larger than [#maxMessageSize()]
    /// @throws DataChannelBufferFullException unless `wait`, if the buffer has no room for the message
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8832.html RFC 8832: WebRTC Data Channel Establishment Protocol
    private long beginSend(int size, boolean wait, boolean datagram)
            throws ClosedChannelException, DataChannelBufferFullException {
        var max = transport.maxMessageSize();
        lock.lock();
        try {
            switch (state) {
                case OPEN -> {
                }
                case CONNECTING -> {
                    if (datagram) {
                        return NO_ROOM;
                    }
                    throw new IllegalStateException("data channel " + label + " is not open yet");
                }
                case CLOSING, CLOSED -> throw new ClosedChannelException();
            }
            if (size > max) {
                throw new IllegalArgumentException("message of " + size + " bytes exceeds the maximum message size "
                        + max);
            }
            // The transport's maximum message size is never more than a channel's send buffer
            assert size <= maxBufferedAmount : size + " > " + maxBufferedAmount;
            var bound = streamBufferedBound + sendingBytes + size;
            var buffered = -1L;
            if (bound > maxBufferedAmount) {
                buffered = userBufferedAmountLocked(id);
                if (buffered + size > maxBufferedAmount) {
                    if (wait) {
                        return NO_ROOM | id;
                    }
                    throw new DataChannelBufferFullException("data channel " + label + " has " + buffered
                            + " bytes buffered; another " + size + " would pass its limit of " + maxBufferedAmount);
                }
            }
            // Recorded before the message joins the queue, so the fall that follows is never missed; the amount is
            // never negative, so the sends alone may settle the rise, and the bound may settle its absence
            if (!aboveThreshold && bound > bufferedAmountLowThreshold) {
                var rises = sendingBytes + size > bufferedAmountLowThreshold;
                if (!rises) {
                    if (buffered < 0) {
                        buffered = userBufferedAmountLocked(id);
                    }
                    rises = buffered + sendingBytes + size > bufferedAmountLowThreshold;
                }
                if (rises) {
                    aboveThreshold = true;
                    riseOnlySending = true;
                }
            }
            activeSends++;
            sendingBytes += size;
            return (init.ordered() || !acknowledged ? ORDERED : 0) | id;
        } finally {
            lock.unlock();
        }
    }

    /// Ends a send started by [#beginSend(int, boolean, boolean)], counting the message when it was sent, and wakes a reset
    /// waiting in [#awaitNoSends()]. A send that gave up takes back the rise above the threshold that only unsent
    /// messages recorded, so no [DataChannelEvent.BufferedAmountLow] follows for it. A sent message is in the
    /// stream's send queue behind any control message queued before it; an empty one is the placeholder byte
    /// [#bufferedAmount()] leaves out.
    ///
    /// @param size the message size passed to [#beginSend(int, boolean, boolean)]
    /// @param sent the size of the sent message, or `-1` when the send gave up
    private void endSend(int size, int sent) {
        var placeholder = false;
        lock.lock();
        try {
            sendingBytes -= size;
            if (sent > 0) {
                riseOnlySending = false;
            } else if (sent < 0 && riseOnlySending && state != DataChannelState.CLOSED
                    && userBufferedAmountLocked(id) + sendingBytes <= bufferedAmountLowThreshold) {
                // No message that recorded the rise joined the stream, so there is no fall to report
                aboveThreshold = false;
                riseOnlySending = false;
            }
            if (sent >= 0) {
                messagesSent++;
                bytesSent += sent;
                if (state != DataChannelState.CLOSED) {
                    if (sent == 0) {
                        addUncountedLocked(1);
                        placeholder = true;
                    } else {
                        streamBytesQueued += sent;
                        streamBufferedBound += sent;
                    }
                }
            }
            if (--activeSends == 0) {
                changed.signalAll();
            }
        } finally {
            lock.unlock();
        }
        if (placeholder) {
            rearmBufferedAmountLow();
        }
    }

    /// {@return whether no send is between its state check and the association taking its message}; once the channel
    /// is [DataChannelState#CLOSING] no send starts, so a `true` stays true
    boolean sendsSettled() {
        lock.lock();
        try {
            return activeSends == 0;
        } finally {
            lock.unlock();
        }
    }

    /// Blocks until no send is between its state check and the association taking its message. Called before the
    /// channel's outgoing stream is reset, once the channel stopped accepting sends, so the reset never discards a
    /// message whose send succeeded and no message joins the stream after the reset.
    ///
    /// @throws InterruptedException if the thread is interrupted while waiting
    void awaitNoSends() throws InterruptedException {
        lock.lock();
        try {
            while (activeSends > 0) {
                changed.await();
            }
        } finally {
            lock.unlock();
        }
    }

    /// Hands an encoded message to the association without waiting, for a send started by
    /// [#beginSend(int, boolean, boolean)].
    ///
    /// @param slot    the result of [#beginSend(int, boolean, boolean)]
    /// @param encoded the message
    /// @throws DataChannelBufferFullException if the association's send buffer is full
    /// @throws IOException                    if the association refuses the message or fails
    private void transmitNow(long slot, Encoded encoded) throws IOException {
        boolean accepted;
        try {
            accepted = transport.trySendMessage((int) slot, encoded.ppid(), encoded.payload(), (slot & ORDERED) != 0,
                    init, 0);
        } catch (SctpTransportException exception) {
            throw closedIfStopped(exception);
        } catch (InterruptedException exception) {
            // Never thrown without a wait; keep the interrupt for the caller
            Thread.currentThread().interrupt();
            throw new java.io.InterruptedIOException("interrupted while sending");
        }
        if (!accepted) {
            throw new DataChannelBufferFullException("the association's send buffer is full");
        }
    }

    /// Records that this side's `DATA_CHANNEL_OPEN` or `DATA_CHANNEL_ACK` joined the stream's send queue, so
    /// [#bufferedAmount()] leaves its bytes out while they wait there.
    ///
    /// @param bytes the size of the encoded message
    void onControlQueued(int bytes) {
        lock.lock();
        try {
            if (state == DataChannelState.CLOSED) {
                return;
            }
            addUncountedLocked(bytes);
        } finally {
            lock.unlock();
        }
        rearmBufferedAmountLow();
    }

    /// Records that `bytes` the W3C `bufferedAmount` does not count joined the stream's send queue, behind
    /// everything queued before them; the caller holds [#lock].
    private void addUncountedLocked(int bytes) {
        uncounted.addLast(new UncountedRange(streamBytesQueued, bytes));
        uncountedBytes += bytes;
        streamBytesQueued += bytes;
        streamBufferedBound += bytes;
    }

    /// {@return the user data waiting in the stream's send queue: its buffered bytes less what is left of the DCEP
    /// message and of the empty messages' placeholders queued on it}
    ///
    /// The caller holds [#lock]. The queue drains from its head, so the bytes it has drained are the first
    /// [#streamBytesQueued] less the buffered ones; the ranges of [#uncounted] wholly before that point are gone, and
    /// of the first one left only its part beyond it waits. A range once drained past is forgotten: the bytes before
    /// the queue's head never come back, even when the association rewinds a partly sent message.
    ///
    /// @param streamId the channel's stream
    private long userBufferedAmountLocked(int streamId) {
        var buffered = transport.bufferedAmount(streamId);
        streamBufferedBound = buffered;
        return Math.max(0, buffered - uncountedWaitingLocked(buffered));
    }

    /// {@return the bytes of the DCEP message and of the empty messages' placeholders still waiting in the stream's
    /// send queue, which holds `buffered` bytes}; the caller holds [#lock]
    ///
    /// The stream's buffered amount falls to a threshold plus these bytes no later than the [#bufferedAmount()] falls
    /// to that threshold, so a wait on the stream for the first is never late for the second. They only shrink while
    /// nothing joins the queue, so a wait that ends with them smaller is repeated for the lower stream amount.
    ///
    /// @param buffered the stream's buffered amount
    private long uncountedWaitingLocked(long buffered) {
        if (uncountedBytes == 0) {
            return 0;
        }
        var drained = streamBytesQueued - buffered;
        var head = uncounted.peekFirst();
        while (head != null && head.end() <= drained) {
            uncounted.pollFirst();
            uncountedBytes -= head.length();
            head = uncounted.peekFirst();
        }
        if (head == null) {
            return 0;
        }
        return uncountedBytes - Math.max(0, drained - head.start());
    }

    /// {@return the stream's buffered amount at which the [#bufferedAmount()] is `amount`: `amount` plus the
    /// uncounted bytes still waiting on the stream}
    ///
    /// @param streamId the channel's stream
    /// @param amount   the [#bufferedAmount()] to translate
    private long streamAmountFor(int streamId, long amount) {
        lock.lock();
        try {
            return amount + uncountedWaitingLocked(transport.bufferedAmount(streamId));
        } finally {
            lock.unlock();
        }
    }

    /// {@return the threshold of the stream's buffered amount that [DataChannelEvent.BufferedAmountLow] is raised at:
    /// the [#bufferedAmountLowThreshold()] plus the uncounted bytes still waiting on the stream}, so the event is not
    /// held back by bytes [#bufferedAmount()] leaves out; the association applies it to the stream
    long streamBufferedAmountLowThreshold() {
        lock.lock();
        try {
            if (id < 0 || (state != DataChannelState.OPEN && state != DataChannelState.CLOSING)) {
                return bufferedAmountLowThreshold;
            }
            return bufferedAmountLowThreshold + uncountedWaitingLocked(transport.bufferedAmount(id));
        } finally {
            lock.unlock();
        }
    }

    /// A range of the stream's send queue the W3C `bufferedAmount` does not count.
    ///
    /// @param start  its first byte, as a position in [#streamBytesQueued]
    /// @param length its bytes
    private record UncountedRange(long start, int length) {
        /// {@return the position just past the range}
        long end() {
            return start + length;
        }
    }

    /// Raises [DataChannelEvent.BufferedAmountLow]: the association saw this channel's buffered amount fall from above
    /// its threshold to at or below it. A fall the [#bufferedAmount()] did not make from above the threshold raises
    /// nothing: one that only drained a `DATA_CHANNEL_OPEN`, a `DATA_CHANNEL_ACK` or the placeholder of an empty
    /// message, which the W3C `bufferedAmount` never counts.
    ///
    /// The stream's threshold counts the uncounted bytes that waited when it was applied; when some of them drained
    /// since, the stream reached it with the [#bufferedAmount()] still above the threshold, and the stream's threshold
    /// is lowered to what now waits instead.
    void onBufferedAmountLow() {
        if (!raiseBufferedAmountLowIfLow(false)) {
            rearmBufferedAmountLow();
        }
        var view = datagramView;
        if (view != null) {
            view.onBufferedAmountLow();
        }
    }

    /// Applies the [#streamBufferedAmountLowThreshold()] to the stream again, after the uncounted bytes waiting on it
    /// changed, then raises [DataChannelEvent.BufferedAmountLow] if the [#bufferedAmount()] fell to the threshold
    /// before the stream's threshold changed. Called without [#lock].
    private void rearmBufferedAmountLow() {
        transport.applyBufferedAmountLowThreshold(this);
        raiseBufferedAmountLowIfLow(true);
    }

    /// Raises [DataChannelEvent.BufferedAmountLow] if the [#bufferedAmount()] rose above the threshold since the last
    /// one and is now at or below it.
    ///
    /// @param countSending whether the sends the association has not taken yet count, so a rise they recorded is
    ///                     reported only once their messages drained, not before they join the stream
    /// @return `false` when the amount rose above the threshold and is still above it, so the event is still due
    private boolean raiseBufferedAmountLowIfLow(boolean countSending) {
        lock.lock();
        try {
            if (state == DataChannelState.CLOSED || !aboveThreshold) {
                return true;
            }
            var pending = countSending ? sendingBytes : 0;
            if (id >= 0 && userBufferedAmountLocked(id) + pending > bufferedAmountLowThreshold) {
                return false;
            }
            aboveThreshold = false;
            riseOnlySending = false;
            publishLocked(new DataChannelEvent.BufferedAmountLow());
            return true;
        } finally {
            lock.unlock();
        }
    }

    private DataChannelMessage takeLocked() {
        var message = inbox.pollFirst();
        inboxBytes -= message.cost();
        transport.onReceiveTaken(message.cost());
        releaseIfDoneLocked();
        changed.signalAll();
        return message.message();
    }

    private boolean awaitBufferedAmountLow(long timeoutNanos) throws InterruptedException {
        var deadline = System.nanoTime() + timeoutNanos;
        var remaining = timeoutNanos;
        long threshold = -1;
        var target = Long.MAX_VALUE;
        while (true) {
            int streamId;
            long next;
            lock.lock();
            try {
                if (state == DataChannelState.CLOSED || id < 0) {
                    return true;
                }
                if (threshold < 0) {
                    threshold = bufferedAmountLowThreshold;
                }
                var buffered = transport.bufferedAmount(id);
                var waiting = uncountedWaitingLocked(buffered);
                if (buffered - waiting <= threshold) {
                    return true;
                }
                streamId = id;
                next = threshold + waiting;
            } finally {
                lock.unlock();
            }
            // The stream reached the last target with no uncounted byte draining meanwhile, so the amount was low
            // then, or the association ended
            if (next >= target) {
                return true;
            }
            target = next;
            if (remaining <= 0 || !transport.awaitBufferedAmount(streamId, target, remaining)) {
                return false;
            }
            if (timeoutNanos != Long.MAX_VALUE) {
                remaining = deadline - System.nanoTime();
            }
        }
    }

    private boolean awaitOpen(long timeoutNanos) throws IOException, InterruptedException {
        var remaining = timeoutNanos;
        lock.lock();
        try {
            while (state == DataChannelState.CONNECTING) {
                if (remaining <= 0) {
                    return false;
                }
                if (timeoutNanos == Long.MAX_VALUE) {
                    changed.await();
                } else {
                    remaining = changed.awaitNanos(remaining);
                }
            }
            if (state != DataChannelState.OPEN) {
                throw new ClosedChannelException();
            }
            return true;
        } finally {
            lock.unlock();
        }
    }

    private static long nanos(Duration timeout) {
        return Timeouts.nanos(timeout);
    }
}
