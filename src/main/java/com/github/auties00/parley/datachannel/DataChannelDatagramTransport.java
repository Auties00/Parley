package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.cc.CongestionSignal;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongConsumer;

/// A [DataChannel] seen as a [DatagramTransport]: each message of one payload protocol identifier is one datagram,
/// pushed to a [PacketReceiver] as it arrives, and each datagram sent is one message.
///
/// The view carries any datagram protocol over a data channel, such as RTP and RTCP tunnelled through a relay that
/// speaks only SCTP, a STUN dialect, or the packets of a test rig, and fits under every Parley layer that runs over a
/// [DatagramTransport]. An unordered channel without retransmissions gives datagram semantics on the wire too:
///
/// {@snippet lang = java :
/// var channel = sctp.createDataChannel("media", DataChannelInit.reliable()
///         .withNegotiatedId(0).withOrdered(false).withMaxRetransmits(0));
/// var carrier = channel.asDatagramTransport(53); // the binary payload protocol identifier
/// carrier.setReceiver((packet, arrivalNanos) -> media.handle(packet));
/// carrier.send(packet);
/// }
///
/// # Receiving
///
/// The view takes every message of the channel: one carrying its payload protocol identifier is handed to the
/// receiver, one carrying another, or arriving while no receiver is set, is dropped and counted in
/// [#droppedReceives()]. The datagram is a writable heap buffer positioned at its first byte, the view's own copy of
/// the message (the association hands messages out read-only), lent to the receiver for the duration of the call as
/// [PacketReceiver] says: the receiver may modify it in place, as an SRTP layer decrypting does, and copies what it
/// keeps. The copy goes into a buffer the view reuses for the next message, so receiving allocates nothing. Messages
/// never wait in the channel, so the channel's receive bounds and [DataChannel#receive()] do not apply. The arrival
/// time passed with each datagram is when the association completed the message, read from the association's
/// [SctpConfig#clock()] on the thread that pushed the last lower-layer datagram in. A configuration built with
/// [SctpConfig#withRuntime(com.github.auties00.parley.net.ParleyRuntime)] holds the runtime's clock, so layers above
/// that share the runtime, such as an RTP session built on it, can compare the arrival with their own readings.
///
/// Messages the association kept for the channel before it could receive them (that arrived before a negotiated
/// channel was created, or while the stream's previous channel was closing) reach the receiver too, in order and
/// before any later message, when they carry the view's payload protocol identifier.
///
/// # Sending
///
/// [#send(ByteBuffer)] never blocks and never fails on a full buffer: a datagram the channel's send buffer, or the
/// association's, has no room for is dropped and counted in [#droppedSends()], as a full socket buffer drops a UDP
/// datagram, and so is one sent while the channel is still [DataChannelState#CONNECTING]. Each datagram is copied once
/// into the message the association takes over, so the caller may reuse its buffer at once. The bytes waiting in the
/// channel's send buffer are the sender's backpressure signal: a listener set with
/// [#setBufferedAmountListener(LongConsumer)] is told the channel's [DataChannel#bufferedAmount()] after every
/// datagram the view sends or drops, on the sending thread, and when the amount falls to the channel's
/// [DataChannel#bufferedAmountLowThreshold()], on the association's thread. A [CongestionSignal] set with
/// [#setCongestionSignal(CongestionSignal, MonotonicClock)], such as the congestion controller of the RTP session that
/// sends through the view, is told the same amount at the same moments through
/// [CongestionSignal#onSendBufferLevel(long, long)], so a controller that acts on that report sees the data
/// channel's backlog build before any RTP feedback reports it. The built-in estimator,
/// [com.github.auties00.parley.cc.CongestionController#gcc(com.github.auties00.parley.cc.CongestionConfig)], ignores
/// the report: only a controller of the application's own that implements it, such as one for a path whose
/// bottleneck is the send buffer, acts on it.
///
/// {@snippet lang = java :
/// var carrier = channel.asDatagramTransport(53);
/// // a custom controller of the RTP session over the carrier, and the clock of the configuration it was built from
/// carrier.setCongestionSignal(controller, config.clock());
/// }
///
/// # Threading
///
/// The view is safe for use by several threads at once. The receiver is called on the association's delivery thread,
/// which is the thread the DTLS transport received the packet on, one datagram at a time and in the order the
/// association delivers them; it shares that thread with the association's acknowledgements and with every other
/// channel of the association, so it must not block.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8831.html RFC 8831: WebRTC Data Channels
public final class DataChannelDatagramTransport implements DatagramTransport {
    private static final System.Logger LOGGER = ContextLogger.of(DataChannelDatagramTransport.class);

    /// The listener told of the buffered amount until the application sets one: it ignores it.
    private static final LongConsumer NO_LISTENER = _ -> {
    };

    /// A congestion signal and the clock its reports are stamped with, swapped as one so a report never pairs a
    /// signal with another signal's clock.
    ///
    /// @param signal the signal
    /// @param clock  the clock of the signal's controller
    private record SignalBinding(CongestionSignal signal, MonotonicClock clock) {
    }

    /// The binding until the application sets a signal: nothing is told.
    private static final SignalBinding NO_SIGNAL = new SignalBinding(CongestionSignal.none(), MonotonicClock.system());

    /// The largest message whose copy goes into the reused receive buffer, which never grows past it: a larger one is
    /// copied into a buffer of its own.
    static final int MAX_RECEIVE_SCRATCH = 64 * 1024;

    private final DataChannel channel;
    private final long ppid;

    /// The receiver of the datagrams, `null` until one is set.
    private volatile PacketReceiver receiver;

    /// The listener of the buffered amount; [#NO_LISTENER] until one is set.
    private volatile LongConsumer bufferedAmountListener;

    /// The congestion signal told of the buffered amount; [#NO_SIGNAL] until one is set.
    private volatile SignalBinding congestionSignal;

    /// The array received messages are copied into, reused for the next one; only the delivery thread touches it.
    private byte[] scratch;

    /// The writable view of [#scratch] lent to the receiver; only the delivery thread touches it.
    private ByteBuffer scratchView;

    /// Whether the view already told the channel that the peer has it, which the first message received proves; only
    /// the delivery thread touches it.
    private boolean acknowledged;

    /// Whether the reused buffer is lent to the receiver; only the delivery thread touches it. A receiver whose send
    /// comes straight back to this view, as over a path that delivers on the sending thread, reaches it again
    /// meanwhile, and that datagram gets a buffer of its own.
    private boolean lent;

    /// Whether [#close()] ran, after which no receiver call starts.
    private volatile boolean closed;

    private final AtomicLong datagramsSent;
    private final AtomicLong droppedSends;
    private final AtomicLong datagramsReceived;
    private final AtomicLong droppedReceives;

    /// Creates the view of `channel`.
    ///
    /// @param channel the channel, which delivers to the view from now on
    /// @param ppid    the payload protocol identifier, `0` to `0xFFFFFFFF`
    DataChannelDatagramTransport(DataChannel channel, long ppid) {
        this.channel = channel;
        this.ppid = ppid;
        this.bufferedAmountListener = NO_LISTENER;
        this.congestionSignal = NO_SIGNAL;
        this.scratch = new byte[1500];
        this.scratchView = ByteBuffer.wrap(scratch);
        this.datagramsSent = new AtomicLong();
        this.droppedSends = new AtomicLong();
        this.datagramsReceived = new AtomicLong();
        this.droppedReceives = new AtomicLong();
    }

    /// {@return the channel the view sends and receives on}
    public DataChannel channel() {
        return channel;
    }

    /// {@return the payload protocol identifier of the messages the view sends and receives, `0` to `0xFFFFFFFF`}
    public long payloadProtocol() {
        return ppid;
    }

    /// Sends the remaining bytes of `datagram` as one message on the channel, or drops it when the channel's or the
    /// association's send buffer has no room for it or the channel is still [DataChannelState#CONNECTING].
    ///
    /// The bytes are copied, so the buffer may be reused once the call returns; its position is not changed. The call
    /// never blocks.
    ///
    /// @param datagram the datagram, `1` to [#maxDatagramSize()] bytes
    /// @throws ClosedChannelException   if the channel is [DataChannelState#CLOSING] or [DataChannelState#CLOSED]
    /// @throws IllegalArgumentException if the datagram is empty, which SCTP cannot carry, or larger than
    ///                                  [#maxDatagramSize()]
    /// @throws IOException              if the association refuses the message or fails
    @Override
    public void send(ByteBuffer datagram) throws IOException {
        Objects.requireNonNull(datagram, "datagram");
        var sent = channel.sendDatagram(datagram, ppid);
        if (sent) {
            datagramsSent.incrementAndGet();
        } else {
            droppedSends.incrementAndGet();
        }
        notifyBufferedAmount();
    }

    /// Sets the receiver of incoming datagrams, replacing the previous one; datagrams that arrive while none is set
    /// are dropped and counted in [#droppedReceives()].
    ///
    /// @param receiver the receiver, called on the association's delivery thread; it must not block
    @Override
    public void setReceiver(PacketReceiver receiver) {
        this.receiver = Objects.requireNonNull(receiver, "receiver");
    }

    /// Sets the listener of the channel's buffered amount, replacing the previous one.
    ///
    /// The listener is called with [DataChannel#bufferedAmount()] after each datagram the view sends or drops, on the
    /// sending thread, and when the amount falls to the channel's [DataChannel#bufferedAmountLowThreshold()], on the
    /// association's thread. It runs with no lock held but on threads that carry traffic, so it must not block; an
    /// exception it throws is logged.
    ///
    /// @param listener the listener
    public void setBufferedAmountListener(LongConsumer listener) {
        this.bufferedAmountListener = Objects.requireNonNull(listener, "listener");
    }

    /// Sets the congestion signal told of the channel's buffered amount, replacing the previous one; the same
    /// signal again with another clock replaces the clock.
    ///
    /// The signal's [CongestionSignal#onSendBufferLevel(long, long)] is called with [DataChannel#bufferedAmount()]
    /// and the time `clock` reads, at the moments the listener of [#setBufferedAmountListener(LongConsumer)] is: after
    /// each datagram the view sends or drops, on the sending thread, and when the amount falls to the channel's
    /// [DataChannel#bufferedAmountLowThreshold()], on the association's thread. It runs with no lock held but on
    /// threads that carry traffic, so it must not block; an exception it throws is logged. [CongestionSignal#none()]
    /// turns the reports off. A signal that does not implement the report ignores it, as the built-in estimator does.
    ///
    /// @param signal the signal, such as the [com.github.auties00.parley.cc.CongestionController] of the RTP
    ///               session that sends through the view
    /// @param clock  the clock the reports are stamped with, the controller's: the clock of the
    ///               [com.github.auties00.parley.cc.CongestionConfig] it was created from
    public void setCongestionSignal(CongestionSignal signal, MonotonicClock clock) {
        Objects.requireNonNull(signal, "signal");
        Objects.requireNonNull(clock, "clock");
        this.congestionSignal = signal == CongestionSignal.none() ? NO_SIGNAL : new SignalBinding(signal, clock);
    }

    /// {@return the largest datagram the view sends: the channel's [DataChannel#maxMessageSize()], the negotiated
    /// `max-message-size`, capped at `Integer.MAX_VALUE`}
    @Override
    public int maxDatagramSize() {
        return (int) Math.min(Integer.MAX_VALUE, channel.maxMessageSize());
    }

    /// Closes the channel, as [DataChannel#close()] does: every datagram the association delivers after this method
    /// returns is dropped, though a delivery already under way on the delivery thread may still reach the receiver,
    /// and the channel's close goes on in the background. Idempotent.
    @Override
    public void close() {
        closed = true;
        channel.close();
    }

    /// {@return the datagrams sent so far}
    public long datagramsSent() {
        return datagramsSent.get();
    }

    /// {@return the datagrams dropped on send because a send buffer had no room or the channel was still connecting}
    public long droppedSends() {
        return droppedSends.get();
    }

    /// {@return the datagrams handed to the receiver so far}
    public long datagramsReceived() {
        return datagramsReceived.get();
    }

    /// {@return the messages dropped on receive because they carried another payload protocol identifier, or arrived
    /// while no receiver was set}
    public long droppedReceives() {
        return droppedReceives.get();
    }

    @Override
    public String toString() {
        return "DataChannelDatagramTransport[channel=" + channel.label() + ", ppid=" + ppid + "]";
    }

    /// Tells the listener of the buffered amount, if any, the channel's amount now; called on the association's
    /// thread when the amount fell to the channel's threshold.
    void onBufferedAmountLow() {
        notifyBufferedAmount();
    }

    /// Tells the listener of the buffered amount and the congestion signal, when either is set, the channel's amount
    /// now, read once for both.
    private void notifyBufferedAmount() {
        var listener = bufferedAmountListener;
        var binding = congestionSignal;
        if (listener == NO_LISTENER && binding == NO_SIGNAL) {
            return;
        }
        var amount = channel.bufferedAmount();
        if (listener != NO_LISTENER) {
            try {
                listener.accept(amount);
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(System.Logger.Level.WARNING)) {
                    LOGGER.log(System.Logger.Level.WARNING, "a buffered amount listener failed", exception);
                }
            }
        }
        if (binding != NO_SIGNAL) {
            try {
                binding.signal().onSendBufferLevel(amount, binding.clock().nanos());
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(System.Logger.Level.WARNING)) {
                    LOGGER.log(System.Logger.Level.WARNING, "a congestion signal failed", exception);
                }
            }
        }
    }

    /// Hands one message of the channel to the receiver, on the association's delivery thread.
    ///
    /// @param messagePpid  the message's payload protocol identifier
    /// @param payload      the message, read-only, between its position and limit; its position is not changed
    /// @param arrivalNanos when the association completed the message, on its clock
    void deliver(long messagePpid, ByteBuffer payload, long arrivalNanos) {
        if (!acknowledged) {
            acknowledged = true;
            channel.onAcknowledged();
        }
        var current = receiver;
        if (messagePpid != ppid || current == null || closed || channel.isClosed()) {
            droppedReceives.incrementAndGet();
            return;
        }
        var length = payload.remaining();
        ByteBuffer view;
        if (lent) {
            view = ByteBuffer.allocate(length);
        } else if (length <= scratch.length) {
            view = scratchView;
        } else if (length <= MAX_RECEIVE_SCRATCH) {
            scratch = new byte[Math.min(MAX_RECEIVE_SCRATCH, Math.max(length, scratch.length * 2))];
            scratchView = ByteBuffer.wrap(scratch);
            view = scratchView;
        } else {
            view = ByteBuffer.allocate(length);
        }
        payload.get(payload.position(), view.array(), 0, length);
        view.limit(length).position(0);
        var reused = view == scratchView;
        lent |= reused;
        try {
            handOff(current, view, arrivalNanos);
        } finally {
            if (reused) {
                lent = false;
                view.clear();
            }
        }
    }

    /// Lends one datagram to the receiver, counting it and isolating a receiver that throws.
    private void handOff(PacketReceiver current, ByteBuffer datagram, long arrivalNanos) {
        datagramsReceived.incrementAndGet();
        try {
            current.receive(datagram, arrivalNanos);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(System.Logger.Level.WARNING)) {
                LOGGER.log(System.Logger.Level.WARNING, "a data channel datagram receiver failed", exception);
            }
        }
    }

    /// Hands a message the association kept for the channel, such as one that arrived before the channel's stream was
    /// free, to the receiver as [#deliver(long, ByteBuffer, long)] does, with the payload protocol identifier and the
    /// arrival time it came with, in a buffer of its own: it may run on a thread other than the delivery, so it leaves
    /// the reused buffer alone. The association hands kept messages over before it delivers any later one, so the
    /// receiver still sees one datagram at a time.
    ///
    /// @param message the message
    void deliverDecoded(ReceivedMessage message) {
        var current = receiver;
        if (message.ppid() != ppid || current == null || closed || channel.isClosed()) {
            droppedReceives.incrementAndGet();
            return;
        }
        var datagram = switch (message.message()) {
            case DataChannelMessage.Binary binary -> ByteBuffer.wrap(binary.toByteArray());
            case DataChannelMessage.Text(var text) -> ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8));
        };
        handOff(current, datagram, message.arrivalNanos());
    }
}
