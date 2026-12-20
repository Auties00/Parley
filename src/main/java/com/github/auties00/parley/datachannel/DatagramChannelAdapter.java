package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.bytes.OwnedPacketReceiver;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.sctp.PacketReceiver;
import com.github.auties00.sctp.PushPacketTransport;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.ArrayDeque;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/// Presents a [DatagramTransport] (the DTLS application data) as the [PushPacketTransport] the SCTP socket runs over:
/// each received datagram is pushed into the socket on the transport's receiving thread, which feeds it to the
/// association, writes the acknowledgement it answers with and hands the messages it completes to their channels,
/// with no thread in between. A datagram reaches the socket without a copy when the transport hands its buffer over
/// (the DTLS application data does, through [OwnedPacketReceiver]) and copied once out of a buffer the transport only
/// lends otherwise; each packet the socket sends is passed down without a copy.
///
/// The datagrams that arrive before the socket starts, such as the peer's `INIT` when the peer started first, are
/// kept up to [#EARLY_CAPACITY] and pushed in, in order, when it starts; beyond that they are dropped, as a full socket
/// buffer would, and SCTP retransmits them. A packet the transport fails to send while it is open, as a UDP socket
/// short of buffer space, a route that changed under it, a full ICE-TCP queue or a moment with no selected candidate
/// pair, is lost the same way and retransmitted by SCTP; only a closed transport or a packet too large for a DTLS
/// record fails the write, which ends the association. Closing the adapter stops it from receiving or sending and tells the
/// socket the transport ended, without closing the transport, which belongs to the DTLS layer, and without touching
/// the transport's receiver: another adapter may own it by then, as when a new association replaced this one on the
/// same path, and a closed adapter's receiver drops every datagram until the transport is given another one.
final class DatagramChannelAdapter implements PushPacketTransport {
    private static final System.Logger LOGGER = ContextLogger.of(DatagramChannelAdapter.class);

    /// The most datagrams kept until the socket starts.
    static final int EARLY_CAPACITY = 64;

    private final DatagramTransport transport;

    /// Guards [#early], [#starting] and the hand-over to [#socket], so the datagrams kept before the socket started
    /// reach it before any that arrive later; never held while a datagram is pushed into the socket.
    private final ReentrantLock startLock;

    /// The datagrams received before the socket started, with their arrival times; guarded by [#startLock], `null`
    /// once it started.
    private ArrayDeque<Early> early;

    /// The arrival time of the datagram last pushed into the socket, on the clock of the transport below; written
    /// before each push, so the messages the push completes, which the socket hands out on the pushing thread before
    /// it returns, take it as theirs.
    private volatile long arrivalNanos;

    /// The socket's receiver, `null` until the socket starts; written with [#startLock] held.
    private volatile PacketReceiver socket;

    /// Whether [#start(PacketReceiver)] was called; guarded by [#startLock]. While the kept datagrams are pushed into
    /// the socket, which runs without the lock so the socket can write to a transport that delivers synchronously into
    /// another adapter starting at the same time, a datagram that arrives is kept behind them.
    private boolean starting;

    private final AtomicLong droppedDatagrams;

    /// The packets lost because the open transport failed to send them.
    private final AtomicLong failedSends;

    private volatile boolean closed;

    /// Creates an adapter and installs it as the transport's receiver.
    ///
    /// @param transport the datagram transport
    DatagramChannelAdapter(DatagramTransport transport) {
        this.transport = transport;
        this.startLock = new ReentrantLock();
        this.early = new ArrayDeque<>();
        this.droppedDatagrams = new AtomicLong();
        this.failedSends = new AtomicLong();
        transport.setReceiver(new Receiver());
    }

    /// Pushes the datagrams the transport delivers into the socket, taking over the buffers it hands over and copying
    /// those it lends.
    private final class Receiver implements OwnedPacketReceiver {
        @Override
        public void receive(ByteBuffer packet, long arrivalNanos) {
            if (closed || !packet.hasRemaining()) {
                return;
            }
            var bytes = new byte[packet.remaining()];
            packet.duplicate().get(bytes);
            push(ByteBuffer.wrap(bytes), arrivalNanos);
        }

        @Override
        public void receiveOwned(ByteBuffer packet, long arrivalNanos) {
            if (closed || !packet.hasRemaining()) {
                return;
            }
            push(packet, arrivalNanos);
        }

        private void push(ByteBuffer datagram, long arrival) {
            var started = socket;
            if (started != null) {
                DatagramChannelAdapter.this.arrivalNanos = arrival;
                started.receive(datagram);
                return;
            }
            startLock.lock();
            try {
                started = socket;
                if (started == null) {
                    if (early.size() < EARLY_CAPACITY) {
                        early.addLast(new Early(datagram, arrival));
                    } else {
                        droppedDatagrams.incrementAndGet();
                    }
                    return;
                }
            } finally {
                startLock.unlock();
            }
            DatagramChannelAdapter.this.arrivalNanos = arrival;
            started.receive(datagram);
        }
    }

    /// A datagram received before the socket started.
    ///
    /// @param datagram the datagram, owned by the adapter
    /// @param arrival  its arrival time, on the clock of the transport below
    private record Early(ByteBuffer datagram, long arrival) {
    }

    /// {@return the arrival time of the datagram last pushed into the socket, on the clock of the transport below:
    /// for a message the socket hands out, the arrival of the datagram that completed it}
    long arrivalNanos() {
        return arrivalNanos;
    }

    /// Pushes the datagrams kept so far into `receiver`, in order, then every later one as it arrives; tells it the
    /// transport ended at once when the adapter is already closed.
    ///
    /// @param receiver the socket's receiver
    @Override
    public void start(PacketReceiver receiver) {
        startLock.lock();
        try {
            if (socket != null || starting) {
                throw new IllegalStateException("the adapter was already started");
            }
            starting = true;
            while (!early.isEmpty()) {
                var batch = new ArrayDeque<>(early);
                early.clear();
                startLock.unlock();
                try {
                    for (var datagram : batch) {
                        arrivalNanos = datagram.arrival();
                        receiver.receive(datagram.datagram());
                    }
                } finally {
                    startLock.lock();
                }
            }
            early = null;
            socket = receiver;
        } finally {
            startLock.unlock();
        }
        if (closed) {
            receiver.end();
        }
    }

    /// {@return `true`: the transports below queue a datagram they cannot send at once rather than wait}
    @Override
    public boolean sendsWithoutBlocking() {
        return true;
    }

    /// Sends the remaining bytes of `packet` as one datagram, or loses it when the open transport fails to send it.
    ///
    /// A failure of an open transport is transient as far as the association goes (the network may refuse a datagram
    /// for a moment, the selected candidate pair may change), so the packet counts as lost and SCTP retransmits it,
    /// as it would one lost on the network; failing the write instead would end the association, and every data
    /// channel with it, while ICE and DTLS stay connected. A path that failed for good fails the connection below,
    /// which closes the transport.
    ///
    /// @param packet the datagram, read during the call only
    /// @throws ClosedChannelException if the adapter or the transport is closed
    /// @throws IOException            if the transport refuses the datagram as too large for a DTLS record, which
    ///                                no retransmission can send and which the association reports as a failed
    ///                                write rather than an unchecked exception on the thread that wrote it
    @Override
    public void send(ByteBuffer packet) throws IOException {
        if (closed) {
            throw new ClosedChannelException();
        }
        var length = packet.remaining();
        try {
            transport.send(packet);
        } catch (IllegalArgumentException exception) {
            throw new IOException("the DTLS transport refused an SCTP packet of " + length + " bytes", exception);
        } catch (ClosedChannelException exception) {
            throw exception;
        } catch (IOException exception) {
            if (closed) {
                throw new ClosedChannelException();
            }
            failedSends.incrementAndGet();
            if (LOGGER.isLoggable(System.Logger.Level.DEBUG)) {
                LOGGER.log(System.Logger.Level.DEBUG, "an SCTP packet of " + length + " bytes was lost on send", exception);
            }
        }
    }

    /// Stops the adapter and tells a started socket the transport ended. Idempotent; the transport stays open and keeps
    /// its receiver.
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        PacketReceiver started;
        startLock.lock();
        try {
            started = socket;
            if (early != null) {
                early.clear();
            }
        } finally {
            startLock.unlock();
        }
        if (started != null) {
            started.end();
        }
    }

    /// {@return the datagrams dropped because they arrived before the socket started, past [#EARLY_CAPACITY]}
    long droppedDatagrams() {
        return droppedDatagrams.get();
    }

    /// {@return the packets lost because the open transport failed to send them, which SCTP retransmits}
    long failedSends() {
        return failedSends.get();
    }
}
