package com.github.auties00.parley.transport;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/// A [DatagramTransport] over one UDP endpoint to a remote address without ICE, for peers that signal a fixed media
/// address: SDES (`RTP/SAVP`) and DTLS-SRTP without ICE.
///
/// With latching on, the remote address follows the source of the last packet a higher layer confirmed as
/// authentic ([#confirmSource()], called from within a receiver), which lets media cross a NAT the peer is behind
/// (symmetric RTP); an unauthenticated packet never moves it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc4961.html RFC 4961: Symmetric RTP / RTP Control Protocol (RTCP)
final class UdpPath implements DatagramTransport {
    private static final System.Logger LOGGER = ContextLogger.of(UdpPath.class);

    /// The diagnostic context of the path, captured when it is created.
    private final LogContext logContext = LogContext.current();

    /// The size budget of a datagram, the 1200 bytes WebRTC stacks assume cross any path.
    static final int MAX_DATAGRAM = 1200;

    /// The receive buffer size, the largest UDP payload, so no datagram is cut: a higher layer sees its real length
    /// and drops an oversized one as malformed instead of handling its prefix.
    private static final int RECEIVE_BUFFER = 0x10000;


    /// A receiver that drops everything.
    private static final PacketReceiver DISCARD = (packet, arrivalNanos) -> {
    };

    /// The endpoint.
    private final DatagramEndpoint endpoint;

    /// The clock of arrival times.
    private final MonotonicClock clock;

    /// The callback for a fatal read failure.
    private final Consumer<IOException> failureHandler;

    /// The receiver.
    private volatile PacketReceiver receiver = DISCARD;

    /// The remote address, `null` before it is set.
    private volatile InetSocketAddress remote;

    /// Whether the remote address follows authenticated sources.
    private volatile boolean latching;

    /// Whether only datagrams from the remote address are delivered.
    private volatile boolean strict;

    /// Whether the path is closed, by [#close()] or by a read failure.
    private volatile boolean closed;

    /// Whether the endpoint was closed, which happens once whichever of [#close()] and a read failure comes first.
    private final AtomicBoolean endpointClosed = new AtomicBoolean();

    /// The read failure that ended the path, or `null` while it reads or after a plain [#close()].
    private volatile IOException failure;

    /// The thread delivering datagrams, the only one [#confirmSource()] acts on; set by the reader thread before its
    /// first delivery.
    private volatile Thread deliveringThread;

    /// The source of the datagram being delivered while latching is on, else `null`; written and read only on
    /// [#deliveringThread].
    private InetSocketAddress deliveringSource;

    /// Creates a path and starts its reader thread.
    ///
    /// @param endpoint       the bound endpoint
    /// @param clock          the clock of arrival times
    /// @param threadFactory  the factory of the reader thread
    /// @param failureHandler called once when reading fails before the path was closed, after the path closed its
    ///                       endpoint
    /// @throws IllegalStateException if `threadFactory` refuses the reader thread; `endpoint` is left open
    UdpPath(DatagramEndpoint endpoint, MonotonicClock clock, ThreadFactory threadFactory,
            Consumer<IOException> failureHandler) {
        this.endpoint = endpoint;
        this.clock = clock;
        this.failureHandler = failureHandler;
        var thread = threadFactory.newThread(logContext.bind(this::readLoop));
        if (thread == null) {
            throw new IllegalStateException("the thread factory refused the UDP reader thread");
        }
        thread.start();
    }

    /// Sets the remote address.
    ///
    /// @param remote   the address
    /// @param latching whether authenticated packets from another source move it
    /// @param strict   whether datagrams from other sources are dropped before any processing
    void connect(InetSocketAddress remote, boolean latching, boolean strict) {
        this.remote = Objects.requireNonNull(remote, "remote cannot be null");
        this.latching = latching;
        this.strict = strict;
    }

    /// Moves the remote address to the source of the datagram being delivered, when latching is on; called by a
    /// receiver once the datagram authenticated.
    void confirmSource() {
        if (!latching || Thread.currentThread() != deliveringThread) {
            return;
        }
        var source = deliveringSource;
        if (source != null && !source.equals(remote)) {
            remote = source;
        }
    }

    /// {@return the local address}
    InetSocketAddress localAddress() {
        return endpoint.localAddress();
    }

    /// {@return the remote address, or `null` before it is set}
    InetSocketAddress remoteAddress() {
        return remote;
    }

    @Override
    public void send(ByteBuffer datagram) throws IOException {
        var target = remote;
        if (target == null) {
            throw new IllegalStateException("the UDP path has no remote address yet");
        }
        endpoint.send(datagram, target);
    }

    @Override
    public void setReceiver(PacketReceiver receiver) {
        this.receiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    @Override
    public int maxDatagramSize() {
        return MAX_DATAGRAM;
    }

    @Override
    public void close() {
        closed = true;
        closeEndpoint();
    }

    /// Closes the endpoint unless it is closed already.
    private void closeEndpoint() {
        if (endpointClosed.compareAndSet(false, true)) {
            endpoint.close();
        }
    }

    /// {@return the read failure that ended the path, or `null` when it is reading or was closed without one}
    IOException failure() {
        return failure;
    }

    /// Reads datagrams until the path closes.
    private void readLoop() {
        deliveringThread = Thread.currentThread();
        var buffer = ByteBuffer.allocate(RECEIVE_BUFFER);
        while (!closed) {
            InetSocketAddress source;
            try {
                buffer.clear();
                source = endpoint.receive(buffer);
            } catch (IOException exception) {
                var unexpected = !closed;
                closed = true;
                closeEndpoint();
                if (unexpected) {
                    failure = exception;
                    failureHandler.accept(exception);
                }
                return;
            }
            buffer.flip();
            if (source == null || !buffer.hasRemaining()) {
                continue;
            }
            deliver(buffer, source, clock.nanos());
            // the library never interrupts this thread, so an interrupt status is one a receiver left set, which
            // would otherwise make the next receive throw and close the path as if its socket had failed
            Thread.interrupted();
        }
    }

    /// Hands one received datagram to the receiver, unless strict mode drops its source; called on the delivering
    /// thread.
    ///
    /// Only while latching is on does the delivery record its source for [#confirmSource()]; a receiver confirms on
    /// the same thread, so a plain field read there sees it, and nothing is allocated per datagram.
    void deliver(ByteBuffer datagram, InetSocketAddress source, long arrival) {
        var target = remote;
        if (target == null || (strict && !source.equals(target))) {
            return;
        }
        var latchingSource = latching ? source : null;
        deliveringSource = latchingSource;
        try {
            receiver.receive(datagram, arrival);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "a media receiver failed", exception);
            }
        } finally {
            if (latchingSource != null) {
                deliveringSource = null;
            }
        }
    }
}
