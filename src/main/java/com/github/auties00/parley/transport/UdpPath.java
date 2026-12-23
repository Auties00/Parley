package com.github.auties00.parley.transport;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/// A [DatagramTransport] over one UDP socket to a remote address without ICE, for peers that signal a fixed media
/// address: SDES (`RTP/SAVP`), DTLS-SRTP without ICE, a relay that hands out its address and keys in signaling, or a
/// test that wires layers together over loopback.
///
/// [#open(NetworkStack,InetSocketAddress,boolean)] binds the socket and starts its reader; [#connect(InetSocketAddress)]
/// names the peer, and nothing is delivered or sent before it is named. Without latching, only datagrams from the
/// named address are delivered. With latching on, datagrams from any source are delivered, and the remote address
/// follows the source of the last one a higher layer confirmed as authentic ([#confirmSource()], called from within
/// the receiver, typically from [SrtpTransport#setAuthenticatedObserver(java.util.function.LongConsumer)]), which
/// lets media cross a NAT the peer is behind (symmetric RTP); an unauthenticated datagram never moves it.
///
/// {@snippet lang = java :
/// var path = UdpPath.open(NetworkStack.system(threads), new InetSocketAddress(0), true);
/// path.connect(peerAddress);
/// var srtp = SrtpTransport.keyed(path, keying, SrtpOptions.DEFAULT);
/// srtp.setAuthenticatedObserver(arrivalNanos -> path.confirmSource());
/// var session = RtpSession.builder(srtp).build();
/// }
///
/// # Threading
///
/// The reader thread delivers every datagram to the receiver, which must not block. The other methods may be called
/// from any thread. [#close()] closes the socket, which ends the reader.
///
/// @spec https://www.rfc-editor.org/rfc/rfc4961.html RFC 4961: Symmetric RTP / RTP Control Protocol (RTCP)
public final class UdpPath implements DatagramTransport {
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

    /// Whether [#connect(InetSocketAddress)] latches, as the path was opened.
    private final boolean latchingOnConnect;

    /// The listeners not yet told of a read failure; each is removed as it is told, so it is told once.
    private final CopyOnWriteArrayList<Consumer<? super IOException>> failureListeners = new CopyOnWriteArrayList<>();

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
        this(endpoint, clock, threadFactory, failureHandler, false);
    }

    /// Creates a path and starts its reader thread.
    ///
    /// @param endpoint          the bound endpoint
    /// @param clock             the clock of arrival times
    /// @param threadFactory     the factory of the reader thread
    /// @param failureHandler    called once when reading fails before the path was closed
    /// @param latchingOnConnect whether [#connect(InetSocketAddress)] latches
    private UdpPath(DatagramEndpoint endpoint, MonotonicClock clock, ThreadFactory threadFactory,
                    Consumer<IOException> failureHandler, boolean latchingOnConnect) {
        this.endpoint = endpoint;
        this.clock = clock;
        this.failureHandler = failureHandler;
        this.latchingOnConnect = latchingOnConnect;
        var thread = threadFactory.newThread(logContext.bind(this::readLoop));
        if (thread == null) {
            throw new IllegalStateException("the thread factory refused the UDP reader thread");
        }
        thread.start();
    }

    /// {@return a path bound to `bind` through `stack`, its reader started from the stack's thread factory, its
    /// arrival times read on the system clock}
    ///
    /// @param stack    the stack the socket is bound through
    /// @param bind     the local address; port `0` for an ephemeral one
    /// @param latching whether the remote address follows the confirmed sources of datagrams
    /// @throws IOException           if the socket cannot be bound
    /// @throws IllegalStateException if the stack's factory refuses the reader thread; the socket is closed then
    public static UdpPath open(NetworkStack stack, InetSocketAddress bind, boolean latching) throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        return open(stack, bind, latching, MonotonicClock.system(),
                ParleyRuntime.roleThreads(stack.threadFactory(), ParleyThreadRole.READER));
    }

    /// {@return a path bound to `bind` through the network stack of `runtime`, its reader started from the
    /// runtime's [ParleyThreadRole#READER] role, its arrival times read on the runtime's clock}
    ///
    /// @param runtime  the runtime
    /// @param bind     the local address; port `0` for an ephemeral one
    /// @param latching whether the remote address follows the confirmed sources of datagrams
    /// @throws IOException           if the socket cannot be bound
    /// @throws IllegalStateException if the factory refuses the reader thread; the socket is closed then
    public static UdpPath open(ParleyRuntime runtime, InetSocketAddress bind, boolean latching) throws IOException {
        Objects.requireNonNull(runtime, "runtime cannot be null");
        var stack = runtime.networkStackOrSystem();
        return open(stack, bind, latching, runtime.clock(), runtime.readerThreads(stack));
    }

    /// Binds and opens a path.
    private static UdpPath open(NetworkStack stack, InetSocketAddress bind, boolean latching, MonotonicClock clock,
                                ThreadFactory readers) throws IOException {
        Objects.requireNonNull(bind, "bind cannot be null");
        var endpoint = stack.bindUdp(bind);
        var holder = new UdpPath[1];
        try {
            var path = new UdpPath(endpoint, clock, readers, exception -> {
                var opened = holder[0];
                if (opened != null) {
                    opened.notifyFailure(exception);
                }
            }, latching);
            holder[0] = path;
            return path;
        } catch (Throwable failure) {
            endpoint.close();
            throw failure;
        }
    }

    /// Names the peer: datagrams go to `remote`, and, without latching, only datagrams from it are delivered. With
    /// latching, datagrams from any source are delivered and the address moves to the source a receiver confirms.
    /// Calling it again names another peer.
    ///
    /// @param remote the peer's address
    /// @throws IllegalArgumentException if `remote` is unresolved
    public void connect(InetSocketAddress remote) {
        Objects.requireNonNull(remote, "remote cannot be null");
        if (remote.isUnresolved()) {
            throw new IllegalArgumentException("remote is unresolved: " + remote);
        }
        connect(remote, latchingOnConnect, !latchingOnConnect);
    }

    /// Adds a listener told, on the reader thread, when the socket can no longer be read before the path was closed;
    /// the path is closed by then.
    ///
    /// Every listener added is told once, so each layer composed over the path, such as a
    /// [TransportAssembly] that follows the path's state and a [MediaTransport] built over it, adds its own and
    /// none replaces another. A listener added after the failure is told at once, on the calling thread. A listener
    /// that throws is logged and stops no other.
    ///
    /// @param listener the listener; added twice, it is told twice
    public void addFailureListener(Consumer<? super IOException> listener) {
        Objects.requireNonNull(listener, "listener cannot be null");
        failureListeners.add(listener);
        var failed = failure;
        if (failed != null) {
            tell(listener, failed);
        }
    }

    /// Removes a listener [#addFailureListener(Consumer)] added, unless it was told already.
    ///
    /// @param listener the listener
    /// @return whether it was removed before it was told
    public boolean removeFailureListener(Consumer<? super IOException> listener) {
        return failureListeners.remove(Objects.requireNonNull(listener, "listener cannot be null"));
    }

    /// Tells every listener not yet told of `exception`.
    private void notifyFailure(IOException exception) {
        for (var listener : failureListeners) {
            tell(listener, exception);
        }
    }

    /// Tells `listener` of `exception` unless another thread told it already: whichever of the reader and the thread
    /// adding it removes it tells it.
    private void tell(Consumer<? super IOException> listener, IOException exception) {
        if (!failureListeners.remove(listener)) {
            return;
        }
        try {
            listener.accept(exception);
        } catch (RuntimeException listenerFailure) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "a UDP path failure listener failed", listenerFailure);
            }
        }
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

    /// Moves the remote address to the source of the datagram being delivered, when latching is on; a receiver calls
    /// it, from within its receive call, once the datagram authenticated. Called on any other thread, or without
    /// latching, it does nothing.
    public void confirmSource() {
        if (!latching || Thread.currentThread() != deliveringThread) {
            return;
        }
        var source = deliveringSource;
        if (source != null && !source.equals(remote)) {
            remote = source;
        }
    }

    /// {@return the local address the socket is bound to}
    public InetSocketAddress localAddress() {
        return endpoint.localAddress();
    }

    /// {@return the remote address, which follows the confirmed sources under latching; empty before
    /// [#connect(InetSocketAddress)]}
    public Optional<InetSocketAddress> remoteAddress() {
        return Optional.ofNullable(remote);
    }

    /// {@return whether the path is closed, by [#close()] or by a read failure}
    public boolean isClosed() {
        return closed;
    }

    /// {@inheritDoc}
    ///
    /// @throws IllegalStateException if no peer was named yet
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

    /// {@return the read failure that ended the path, or empty while it reads or after a plain [#close()]}
    public Optional<IOException> failure() {
        return Optional.ofNullable(failure);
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
