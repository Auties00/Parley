package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.stun.StunMessage;

import java.io.IOException;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;

/// One listening TCP socket shared by the passive ICE-TCP host candidates of many ICE agents, as a server that
/// accepts peers on one port (such as `443`, which firewalls rarely block) needs.
///
/// An agent built with [IceAgent.Builder#tcpMuxes(java.util.List)] gathers its passive TCP host candidates on the
/// mux's port instead of listening on one of its own, one for each address family the mux's socket covers, on the
/// best ranked host address of that family. A socket bound to a host address covers that address; one bound to
/// `0.0.0.0` covers every IPv4 host address, and one bound to `::` every host address of both families, as the
/// dual-stack socket [NetworkStack#system(ThreadFactory)] listens on there accepts both. Each accepted
/// connection must open, within [#FIRST_MESSAGE_TIMEOUT], with a STUN binding request in RFC 4571 framing, as an
/// RFC 6544 active candidate's first check does; the mux hands the connection, that request included, to the agent
/// whose local username fragment opens the request's `USERNAME` attribute, and closes any other connection. The
/// request's cookie is not checked, so agents that read STUN in a
/// [dialect][IceAgent.Builder#stunDialect(com.github.auties00.parley.stun.StunDialect)] with a cookie of its own
/// share a mux with the others.
///
/// The connections still waiting for their first message are bounded, since the port is open to anyone: at most
/// [#MAX_PENDING] in all and [#MAX_PENDING_PER_ADDRESS] from one IP address, a new one beyond either limit closing
/// the oldest waiting one, as the agent's own passive candidates bound the connections no check claimed yet; and a
/// first message longer than [#MAX_FIRST_MESSAGE] bytes, far above any binding request, closes its connection before
/// it is read.
///
/// # Lifecycle
///
/// The application owns the mux: it opens it before the agents that use it and closes it after them. Closing an
/// agent closes only its share; closing the mux closes the listener, and connections already handed on stay open.
///
/// # Threading
///
/// The mux is safe for use by several threads at once. One thread of the stack's factory accepts connections, one
/// closes those whose first message is late, and each waiting connection reads its first message on a thread of its
/// own until it is handed on or closed.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
/// @spec https://www.rfc-editor.org/rfc/rfc4571.html RFC 4571: Framing Real-time Transport Protocol (RTP) and RTP Control Protocol (RTCP) Packets over Connection-Oriented Transport
public final class IceTcpMux implements AutoCloseable {
    private static final Logger LOGGER = System.getLogger(IceTcpMux.class.getName());

    /// How long an accepted connection has to send its first message before it is closed.
    public static final Duration FIRST_MESSAGE_TIMEOUT = Duration.ofSeconds(10);

    /// The most accepted connections an agent's share holds before the agent takes them; one beyond is closed.
    private static final int QUEUE_CAPACITY = 64;

    /// The most accepted connections waiting for their first message at once.
    public static final int MAX_PENDING = 256;

    /// The most accepted connections from one IP address waiting for their first message at once.
    public static final int MAX_PENDING_PER_ADDRESS = 8;

    /// The longest first message accepted, in bytes: a binding request of the longest `USERNAME` (513 bytes) with
    /// every attribute a check carries, both integrity attributes included, stays well under it.
    public static final int MAX_FIRST_MESSAGE = 2048;

    /// The listening socket.
    private final StreamListener listener;

    /// The factory of the accepting and reading threads.
    private final ThreadFactory threads;

    /// The agents' IPv4 shares by local username fragment.
    private final ConcurrentHashMap<String, Share> byUfrag4 = new ConcurrentHashMap<>();

    /// The agents' IPv6 shares by local username fragment.
    private final ConcurrentHashMap<String, Share> byUfrag6 = new ConcurrentHashMap<>();

    /// The accepted connections waiting for their first message, the oldest first; guarded by itself.
    private final LinkedHashSet<Pending> pending = new LinkedHashSet<>();

    /// The most entries of [#pending].
    private final int maxPending;

    /// The most entries of [#pending] from one IP address.
    private final int maxPendingPerAddress;

    /// Whether the mux was closed.
    private volatile boolean closed;

    /// Creates a mux over a listening socket.
    private IceTcpMux(StreamListener listener, ThreadFactory threads, int maxPending, int maxPendingPerAddress) {
        this.listener = listener;
        this.threads = threads;
        this.maxPending = maxPending;
        this.maxPendingPerAddress = maxPendingPerAddress;
    }

    /// Opens the mux's listening socket and starts accepting on it.
    ///
    /// @param stack the network stack that opens the socket and starts the mux's threads
    /// @param local the address and port to listen on; the wildcard address covers every host address of its family
    /// @return the mux
    /// @throws IOException if the socket cannot be opened
    public static IceTcpMux open(NetworkStack stack, InetSocketAddress local) throws IOException {
        return open(stack, local, MAX_PENDING, MAX_PENDING_PER_ADDRESS);
    }

    /// Opens a mux with other bounds on the connections waiting for their first message; for tests.
    static IceTcpMux open(NetworkStack stack, InetSocketAddress local, int maxPending, int maxPendingPerAddress)
            throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        Objects.requireNonNull(local, "local cannot be null");
        var listener = stack.listenTcp(local);
        var mux = new IceTcpMux(listener, stack.threadFactory(), maxPending, maxPendingPerAddress);
        var expirer = stack.threadFactory().newThread(mux::expireLoop);
        var acceptor = expirer == null ? null : stack.threadFactory().newThread(mux::acceptLoop);
        if (acceptor == null) {
            listener.close();
            throw new IOException("the thread factory refused the mux's threads");
        }
        expirer.start();
        acceptor.start();
        return mux;
    }

    /// {@return the number of accepted connections waiting for their first message}; for tests.
    int pendingConnections() {
        synchronized (pending) {
            return pending.size();
        }
    }

    /// {@return the address and port the mux listens on}
    public InetSocketAddress localAddress() {
        return listener.localAddress();
    }

    /// {@return whether the mux's socket accepts the connections made to `address`: its own address, any IPv4
    /// address when it listens on `0.0.0.0`, or any address when it listens on `::`}
    boolean covers(InetAddress address) {
        return IceMuxShare.covers(listener.localAddress().getAddress(), address);
    }

    /// {@return the shares of the address family of `address`, by local username fragment}
    private ConcurrentHashMap<String, Share> byUfrag(InetAddress address) {
        return address instanceof Inet4Address ? byUfrag4 : byUfrag6;
    }

    /// {@return a share of the mux for one passive candidate of an agent: a listener that reports `hostAddress` and
    /// the mux's port as its local address and accepts the agent's connections}
    ///
    /// @param hostAddress the host address of the candidate, one the mux covers
    /// @param ufrag       the agent's current local username fragment
    /// @throws IOException if the mux is closed, or another agent's share already claims `ufrag`
    Share share(InetAddress hostAddress, String ufrag) throws IOException {
        if (closed) {
            throw new IOException("the mux is closed");
        }
        var share = new Share(new InetSocketAddress(hostAddress, listener.localAddress().getPort()));
        share.claim(ufrag);
        return share;
    }

    /// Accepts connections until the mux closes, reading each one's first message on a thread of its own.
    private void acceptLoop() {
        while (!closed) {
            StreamConnection connection;
            try {
                connection = listener.accept();
            } catch (IOException exception) {
                if (closed) {
                    return;
                }
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot accept on the ICE-TCP mux; retrying", exception);
                }
                try {
                    Thread.sleep(50);
                } catch (InterruptedException interrupted) {
                    return;
                }
                continue;
            }
            var waiting = admit(connection);
            if (waiting == null) {
                continue;
            }
            var reader = threads.newThread(() -> classify(waiting));
            if (reader == null) {
                finish(waiting);
                closeQuietly(connection);
                continue;
            }
            reader.start();
        }
    }

    /// Records an accepted connection as waiting for its first message, closing the oldest waiting one from its
    /// address, or the oldest of all, when either bound is reached.
    ///
    /// @return the entry, or `null` when the mux closed meanwhile and the connection was closed
    private Pending admit(StreamConnection connection) {
        var address = connection.remoteAddress().getAddress();
        var entry = new Pending(connection, address, System.nanoTime() + FIRST_MESSAGE_TIMEOUT.toNanos());
        var evicted = new ArrayList<Pending>(2);
        synchronized (pending) {
            if (closed) {
                evicted.add(entry);
            } else {
                Pending oldestFromAddress = null;
                var fromAddress = 0;
                for (var waiting : pending) {
                    if (waiting.address().equals(address)) {
                        if (oldestFromAddress == null) {
                            oldestFromAddress = waiting;
                        }
                        fromAddress++;
                    }
                }
                if (fromAddress >= maxPendingPerAddress) {
                    pending.remove(oldestFromAddress);
                    evicted.add(oldestFromAddress);
                }
                if (pending.size() >= maxPending) {
                    var oldest = pending.iterator();
                    evicted.add(oldest.next());
                    oldest.remove();
                }
                pending.add(entry);
                pending.notifyAll();
            }
        }
        for (var dropped : evicted) {
            if (dropped.done().compareAndSet(false, true)) {
                closeQuietly(dropped.connection());
            }
        }
        return evicted.contains(entry) ? null : entry;
    }

    /// Ends the wait of a connection for its first message.
    ///
    /// @return whether the caller owns the connection now: `false` when it was already closed as late or evicted
    private boolean finish(Pending entry) {
        synchronized (pending) {
            pending.remove(entry);
        }
        return entry.done().compareAndSet(false, true);
    }

    /// Closes the connections whose first message did not arrive within [#FIRST_MESSAGE_TIMEOUT], until the mux
    /// closes; the waiting connections are ordered by deadline, since they all wait as long.
    private void expireLoop() {
        while (true) {
            Pending late;
            synchronized (pending) {
                while (true) {
                    if (closed) {
                        return;
                    }
                    var oldest = pending.isEmpty() ? null : pending.iterator().next();
                    var wait = oldest == null ? FIRST_MESSAGE_TIMEOUT.toNanos() : oldest.deadlineNanos() - System.nanoTime();
                    if (oldest != null && wait <= 0) {
                        pending.remove(oldest);
                        late = oldest;
                        break;
                    }
                    try {
                        pending.wait(Math.max(1, (wait + 999_999) / 1_000_000));
                    } catch (InterruptedException exception) {
                        Thread.interrupted();
                    }
                }
            }
            if (late.done().compareAndSet(false, true)) {
                closeQuietly(late.connection());
            }
        }
    }

    /// Reads the first message of an accepted connection and hands the connection to the agent it names, or closes
    /// it when the message is not a STUN request naming an agent of the mux, is longer than [#MAX_FIRST_MESSAGE], or
    /// does not arrive in time.
    private void classify(Pending entry) {
        var connection = entry.connection();
        try {
            var header = ByteBuffer.allocate(2);
            readFully(connection, header);
            var length = header.getShort(0) & 0xFFFF;
            if (length < StunMessage.HEADER_LENGTH || length > MAX_FIRST_MESSAGE) {
                throw new IOException("not an ICE-TCP check");
            }
            var frame = ByteBuffer.allocate(2 + length).put(header.flip());
            readFully(connection, frame);
            var message = frame.duplicate().position(2);
            var share = IceUdpMux.isStunHeader(message) && (message.getShort(2) & 0x0110) == 0
                    ? byUfrag(entry.address()).get(Objects.requireNonNullElse(IceUdpMux.localUfrag(message), "")) : null;
            if (!finish(entry)) {
                closeQuietly(connection);
                return;
            }
            if (share == null) {
                closeQuietly(connection);
                return;
            }
            share.offer(new PrefixedConnection(connection, frame.flip()));
        } catch (IOException | RuntimeException exception) {
            finish(entry);
            closeQuietly(connection);
        }
    }

    /// Fills a buffer from a connection.
    ///
    /// @throws IOException if the connection ends or fails first
    private static void readFully(StreamConnection connection, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) {
            if (connection.read(buffer) < 0) {
                throw new IOException("the connection ended");
            }
        }
    }

    /// Closes a connection, ignoring a failure.
    private static void closeQuietly(StreamConnection connection) {
        try {
            connection.close();
        } catch (IOException ignored) {
            // the connection is dropped either way
        }
    }

    /// Closes the listening socket; the shares stop receiving connections. Calling it again has no effect.
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        listener.close();
        List<Pending> waiting;
        synchronized (pending) {
            waiting = List.copyOf(pending);
            pending.clear();
            pending.notifyAll();
        }
        for (var entry : waiting) {
            if (entry.done().compareAndSet(false, true)) {
                closeQuietly(entry.connection());
            }
        }
        var shares = new ArrayList<>(byUfrag4.values());
        shares.addAll(byUfrag6.values());
        for (var share : shares) {
            share.close();
        }
    }

    /// An accepted connection waiting for its first message.
    ///
    /// @param connection    the connection
    /// @param address       the IP address it came from
    /// @param deadlineNanos when its first message is late, in `System.nanoTime()` nanoseconds
    /// @param done          set by whoever ends the wait: the reader handing the connection on, or a closer
    private record Pending(StreamConnection connection, InetAddress address, long deadlineNanos, AtomicBoolean done) {
        /// Creates an entry whose wait has not ended.
        Pending(StreamConnection connection, InetAddress address, long deadlineNanos) {
            this(connection, address, deadlineNanos, new AtomicBoolean());
        }

        @Override
        public boolean equals(Object other) {
            return this == other;
        }

        @Override
        public int hashCode() {
            return System.identityHashCode(this);
        }
    }

    /// The share of one passive candidate of an agent: a listener over the mux's socket.
    final class Share implements StreamListener, IceMuxShare {
        /// The address the candidate reports: its host address and the mux's port.
        private final InetSocketAddress localAddress;

        /// The connections waiting for the agent; an empty optional marks the share closed.
        private final ArrayBlockingQueue<java.util.Optional<StreamConnection>> queue =
                new ArrayBlockingQueue<>(QUEUE_CAPACITY + 1);

        /// Whether the share was closed.
        private volatile boolean shareClosed;

        /// Creates a share.
        private Share(InetSocketAddress localAddress) {
            this.localAddress = localAddress;
        }

        /// Routes the connections whose first check names `ufrag` to this share, as an agent's new local username
        /// fragment needs.
        ///
        /// @throws IOException if another share already claims `ufrag`
        @Override
        public void claim(String ufrag) throws IOException {
            if (shareClosed) {
                return;
            }
            var previous = byUfrag(localAddress.getAddress()).putIfAbsent(ufrag, this);
            if (previous != null && previous != this) {
                throw new IOException("the username fragment " + ufrag + " is already in use on the mux");
            }
            if (closed) {
                // the mux closed after this share was made: its close may have listed the shares before this one
                // joined them, so the share closes itself rather than wait for a connection that never comes
                close();
                throw new IOException("the mux is closed");
            }
        }

        /// {@inheritDoc}
        ///
        /// A connection is routed to its share by its first check, so a TCP share binds nothing.
        @Override
        public boolean confirm(InetSocketAddress remote) {
            return true;
        }

        /// Queues a connection for the agent, closing it when the queue is full or the share closed.
        ///
        /// A close that runs between the first check of [#shareClosed] and the enqueue has already drained the queue,
        /// so the connection would wait behind the closed marker for an `accept` that never comes: the second check,
        /// after the enqueue, takes it back and closes it. Either that check sees the close, or the close's drain,
        /// which follows its write of [#shareClosed], sees the connection.
        void offer(StreamConnection connection) {
            var entry = java.util.Optional.of(connection);
            if (shareClosed || queue.remainingCapacity() <= 1 || !queue.offer(entry)) {
                closeQuietly(connection);
                return;
            }
            if (shareClosed && queue.remove(entry)) {
                closeQuietly(connection);
            }
        }

        @Override
        public AutoCloseable mux() {
            return IceTcpMux.this;
        }

        @Override
        public boolean isOpen() {
            return !shareClosed;
        }

        @Override
        public InetSocketAddress localAddress() {
            return localAddress;
        }

        @Override
        public StreamConnection accept() throws IOException {
            java.util.Optional<StreamConnection> next;
            try {
                next = queue.take();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                throw new java.io.InterruptedIOException("interrupted while accepting");
            }
            if (next.isEmpty()) {
                queue.offer(next);
                throw new IOException("the mux share is closed");
            }
            return next.get();
        }

        @Override
        public void close() {
            if (shareClosed) {
                return;
            }
            shareClosed = true;
            byUfrag(localAddress.getAddress()).values().removeIf(candidate -> candidate == this);
            java.util.Optional<StreamConnection> waiting;
            while ((waiting = queue.poll()) != null) {
                waiting.ifPresent(IceTcpMux::closeQuietly);
            }
            queue.offer(java.util.Optional.empty());
        }
    }

    /// An accepted connection whose first bytes the mux already read: reads return them first. One thread reads, as
    /// for any [StreamConnection].
    ///
    /// @param connection the connection
    /// @param prefix     the bytes read, the RFC 4571 frame of the first message
    private record PrefixedConnection(StreamConnection connection, ByteBuffer prefix) implements StreamConnection {
        @Override
        public InetSocketAddress localAddress() {
            return connection.localAddress();
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return connection.remoteAddress();
        }

        @Override
        public int read(ByteBuffer destination) throws IOException {
            if (prefix.hasRemaining()) {
                var count = Math.min(prefix.remaining(), destination.remaining());
                destination.put(destination.position(), prefix, prefix.position(), count);
                destination.position(destination.position() + count);
                prefix.position(prefix.position() + count);
                return count;
            }
            return connection.read(destination);
        }

        @Override
        public int write(ByteBuffer source) throws IOException {
            return connection.write(source);
        }

        @Override
        public void shutdownOutput() throws IOException {
            connection.shutdownOutput();
        }

        @Override
        public boolean isOpen() {
            return connection.isOpen();
        }

        @Override
        public void close() throws IOException {
            connection.close();
        }
    }
}
