package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.stun.StunMessage;

import java.io.IOException;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/// One UDP socket shared by the host candidates of many ICE agents, as a server that accepts thousands of peers on
/// one port (such as `3478` or `443`) needs.
///
/// An agent built with [IceAgent.Builder#udpMuxes(java.util.List)] gathers its UDP host candidates on the mux's port
/// instead of binding a socket of its own: one candidate for each address family the mux's socket covers, on the best
/// ranked host address of that family. A socket bound to a host address covers that address; one bound to `0.0.0.0`
/// covers every IPv4 host address, and one bound to `::` every host address of both families, as the dual-stack
/// socket [NetworkStack#system(java.util.concurrent.ThreadFactory)] binds there receives both. The mux tells the
/// agents' traffic apart as RFC 8445 lets a shared socket do:
///
/// - a STUN request goes to the agent whose local username fragment opens its `USERNAME` attribute
///   (`<local>:<remote>`), to its candidate of the sender's address family;
/// - a STUN response or indication goes to the agent that sent the request with that transaction id;
/// - any other datagram (DTLS, SRTP, SRTCP) goes to the agent the sender's address is bound to.
///
/// A datagram counts as STUN when its first byte is in `0..3`, the range RFC 7983 gives STUN, and its header is well
/// formed, whatever its cookie, so agents that read STUN in a
/// [dialect][IceAgent.Builder#stunDialect(com.github.auties00.parley.stun.StunDialect)] with a cookie of its own
/// share a mux with the others. A message of a method above `0x0FF` has another first byte, so it reaches an agent
/// only from an address bound to it.
///
/// An address is bound to an agent only once that agent authenticated a check from it, or a response to one of its
/// own checks, never by a request that merely names the agent: the username fragment travels in clear, so naming
/// one proves nothing. An address bound to an agent that keeps confirming it is never moved to another agent, and
/// each agent keeps at most [#MAX_REMOTES_PER_SHARE] bound addresses, the ones it confirmed last.
///
/// A mux therefore serves one agent for each remote transport address: DTLS and SRTP name no agent, so two
/// connections that reach the mux from one remote address and port cannot be told apart. A peer must not reach a mux
/// from one socket for two connections, as it would with a mux of its own (two servers that each put several
/// connections to the other on one mux). The agent that authenticates such an address second does not get it: it
/// answers the checks from it with a `403` error, fails its candidate pairs with it and logs a warning that names
/// the address (see the `Failure` section of [IceAgent]), while the first agent's connection goes on.
///
/// A datagram that matches no agent is dropped. An agent keeps every username fragment it had, its current one and
/// those an ICE restart replaced, until it closes, so a pair the restart retained keeps its route.
///
/// {@snippet lang = java :
/// var stack = NetworkStack.system(Thread.ofVirtual().factory());
/// try (var mux = IceUdpMux.open(stack, new InetSocketAddress(InetAddress.ofLiteral("0.0.0.0"), 3478))) {
///     var configuration = Configuration.builder().udpMuxes(List.of(mux)).build();
///     // every connection built with this configuration answers on port 3478
/// }
/// }
///
/// # Lifecycle
///
/// The application owns the mux: it opens it before the agents that use it and closes it after them. Closing an
/// agent closes only its share of the mux; closing the mux closes the socket, and the agents' host candidates on it
/// stop receiving.
///
/// # Threading
///
/// The mux is safe for use by several threads at once. One thread of the stack's factory reads the socket and hands
/// each datagram to its agent's queue, which holds at most [#QUEUE_CAPACITY] datagrams; an agent that falls further
/// behind loses the newest ones, as a full socket buffer would. The queue keeps one agent that falls behind from
/// holding the others up; the agent's reader then reads the queued copy in place, without copying it again. A failed read, an interrupt of the reading thread
/// included, is retried after a pause; when the socket is closed, or fails eight reads in a row, the
/// mux closes itself, so every agent on it sees its share close instead of waiting for datagrams that never come.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc7675.html RFC 7675: Session Traversal Utilities for NAT (STUN) Usage for Consent Freshness
public final class IceUdpMux implements AutoCloseable {
    private static final Logger LOGGER = System.getLogger(IceUdpMux.class.getName());

    /// The most datagrams an agent's queue holds before the newest are dropped.
    public static final int QUEUE_CAPACITY = 1024;

    /// The largest datagram the mux reads, the largest UDP payload.
    private static final int MAX_DATAGRAM = 0x10000;

    /// The size of the pooled slots datagrams are copied into, above a typical path MTU.
    private static final int POOLED_SIZE = 2048;

    /// The most pooled slots kept for reuse.
    private static final int POOL_CAPACITY = 4096;

    /// How long a sent STUN request's transaction id routes its response, in nanoseconds: well past the longest
    /// retransmission schedule of a check or a binding request.
    private static final long TRANSACTION_LIFETIME_NANOS = 60_000_000_000L;

    /// The most remote addresses bound to one agent's share; the one it confirmed longest ago makes room for a new one.
    public static final int MAX_REMOTES_PER_SHARE = 64;

    /// How long, in nanoseconds, an address stays bound to a share that no longer confirms it before another share's
    /// agent may take it over: past the 30 seconds after which consent on its pair expires (RFC 7675).
    private static final long BINDING_STALE_NANOS = 60_000_000_000L;

    /// How many failed reads in a row make the mux give its socket up.
    static final int MAX_READ_FAILURES = 8;

    /// The first pause after a failed read, in milliseconds, doubled after each further failure.
    private static final long READ_RETRY_MIN_MILLIS = 50;

    /// The longest pause after a failed read, in milliseconds.
    private static final long READ_RETRY_MAX_MILLIS = 1000;

    /// The `USERNAME` attribute type.
    private static final int USERNAME = 0x0006;

    /// The socket.
    private final DatagramEndpoint socket;

    /// The clock transactions and bindings are timed with.
    private final MonotonicClock clock;

    /// The agents' IPv4 shares by local username fragment.
    private final ConcurrentHashMap<String, Share> byUfrag4 = new ConcurrentHashMap<>();

    /// The agents' IPv6 shares by local username fragment.
    private final ConcurrentHashMap<String, Share> byUfrag6 = new ConcurrentHashMap<>();

    /// The agents' shares by a remote address their agent authenticated traffic from.
    private final ConcurrentHashMap<InetSocketAddress, Binding> byRemote = new ConcurrentHashMap<>();

    /// The agents' shares by the transaction id of a STUN request they sent.
    private final ConcurrentHashMap<TransactionKey, Route> byTransaction = new ConcurrentHashMap<>();

    /// The entries of [#byTransaction] in the order they were sent, which expire from the head.
    private final ConcurrentLinkedQueue<SentTransaction> transactionOrder = new ConcurrentLinkedQueue<>();

    /// Held by the thread expiring [#transactionOrder]; a sender that finds it held leaves the work to that thread.
    private final ReentrantLock expiryLock = new ReentrantLock();

    /// The slots datagrams were copied into, kept for reuse, the most recently returned last; guarded by itself, so
    /// returning a slot allocates nothing.
    private final ArrayDeque<Slot> pool = new ArrayDeque<>();

    /// The datagrams dropped because no agent matched them.
    private final AtomicLong unrouted = new AtomicLong();

    /// Whether the mux was closed.
    private volatile boolean closed;

    /// Creates a mux over a bound socket, measuring time with `clock`.
    private IceUdpMux(DatagramEndpoint socket, MonotonicClock clock) {
        this.socket = socket;
        this.clock = clock;
    }

    /// Binds the mux's socket and starts reading it on a thread of the stack's [NetworkStack#threadFactory()],
    /// measuring the age of transactions and bindings with the system clock.
    ///
    /// @param stack the network stack that binds the socket and starts its reading thread
    /// @param local the address and port to bind; `0.0.0.0` covers every IPv4 host address, and `::` every host
    ///              address of both families
    /// @return the mux
    /// @throws IOException if the socket cannot be bound
    public static IceUdpMux open(NetworkStack stack, InetSocketAddress local) throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        return open(stack, local, stack.threadFactory(), MonotonicClock.system());
    }

    /// Binds the mux's socket through `stack` and starts reading it on a thread of the runtime's
    /// [reader factory][ParleyRuntime#readerThreads(NetworkStack)], measuring the age of transactions and bindings
    /// with the runtime's clock.
    ///
    /// @param stack   the network stack that binds the socket
    /// @param local   the address and port to bind; `0.0.0.0` covers every IPv4 host address, and `::` every host
    ///                address of both families
    /// @param runtime the runtime
    /// @return the mux
    /// @throws IOException if the socket cannot be bound
    public static IceUdpMux open(NetworkStack stack, InetSocketAddress local, ParleyRuntime runtime)
            throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return open(stack, local, runtime.readerThreads(stack), runtime.clock());
    }

    /// Binds the mux's socket through `stack` and starts its reading thread from `readers`.
    private static IceUdpMux open(NetworkStack stack, InetSocketAddress local, ThreadFactory readers,
                                  MonotonicClock clock) throws IOException {
        Objects.requireNonNull(local, "local cannot be null");
        var socket = stack.bindUdp(local);
        var mux = new IceUdpMux(socket, clock);
        var reader = readers.newThread(mux::readLoop);
        if (reader == null) {
            socket.close();
            throw new IOException("the thread factory refused the mux's reading thread");
        }
        reader.start();
        return mux;
    }

    /// {@return the address and port the mux's socket is bound to}
    public InetSocketAddress localAddress() {
        return socket.localAddress();
    }

    /// {@return the number of datagrams dropped so far because no agent matched them}
    public long unroutedDatagrams() {
        return unrouted.get();
    }

    /// {@return whether the mux is open: it was not closed, and its socket did not fail}
    public boolean isOpen() {
        return !closed;
    }

    /// {@return the number of remote addresses bound to a share}; for tests.
    int boundRemotes() {
        return byRemote.size();
    }

    /// {@return the number of transactions that route a response}; for tests.
    int routedTransactions() {
        return byTransaction.size();
    }

    /// {@return whether the mux's socket receives the datagrams sent to `address`: its own address, any IPv4
    /// address when it is bound to `0.0.0.0`, or any address when it is bound to `::`}
    boolean covers(InetAddress address) {
        return IceMuxShare.covers(socket.localAddress().getAddress(), address);
    }

    /// {@return the shares of the address family of `address`, by local username fragment}
    private ConcurrentHashMap<String, Share> byUfrag(InetAddress address) {
        return address instanceof Inet4Address ? byUfrag4 : byUfrag6;
    }

    /// {@return a share of the mux for one host candidate of an agent: an endpoint that reports `hostAddress` and the
    /// mux's port as its local address and receives the agent's datagrams}
    ///
    /// @param hostAddress the host address of the candidate, one the mux covers
    /// @param ufrag       the agent's current local username fragment
    /// @throws IOException if the mux is closed, or another agent's share already claims `ufrag`
    Share share(InetAddress hostAddress, String ufrag) throws IOException {
        if (closed) {
            throw new IOException("the mux is closed");
        }
        var share = new Share(new InetSocketAddress(hostAddress, socket.localAddress().getPort()));
        share.claim(ufrag);
        return share;
    }

    /// Reads the socket until the mux closes, routing each datagram to its agent.
    ///
    /// A failed read is retried after a pause that doubles from [#READ_RETRY_MIN_MILLIS] to [#READ_RETRY_MAX_MILLIS],
    /// an interrupt of the thread counting as one more failure; a closed socket, or [#MAX_READ_FAILURES] failures in
    /// a row, closes the mux, which closes every share so their agents give their candidates on it up.
    private void readLoop() {
        var buffer = ByteBuffer.allocateDirect(MAX_DATAGRAM);
        var failures = 0;
        var backoff = READ_RETRY_MIN_MILLIS;
        while (!closed) {
            buffer.clear();
            InetSocketAddress source;
            try {
                source = socket.receive(buffer);
                failures = 0;
                backoff = READ_RETRY_MIN_MILLIS;
            } catch (java.net.PortUnreachableException exception) {
                continue;
            } catch (IOException exception) {
                if (closed) {
                    return;
                }
                if (exception instanceof java.nio.channels.ClosedChannelException || ++failures >= MAX_READ_FAILURES) {
                    if (LOGGER.isLoggable(Level.WARNING)) {
                        LOGGER.log(Level.WARNING, "the ICE mux socket on " + socket.localAddress()
                                + " cannot be read; closing the mux", exception);
                    }
                    close();
                    return;
                }
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot read the ICE mux socket; retrying", exception);
                }
                Thread.interrupted();
                try {
                    Thread.sleep(backoff);
                } catch (InterruptedException interrupted) {
                    Thread.interrupted();
                }
                backoff = Math.min(backoff * 2, READ_RETRY_MAX_MILLIS);
                continue;
            }
            buffer.flip();
            deliver(buffer, source);
        }
    }

    /// Hands a datagram read from the socket to the queue of the share it belongs to, or counts it as unrouted when
    /// none matches; called by the reading thread only.
    ///
    /// @param datagram the datagram, its remaining bytes, which are copied
    /// @param source   the address it came from
    void deliver(ByteBuffer datagram, InetSocketAddress source) {
        var share = route(datagram, source);
        if (share == null) {
            unrouted.incrementAndGet();
            return;
        }
        share.offer(datagram, source);
    }

    /// {@return the share a datagram from `source` belongs to, or `null` when none matches}
    private Share route(ByteBuffer datagram, InetSocketAddress source) {
        if (isStunHeader(datagram)) {
            var start = datagram.position();
            var type = datagram.getShort(start) & 0xFFFF;
            var requestClass = (type & 0x0110) == 0;
            if (requestClass) {
                var ufrag = localUfrag(datagram);
                if (ufrag != null) {
                    var share = byUfrag(source.getAddress()).get(ufrag);
                    if (share != null) {
                        return share;
                    }
                }
                return bound(source);
            }
            var route = byTransaction.get(TransactionKey.of(datagram));
            if (route != null && route.share.isOpen()) {
                return route.share;
            }
        }
        return bound(source);
    }

    /// {@return whether a datagram has the header of a STUN message whatever its cookie: at least the header, a first
    /// byte in `0..3`, and a declared length that is a multiple of four and fits in it}
    ///
    /// @param datagram the datagram, its remaining bytes, which are not moved
    /// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
    static boolean isStunHeader(ByteBuffer datagram) {
        var start = datagram.position();
        if (datagram.remaining() < StunMessage.HEADER_LENGTH || (datagram.get(start) & 0xFF) > 3) {
            return false;
        }
        var length = datagram.getShort(start + 2) & 0xFFFF;
        return (length & 3) == 0 && StunMessage.HEADER_LENGTH + length <= datagram.remaining();
    }

    /// {@return the open share `source` is bound to, or `null`}
    private Share bound(InetSocketAddress source) {
        var binding = byRemote.get(source);
        return binding != null && binding.share.isOpen() ? binding.share : null;
    }

    /// {@return the local username fragment that opens the `USERNAME` attribute of a STUN request, the part before
    /// its colon, or `null` when the request has none}
    static String localUfrag(ByteBuffer request) {
        var start = request.position();
        var end = Math.min(request.limit(), start + StunMessage.HEADER_LENGTH + (request.getShort(start + 2) & 0xFFFF));
        var offset = start + StunMessage.HEADER_LENGTH;
        while (offset + 4 <= end) {
            var type = request.getShort(offset) & 0xFFFF;
            var length = request.getShort(offset + 2) & 0xFFFF;
            var value = offset + 4;
            if (value + length > end) {
                return null;
            }
            if (type == USERNAME) {
                for (var index = value; index < value + length; index++) {
                    if (request.get(index) == ':') {
                        var bytes = new byte[index - value];
                        request.get(value, bytes);
                        return new String(bytes, StandardCharsets.UTF_8);
                    }
                }
                return null;
            }
            offset = value + ((length + 3) & ~3);
        }
        return null;
    }

    /// {@return a slot of at least `length` bytes, a pooled one when the datagram fits one}
    private Slot borrow(int length) {
        if (length <= POOLED_SIZE) {
            Slot slot;
            synchronized (pool) {
                slot = pool.pollLast();
            }
            return slot != null ? slot : new Slot(POOLED_SIZE);
        }
        return new Slot(length);
    }

    /// Returns a slot [#borrow(int)] gave out to the pool, unless it is oversized or the pool is full.
    private void recycle(Slot slot) {
        slot.source = null;
        if (slot.data.length != POOLED_SIZE) {
            return;
        }
        synchronized (pool) {
            if (pool.size() < POOL_CAPACITY) {
                pool.addLast(slot);
            }
        }
    }

    /// Records that `share` sent a STUN request, so the response finds it, and expires the transactions sent more than
    /// [#TRANSACTION_LIFETIME_NANOS] ago from the head of [#transactionOrder]: constant work per request on average,
    /// whatever the number of agents. A transaction still retransmitted at the head holds the others back until it
    /// expires, at most the lifetime past its last retransmission.
    private void noteSent(Share share, ByteBuffer datagram) {
        if (!isStunHeader(datagram) || (datagram.getShort(datagram.position()) & 0x0110) != 0) {
            return;
        }
        var now = clock.nanos();
        var key = TransactionKey.of(datagram);
        var existing = byTransaction.get(key);
        if (existing != null && existing.share == share) {
            // a retransmission: its transaction lives on from its last transmission, with no second entry
            existing.sentNanos = now;
        } else {
            var route = new Route(share, now);
            byTransaction.put(key, route);
            transactionOrder.add(new SentTransaction(key, route));
        }
        if (expiryLock.tryLock()) {
            try {
                SentTransaction oldest;
                while ((oldest = transactionOrder.peek()) != null
                        && now - oldest.route().sentNanos > TRANSACTION_LIFETIME_NANOS) {
                    transactionOrder.poll();
                    byTransaction.remove(oldest.key(), oldest.route());
                }
            } finally {
                expiryLock.unlock();
            }
        }
    }

    /// Closes the socket; the shares stop receiving, and their reading threads fail. Calling it again has no effect.
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        socket.close();
        var shares = new ArrayList<>(byUfrag4.values());
        shares.addAll(byUfrag6.values());
        for (var share : shares) {
            share.close();
        }
    }

    /// The 96-bit transaction id of a STUN message.
    ///
    /// @param high the first eight bytes
    /// @param low  the last four bytes
    private record TransactionKey(long high, int low) {
        /// {@return the transaction id of a STUN message}
        static TransactionKey of(ByteBuffer message) {
            var start = message.position();
            return new TransactionKey(message.getLong(start + 8), message.getInt(start + 16));
        }
    }

    /// Where the response to a sent request goes.
    private static final class Route {
        /// The share that sent the request.
        private final Share share;

        /// When it was last transmitted, in nanoseconds of the mux's clock.
        private volatile long sentNanos;

        /// Creates a route of a request sent at `sentNanos`.
        private Route(Share share, long sentNanos) {
            this.share = share;
            this.sentNanos = sentNanos;
        }
    }

    /// A transaction in [#transactionOrder].
    ///
    /// @param key   its transaction id
    /// @param route the route it was recorded with, which a retransmission of the same id replaces
    private record SentTransaction(TransactionKey key, Route route) {
    }

    /// A remote address bound to a share.
    private static final class Binding {
        /// The share the address is bound to.
        private final Share share;

        /// When the share's agent last authenticated traffic from the address, in nanoseconds of the mux's clock.
        private volatile long confirmedNanos;

        /// Creates a binding confirmed at `now`.
        private Binding(Share share, long now) {
            this.share = share;
            this.confirmedNanos = now;
        }
    }

    /// A datagram copied off the socket for one share, reused for another datagram once the share's reader gives it
    /// back.
    static final class Slot {
        /// The bytes; the datagram fills the first [#length] of them.
        private final byte[] data;

        /// A view of [#data], made once so lending the datagram allocates nothing.
        private final ByteBuffer view;

        /// The length of the datagram.
        private int length;

        /// The address the datagram came from, `null` while the slot is pooled.
        private InetSocketAddress source;

        /// Creates a slot of `size` bytes.
        private Slot(int size) {
            this.data = new byte[size];
            this.view = ByteBuffer.wrap(data);
        }

        /// {@return the datagram, from position `0` to its length; valid until the slot is given back, and the
        /// reader may change its bytes}
        ByteBuffer packet() {
            return view.clear().limit(length);
        }

        /// {@return the address the datagram came from}
        InetSocketAddress source() {
            return source;
        }
    }

    /// The share of one host candidate of an agent: an endpoint over the mux's socket.
    final class Share implements DatagramEndpoint, IceMuxShare {
        /// The marker a closed share's reader receives.
        private static final Slot CLOSED = new Slot(0);

        /// The address the candidate reports: its host address and the mux's port.
        private final InetSocketAddress localAddress;

        /// The datagrams waiting for the agent.
        private final ArrayBlockingQueue<Slot> queue = new ArrayBlockingQueue<>(QUEUE_CAPACITY + 1);

        /// The username fragments the share claimed; guarded by itself.
        private final Set<String> ufrags = new HashSet<>();

        /// The remote addresses bound to the share, the one confirmed longest ago first; guarded by itself.
        private final LinkedHashSet<InetSocketAddress> remotes = new LinkedHashSet<>();

        /// Whether the share was closed.
        private volatile boolean shareClosed;

        /// Creates a share.
        private Share(InetSocketAddress localAddress) {
            this.localAddress = localAddress;
        }

        /// Routes the requests that name `ufrag` to this share, as an agent's new local username fragment needs.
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
            synchronized (ufrags) {
                ufrags.add(ufrag);
            }
            if (shareClosed) {
                release();
            }
            if (closed) {
                // the mux closed after this share was made: its close may have listed the shares before this one
                // joined them, so the share closes itself and its reader gets the closed marker
                close();
                throw new IOException("the mux is closed");
            }
        }

        /// Binds `remote` to this share once its agent authenticated a check or a response from it, so the remote's
        /// other datagrams reach the agent; an address bound to another open share that confirmed it within the last
        /// minute stays with that share, and the call returns `false`.
        @Override
        public boolean confirm(InetSocketAddress remote) {
            if (shareClosed) {
                return true;
            }
            var now = clock.nanos();
            var binding = byRemote.compute(remote, (_, current) -> {
                if (current != null && current.share == this) {
                    current.confirmedNanos = now;
                    return current;
                }
                if (current == null || !current.share.isOpen() || now - current.confirmedNanos > BINDING_STALE_NANOS) {
                    return new Binding(this, now);
                }
                return current;
            });
            if (binding.share != this) {
                return false;
            }
            InetSocketAddress evicted = null;
            synchronized (remotes) {
                remotes.remove(remote);
                remotes.add(remote);
                if (remotes.size() > MAX_REMOTES_PER_SHARE) {
                    var oldest = remotes.iterator();
                    evicted = oldest.next();
                    oldest.remove();
                }
            }
            if (evicted != null) {
                unbind(evicted);
            }
            if (shareClosed) {
                release();
            }
            return true;
        }

        /// Removes the binding of `remote` when it is this share's.
        private void unbind(InetSocketAddress remote) {
            byRemote.computeIfPresent(remote, (_, current) -> current.share == this ? null : current);
        }

        /// Forgets the username fragments and remote addresses that route to this share, in time proportional to
        /// their number; the transactions it sent expire on their own and route nothing to a closed share meanwhile.
        private void release() {
            List<String> claimed;
            synchronized (ufrags) {
                claimed = List.copyOf(ufrags);
                ufrags.clear();
            }
            for (var ufrag : claimed) {
                byUfrag(localAddress.getAddress()).remove(ufrag, this);
            }
            List<InetSocketAddress> bound;
            synchronized (remotes) {
                bound = List.copyOf(remotes);
                remotes.clear();
            }
            bound.forEach(this::unbind);
        }

        /// Queues a datagram for the agent, dropping it when the queue is full.
        ///
        /// A close that runs between the first check of [#shareClosed] and the enqueue has already drained the queue:
        /// the second check, after the enqueue, takes the datagram back so its slot returns to the pool.
        private void offer(ByteBuffer datagram, InetSocketAddress source) {
            if (shareClosed) {
                return;
            }
            var length = datagram.remaining();
            var slot = borrow(length);
            datagram.get(slot.data, 0, length);
            slot.length = length;
            slot.source = source;
            if (queue.remainingCapacity() <= 1 || !queue.offer(slot)) {
                recycle(slot);
                return;
            }
            if (shareClosed && queue.remove(slot)) {
                recycle(slot);
            }
        }

        @Override
        public AutoCloseable mux() {
            return IceUdpMux.this;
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
        public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
            if (shareClosed) {
                throw new IOException("the mux share is closed");
            }
            noteSent(this, datagram);
            socket.send(datagram, remote);
        }

        @Override
        public InetSocketAddress receive(ByteBuffer destination) throws IOException {
            var next = lend();
            destination.put(next.data, 0, Math.min(next.length, destination.remaining()));
            var source = next.source;
            recycle(next);
            return source;
        }

        /// Takes the next datagram, blocking until one arrives, and lends the slot that holds it instead of copying
        /// it as [#receive(ByteBuffer)] does; the reader gives the slot back with [#giveBack(Slot)] once it is done
        /// with the datagram, which nothing else touches until then.
        ///
        /// @return the slot of the datagram
        /// @throws IOException if the share is closed, before or while the call blocks, or the thread is interrupted
        Slot lend() throws IOException {
            Slot next;
            try {
                next = queue.take();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                throw new java.io.InterruptedIOException("interrupted while receiving");
            }
            if (next == CLOSED) {
                queue.offer(CLOSED);
                throw new IOException("the mux share is closed");
            }
            return next;
        }

        /// Gives back a slot [#lend()] returned, so the mux reuses it; the slot's datagram must not be read after.
        void giveBack(Slot slot) {
            recycle(slot);
        }

        /// {@inheritDoc}
        ///
        /// A share does not mark the shared socket, which other agents send on too, and returns `false`.
        @Override
        public boolean setTrafficClass(int dscp) {
            if (dscp < 0 || dscp > 63) {
                throw new IllegalArgumentException("dscp must be in 0..63: " + dscp);
            }
            return false;
        }

        @Override
        public void close() {
            if (shareClosed) {
                return;
            }
            shareClosed = true;
            release();
            Slot dropped;
            while ((dropped = queue.poll()) != null) {
                recycle(dropped);
            }
            queue.offer(CLOSED);
        }
    }
}
