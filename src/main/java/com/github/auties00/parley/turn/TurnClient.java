package com.github.auties00.parley.turn;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.framing.FrameWriter;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.stun.StunAddressFamily;
import com.github.auties00.parley.stun.StunAttribute.ErrorCode;
import com.github.auties00.parley.stun.StunAttribute.Nonce;
import com.github.auties00.parley.stun.StunAttribute.PasswordAlgorithms;
import com.github.auties00.parley.stun.StunAttribute.Realm;
import com.github.auties00.parley.stun.StunAttribute.UnknownAttributes;
import com.github.auties00.parley.stun.StunAttribute.XorMappedAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunClientTransactions;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunKey;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunPasswordAlgorithm;
import com.github.auties00.parley.stun.StunRetransmission;
import com.github.auties00.parley.stun.StunUnknownAttributeException;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;

import java.io.EOFException;
import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/// A TURN client: one connection to a TURN server, over UDP, TCP or TLS, that holds at most one allocation.
///
/// [#connect(TurnServer,TurnCredentials,NetworkStack,MonotonicClock,Duration)] opens the connection through a
/// [NetworkStack] (so TCP and TLS can go through an application's proxy) and starts the reading thread;
/// [#allocate(TurnAllocationOptions,Duration)] runs the Allocate transaction and returns the [TurnAllocation], which
/// keeps itself alive with Refresh, CreatePermission and ChannelBind until it is closed.
///
/// {@snippet lang = java :
/// var server = TurnServer.parse(URI.create("turns:turn.example.org"));
/// try (var client = TurnClient.connect(server, new TurnCredentials("user", "secret"), Duration.ofSeconds(5))) {
///     var allocation = client.allocate(TurnAllocationOptions.IPV4
///             .withReceiver((peer, data, arrival) -> handle(peer, data)), Duration.ofSeconds(5));
///     allocation.createPermission(peer.getAddress(), Duration.ofSeconds(5));
///     allocation.send(datagram, peer);
/// }
/// }
///
/// # Redirection
///
/// A 300 Try Alternate answer to the Allocate request moves the client to the server its `ALTERNATE-SERVER` names
/// (over the same transport, with the TLS name of `ALTERNATE-DOMAIN` when present) and the Allocate starts over
/// there with the same credentials and a fresh challenge. Each server is tried once: a redirection back to a server
/// already tried fails the allocation with error 300.
///
/// # Authentication
///
/// Requests use the long-term credential mechanism: the first Allocate goes out unauthenticated, the server's 401
/// challenge supplies `REALM` and `NONCE`, and every later request carries `USERNAME` (or `USERHASH` when the nonce
/// cookie asks for username anonymity), `REALM`, `NONCE` and a message integrity attribute: `MESSAGE-INTEGRITY`, or
/// `MESSAGE-INTEGRITY-SHA256` with `PASSWORD-ALGORITHM` when the server offered `PASSWORD-ALGORITHMS`. A 438 Stale
/// Nonce is retried with the new nonce. Responses that fail integrity are dropped (UDP) or fail the request (TCP,
/// TLS).
///
/// # Transport
///
/// Over UDP requests are retransmitted on the RFC 8489 schedule; over TCP and TLS they are sent once, and every
/// message, ChannelData included, is framed on the stream (ChannelData padded to four bytes).
///
/// # Threading
///
/// The client starts its threads through the stack's [NetworkStack#threadFactory()]: the reading thread, which also
/// delivers relayed data to the allocation's [TurnDataReceiver], once allocated the refresh timer, and over TCP and
/// TLS a writer thread. A client connected with a [ParleyRuntime] starts them from the runtime's
/// [ParleyThreadRole#READER] (see [ParleyRuntime#readerThreads(NetworkStack)]), [ParleyThreadRole#TIMER] and
/// [ParleyThreadRole#WRITER] roles. Over a stream, sending only queues the message for the writer thread, so a server that stops
/// reading never blocks a sender or [#close()]: a message that does not fit the queue is dropped as a datagram would
/// be, and a write that makes no progress for thirty seconds closes the connection. Blocking methods block only their
/// caller; every method is safe for concurrent use.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc7065.html RFC 7065: Traversal Using Relays around NAT (TURN) Uniform Resource Identifiers
public final class TurnClient implements AutoCloseable {
    /// The logger of the client.
    private static final System.Logger LOGGER = ContextLogger.of(TurnClient.class);

    /// The diagnostic context of the client, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("turn");

    /// The largest message the reading thread accepts.
    private static final int MAX_MESSAGE = 0x10000 + 8;

    /// The message type of a Data indication: method `0x007` in the indication class (RFC 8656 section 18).
    private static final int DATA_INDICATION_TYPE = 0x0017;

    /// The longest one message's write to a TCP or TLS connection may take before the connection is closed: as long
    /// as ICE waits for consent before it gives up on a path.
    private static final Duration STREAM_STALL_TIMEOUT = Duration.ofSeconds(30);

    /// The error codes a response to a request signed with the long-term key may carry without message integrity:
    /// the 401 and 438 challenges, which a server sends when it cannot verify the request (RFC 8489 section 9.2.5).
    /// A 300 or 420 the server sends before authenticating answers an unsigned request, which takes any response.
    private static final Set<Integer> UNAUTHENTICATED_ERRORS = Set.of(ErrorCode.UNAUTHENTICATED,
            ErrorCode.STALE_NONCE);

    /// The server.
    private final TurnServer server;

    /// The credentials.
    private final TurnCredentials credentials;

    /// The stack the connection and threads come from.
    private final NetworkStack stack;

    /// The clock of round-trip times and refresh deadlines.
    private final MonotonicClock clock;

    /// The factories of the client's threads by role: the runtime it was connected with or, without one, a runtime
    /// whose every role is the stack's own factory.
    private final ParleyRuntime runtime;

    /// The refresh intervals.
    private final TurnTimers timers;

    /// The connection to the current server; replaced when the server redirects the Allocate.
    private volatile Link link;

    /// The lock that guards the authentication state and [#allocation].
    private final Object lock = new Object();

    /// The realm of the last challenge, or `null` before one; guarded by [#lock].
    private String realm;

    /// The nonce of the last challenge, or `null` before one; guarded by [#lock].
    private String nonce;

    /// The key requests are signed with, or `null` before a challenge; guarded by [#lock].
    private StunKey key;

    /// The integrity attribute requests carry; guarded by [#lock].
    private StunIntegrity integrity = StunIntegrity.HMAC_SHA1;

    /// The `PASSWORD-ALGORITHMS` the server offered, echoed in requests, or `null`; guarded by [#lock].
    private PasswordAlgorithms offeredAlgorithms;

    /// The negotiated password algorithm; guarded by [#lock].
    private StunPasswordAlgorithm algorithm = StunPasswordAlgorithm.MD5;

    /// Whether requests carry `USERHASH` instead of `USERNAME`; guarded by [#lock].
    private boolean userHash;

    /// The allocation, or `null` before [#allocate(TurnAllocationOptions,Duration)]; written under [#lock], volatile
    /// for the reading thread.
    private volatile TurnAllocation allocation;

    /// The Allocate exchanges running; guarded by [#lock], which is notified when one ends.
    private int allocating;

    /// Whether an Allocate went out and was abandoned without its final response (an interrupt or a timeout), so that
    /// the server may hold an allocation on this 5-tuple that the client never recorded; guarded by [#lock].
    private boolean abandonedAllocate;

    /// Whether [#close()] is deleting an allocation a still running Allocate may have been granted, so that the
    /// Allocate is not retransmitted any more: a retransmission reaching the server after the deletion would create
    /// the allocation again.
    private volatile boolean allocateRetransmissionsStopped;

    /// Whether [#close()] started; guarded by [#lock].
    private boolean closing;

    /// Whether [#close()] is past its waits and closing the connection; requests fail and no thread of the client
    /// starts from then on. Written under [#lock].
    private volatile boolean closed;

    /// The reading threads of every connection the client opened and the refresh timer of its allocation, each added
    /// as it starts, which [#close()] waits for; guarded by [#lock].
    private final List<Thread> threads = new ArrayList<>(2);

    /// The DSCP value of the UDP socket, from [#setTrafficClass(int)], which a socket opened by a redirection takes
    /// too; `0` before a call.
    private volatile int trafficClass;

    /// Creates a client over an open connection; the reading thread is not started.
    private TurnClient(TurnServer server, TurnCredentials credentials, NetworkStack stack, ParleyRuntime runtime,
                       TurnTimers timers, Link link) {
        this.server = server;
        this.credentials = credentials;
        this.stack = stack;
        this.clock = runtime.clock();
        this.runtime = runtime;
        this.timers = timers;
        this.link = link;
    }

    /// Connects to a TURN server and starts the reading thread.
    ///
    /// Over UDP this resolves the server through the stack and binds a socket on the wildcard address of the
    /// server's family; over TCP and TLS it connects through the stack, handing it the unresolved server address and,
    /// for TLS, the host name the certificate must match. No request is sent yet.
    ///
    /// @param server      the server
    /// @param credentials the long-term credentials
    /// @param stack       the network stack
    /// @param clock       the clock of round-trip times and refresh deadlines
    /// @param timeout     the longest time connecting may take, resolving the server name included
    /// @return the connected client
    /// @throws IOException if the server cannot be resolved or reached, or not within `timeout`
    public static TurnClient connect(TurnServer server, TurnCredentials credentials, NetworkStack stack,
                                     MonotonicClock clock, Duration timeout) throws IOException {
        return connect(server, credentials, stack, clock, timeout, TurnTimers.DEFAULT);
    }

    /// Connects to a TURN server through the network stack of a runtime, with its clock and its threads; see
    /// [#connect(TurnServer,TurnCredentials,NetworkStack,MonotonicClock,Duration)].
    ///
    /// The connection is opened through [ParleyRuntime#networkStackOrSystem()], and the client starts its reading
    /// thread from the runtime's [reader factory][ParleyRuntime#readerThreads(NetworkStack)], its refresh timer
    /// from [ParleyThreadRole#TIMER] and its writer from [ParleyThreadRole#WRITER].
    ///
    /// @param server      the server
    /// @param credentials the long-term credentials
    /// @param runtime     the runtime
    /// @param timeout     the longest time connecting may take, resolving the server name included
    /// @return the connected client
    /// @throws IOException if the server cannot be resolved or reached, or not within `timeout`
    public static TurnClient connect(TurnServer server, TurnCredentials credentials, ParleyRuntime runtime,
                                     Duration timeout) throws IOException {
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return connect(server, credentials, runtime.networkStackOrSystem(), runtime, timeout);
    }

    /// Connects to a TURN server through `stack`, with the clock and threads of a runtime; the stack wins over the
    /// runtime's. See [#connect(TurnServer,TurnCredentials,ParleyRuntime,Duration)].
    ///
    /// @param server      the server
    /// @param credentials the long-term credentials
    /// @param stack       the network stack
    /// @param runtime     the runtime
    /// @param timeout     the longest time connecting may take, resolving the server name included
    /// @return the connected client
    /// @throws IOException if the server cannot be resolved or reached, or not within `timeout`
    public static TurnClient connect(TurnServer server, TurnCredentials credentials, NetworkStack stack,
                                     ParleyRuntime runtime, Duration timeout) throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return connect(server, credentials, stack, runtime, timeout, TurnTimers.DEFAULT);
    }

    /// Connects to a TURN server with the given refresh intervals; see
    /// [#connect(TurnServer,TurnCredentials,NetworkStack,MonotonicClock,Duration)].
    static TurnClient connect(TurnServer server, TurnCredentials credentials, NetworkStack stack,
                              MonotonicClock clock, Duration timeout, TurnTimers timers) throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        Objects.requireNonNull(clock, "clock cannot be null");
        return connect(server, credentials, stack,
                ParleyRuntime.builder().threads(stack.threadFactory()).clock(clock).build(), timeout, timers);
    }

    /// Connects to a TURN server with the given runtime and refresh intervals; see
    /// [#connect(TurnServer,TurnCredentials,NetworkStack,MonotonicClock,Duration)].
    static TurnClient connect(TurnServer server, TurnCredentials credentials, NetworkStack stack,
                              ParleyRuntime runtime, Duration timeout, TurnTimers timers) throws IOException {
        Objects.requireNonNull(server, "server cannot be null");
        Objects.requireNonNull(credentials, "credentials cannot be null");
        Objects.requireNonNull(stack, "stack cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var clock = runtime.clock();
        Link link = switch (server.transport()) {
            case UDP -> {
                var address = stack.resolve(server.host(), timeout).getFirst();
                var wildcard = address instanceof Inet6Address
                        ? InetAddress.ofLiteral("::")
                        : InetAddress.ofLiteral("0.0.0.0");
                var endpoint = stack.bindUdp(new InetSocketAddress(wildcard, 0));
                yield new UdpLink(endpoint, new InetSocketAddress(address, server.port()), clock);
            }
            case TCP -> new StreamLink(stack.connectTcp(server.unresolvedAddress(), timeout), runtime, clock);
            case TLS -> new StreamLink(stack.connectTls(server.unresolvedAddress(), server.host(), timeout), runtime,
                    clock);
        };
        try {
            var client = new TurnClient(server, credentials, stack, runtime, timers, link);
            client.startReading(link);
            return client;
        } catch (Throwable failure) {
            link.close();
            throw failure;
        }
    }

    /// Connects to a TURN server through the system network stack, with virtual threads and the system clock; see
    /// [#connect(TurnServer,TurnCredentials,NetworkStack,MonotonicClock,Duration)].
    ///
    /// @param server      the server
    /// @param credentials the long-term credentials
    /// @param timeout     the longest time connecting may take, resolving the server name included
    /// @return the connected client
    /// @throws IOException if the server cannot be resolved or reached, or not within `timeout`
    public static TurnClient connect(TurnServer server, TurnCredentials credentials, Duration timeout)
            throws IOException {
        return connect(server, credentials, NetworkStack.system(Thread.ofVirtual().name("parley-turn-", 0).factory()),
                MonotonicClock.system(), timeout);
    }

    /// Opens a link to a server address over the transport of [#server].
    private Link open(InetSocketAddress address, String tlsName, Duration timeout) throws IOException {
        return switch (server.transport()) {
            case UDP -> {
                var wildcard = address.getAddress() instanceof Inet6Address
                        ? InetAddress.ofLiteral("::")
                        : InetAddress.ofLiteral("0.0.0.0");
                var endpoint = stack.bindUdp(new InetSocketAddress(wildcard, 0));
                yield new UdpLink(endpoint, address, clock);
            }
            case TCP -> new StreamLink(stack.connectTcp(address, timeout), runtime, clock);
            case TLS -> new StreamLink(stack.connectTls(address, tlsName, timeout), runtime, clock);
        };
    }

    /// Starts the reading thread of a link.
    ///
    /// @throws IllegalStateException if the stack's thread factory refuses the thread
    private void startReading(Link reading) {
        startThread(newReader(reading));
    }

    /// Starts a thread of the client and records it for [#close()] to wait for, unless the client is closed, so a
    /// close waits for every thread it let start and none starts after it.
    ///
    /// @return whether the thread started
    private boolean startThread(Thread thread) {
        synchronized (lock) {
            if (closed) {
                return false;
            }
            threads.add(thread);
            thread.start();
            return true;
        }
    }

    /// Creates, without starting it, the reading thread of a link.
    ///
    /// @throws IllegalStateException if the stack's thread factory refuses the thread
    private Thread newReader(Link reading) {
        var thread = runtime.readerThreads(stack).newThread(logContext.bind(() -> readLoop(reading)));
        if (thread == null) {
            throw new IllegalStateException("the thread factory refused the TURN reading thread");
        }
        return thread;
    }

    /// Moves the client to the server a 300 Try Alternate named, forgetting the old server's challenge.
    ///
    /// @throws TurnException if the response names no alternate or one already tried
    private void redirect(StunMessage response, java.util.Set<InetSocketAddress> tried, long deadline)
            throws IOException {
        var alternate = response.attribute(StunAttribute.AlternateServer.class)
                .orElseThrow(() -> new TurnException("300 Try Alternate without ALTERNATE-SERVER",
                        ErrorCode.TRY_ALTERNATE))
                .address();
        if (!tried.add(alternate)) {
            throw new TurnException("the TURN server redirected to " + alternate + ", already tried",
                    ErrorCode.TRY_ALTERNATE);
        }
        var tlsName = response.attribute(StunAttribute.AlternateDomain.class)
                .map(StunAttribute.AlternateDomain::value).orElse(server.host());
        // a closing client opens no new connection, whose writer thread its close would not wait for
        synchronized (lock) {
            if (closing) {
                throw new IOException("the TURN client is closed");
            }
        }
        // the old server may already have closed its connection after the 300, which ends only that link's
        // transactions: the new link brings its own
        var replacement = open(alternate, tlsName, remaining(deadline));
        // the reader is created before the replacement is published, so that a refused thread leaves the client on
        // the previous link, whose own reader still runs
        Thread reader;
        try {
            reader = newReader(replacement);
        } catch (Throwable failure) {
            replacement.close();
            throw failure;
        }
        var previous = link;
        StunKey dropped;
        synchronized (lock) {
            dropped = key;
            realm = null;
            nonce = null;
            key = null;
            integrity = StunIntegrity.HMAC_SHA1;
            offeredAlgorithms = null;
            algorithm = StunPasswordAlgorithm.MD5;
            userHash = false;
            link = replacement;
        }
        var dscp = trafficClass;
        if (dscp != 0) {
            markQuietly(replacement, dscp);
        }
        if (!startThread(reader)) {
            // the client closed meanwhile, and its close may have seen either link only: both are closed here and
            // their writer threads joined before the Allocate this redirect belongs to ends, which the close waits
            // for up to its close timeout
            replacement.close();
            previous.close();
            awaitThreads(List.of(), replacement);
            awaitThreads(List.of(), previous);
            if (dropped != null) {
                dropped.forget();
            }
            throw new IOException("the TURN client is closed");
        }
        previous.close();
        if (dropped != null) {
            dropped.forget();
        }
    }

    /// Sets the DSCP value of the packets this client sends over UDP, on its socket and on any socket a redirection
    /// opens.
    ///
    /// Over TCP and TLS the client has no UDP socket and nothing is marked.
    ///
    /// @param dscp the differentiated services code point, `0..63`; `0` is the default (best effort)
    /// @return whether the UDP socket accepted the value, `true` over TCP and TLS; a platform may ignore it
    /// @throws IllegalArgumentException if `dscp` is outside `0..63`
    /// @spec https://www.rfc-editor.org/rfc/rfc8837.html RFC 8837: Differentiated Services Code Point (DSCP) Packet Markings for WebRTC QoS
    public boolean setTrafficClass(int dscp) {
        if (dscp < 0 || dscp > 63) {
            throw new IllegalArgumentException("dscp must be in 0..63: " + dscp);
        }
        trafficClass = dscp;
        return markQuietly(link, dscp);
    }

    /// Sets the DSCP value of a link's UDP socket; a platform refusal is reported as `false`, never thrown, and a
    /// stream, which has no UDP socket, reports `true`.
    private static boolean markQuietly(Link target, int dscp) {
        if (!(target instanceof UdpLink udp)) {
            return true;
        }
        try {
            return udp.endpoint().setTrafficClass(dscp);
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the traffic class could not be set: " + exception);
            return false;
        }
    }

    /// {@return the server this client is connected to}
    public TurnServer server() {
        return server;
    }

    /// {@return the address of the server, resolved}
    public InetSocketAddress serverAddress() {
        return link.remoteAddress();
    }

    /// {@return the local address of the connection to the server}
    public InetSocketAddress localAddress() {
        return link.localAddress();
    }

    /// {@return the diagnostic context of the client, which its allocation shares}
    LogContext logContext() {
        return logContext;
    }

    /// {@return the allocation, or an empty optional before [#allocate(TurnAllocationOptions,Duration)] succeeded}
    public Optional<TurnAllocation> allocation() {
        synchronized (lock) {
            return Optional.ofNullable(allocation);
        }
    }

    /// Creates the allocation of this client.
    ///
    /// Sends Allocate with `REQUESTED-TRANSPORT` UDP and the options' family (or `ADDITIONAL-ADDRESS-FAMILY` for a
    /// dual-stack allocation), lifetime, `DONT-FRAGMENT`, `EVEN-PORT` and `RESERVATION-TOKEN`, answers the 401
    /// challenge with the credentials, follows a 300 Try Alternate once per server, and starts the refresh timer.
    /// A dual-stack allocation the server could grant for one family only succeeds with that family, its
    /// [TurnAllocation#addressError()] telling why the other is missing; the client never asks again for the
    /// refused family, as RFC 8656 section 7.3 requires.
    ///
    /// @param options what to ask for
    /// @param timeout the longest time the whole exchange may take
    /// @return the allocation
    /// @throws TurnException         if the server refused the allocation, granted it a zero lifetime, or granted
    ///                               none of the families asked for; [TurnException#errorCode()] holds the server's error code (440 when it
    ///                               does not support the family, 486 when the quota is reached, 508 when it cannot
    ///                               reserve the ports `EVEN-PORT` asked for, 300 when it redirected to a server
    ///                               already tried)
    /// @throws IOException           if the server did not answer, the connection failed or the client is closed
    /// @throws InterruptedException  if the calling thread is interrupted
    /// @throws IllegalStateException if the client already has an allocation, or if the stack's thread factory
    ///                               refuses the refresh thread, in which case the granted allocation is deleted
    ///                               and the client can allocate again
    public TurnAllocation allocate(TurnAllocationOptions options, Duration timeout) throws IOException, InterruptedException {
        Objects.requireNonNull(options, "options cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var trace = Diagnostics.turnAllocation(logContext, server.toUri().toString(), "ALLOCATE");
        try {
            var created = allocateOnce(options, timeout);
            trace.succeeded(created.lifetime(), created.relayedAddress());
            return created;
        } catch (TurnException exception) {
            trace.failed(exception.errorCode().orElse(0), exception);
            throw exception;
        } catch (IOException | InterruptedException | RuntimeException exception) {
            trace.failed(0, exception);
            throw exception;
        }
    }

    /// Runs the Allocate transaction of [#allocate(TurnAllocationOptions, Duration)].
    private TurnAllocation allocateOnce(TurnAllocationOptions options, Duration timeout)
            throws IOException, InterruptedException {
        synchronized (lock) {
            if (allocation != null) {
                throw new IllegalStateException("the client already has an allocation");
            }
            if (closing) {
                throw new IOException("the TURN client is closed");
            }
            allocating++;
        }
        try {
            return allocateExchange(options, timeout);
        } finally {
            synchronized (lock) {
                allocating--;
                lock.notifyAll();
            }
        }
    }

    /// Runs the Allocate requests of [#allocateOnce(TurnAllocationOptions, Duration)], following redirections and
    /// challenges; while it runs, [#close()] waits up to the close timeout before closing the connection, so an
    /// allocation the server grants meanwhile is deleted instead of left to expire.
    private TurnAllocation allocateExchange(TurnAllocationOptions options, Duration timeout)
            throws IOException, InterruptedException {
        ensureOpen();
        var deadline = Timeouts.deadline(clock.nanos(), timeout);
        deleteAbandonedAllocation(deadline);
        var current = options;
        var tried = new java.util.HashSet<InetSocketAddress>();
        tried.add(link.remoteAddress());
        while (true) {
            var attributes = new ArrayList<StunAttribute>();
            attributes.add(new StunAttribute.RequestedTransport(StunAttribute.RequestedTransport.UDP));
            // RFC 8656 section 7.1: a reserved relayed address already fixes the family, and a server rejects a
            // RESERVATION-TOKEN sent with REQUESTED-ADDRESS-FAMILY with 400
            if (current.family() == StunAddressFamily.IPV6 && current.reservationToken().isEmpty()) {
                attributes.add(new StunAttribute.RequestedAddressFamily(current.family()));
            }
            if (current.dualStack()) {
                attributes.add(new StunAttribute.AdditionalAddressFamily(StunAddressFamily.IPV6));
            }
            current.lifetime().ifPresent(lifetime -> attributes.add(new StunAttribute.Lifetime(lifetime)));
            if (current.dontFragment()) {
                attributes.add(new StunAttribute.DontFragment());
            }
            if (current.evenPort()) {
                attributes.add(new StunAttribute.EvenPort(current.reserveNextPort()));
            }
            current.reservationToken().ifPresent(token -> attributes.add(new StunAttribute.ReservationToken(token.value())));
            StunMessage response;
            try {
                response = transact(StunMethod.ALLOCATE, attributes, remaining(deadline));
            } catch (StunUnknownAttributeException refused) {
                // the refused response may be an authentic success, so the server may hold an allocation
                deleteRefusedAllocation();
                throw refused;
            } catch (TurnException failure) {
                throw failure;
            } catch (IOException | InterruptedException abandoned) {
                // the Allocate may have been granted though its response never arrived, signed or not (a server may
                // grant Allocates without a challenge), so close() or the next Allocate deletes it
                synchronized (lock) {
                    abandonedAllocate = true;
                }
                throw abandoned;
            }
            if (response.messageClass() == StunClass.SUCCESS_RESPONSE) {
                List<InetSocketAddress> relayed;
                try {
                    relayed = relayedAddresses(response, current);
                } catch (TurnException refused) {
                    deleteRefusedAllocation();
                    throw refused;
                }
                var mapped = response.attribute(XorMappedAddress.class).map(XorMappedAddress::address);
                var lifetime = response.attribute(StunAttribute.Lifetime.class)
                        .map(StunAttribute.Lifetime::lifetime)
                        .orElse(Duration.ofMinutes(10));
                if (lifetime.isZero()) {
                    // RFC 8656 section 7.3: a zero lifetime is the deletion of the allocation, so none was granted
                    throw new TurnException("the TURN server granted the allocation a zero lifetime");
                }
                var token = response.attribute(StunAttribute.ReservationToken.class)
                        .map(attribute -> new TurnReservationToken(attribute.token()));
                var addressError = current.dualStack()
                        ? response.attribute(StunAttribute.AddressErrorCode.class)
                        : Optional.<StunAttribute.AddressErrorCode>empty();
                var created = new TurnAllocation(this, relayed, addressError, mapped, lifetime, current, timers, clock,
                        token);
                // the refresh thread is created before the allocation is published, so that a refused thread leaves
                // the client without an allocation nothing would refresh
                Thread refresher;
                try {
                    refresher = ContextThreads.newThread(logContext, runtime.threads(ParleyThreadRole.TIMER),
                            created::refreshLoop);
                } catch (IllegalStateException refused) {
                    created.deallocate();
                    throw new IllegalStateException("the thread factory refused the refresh thread of the TURN allocation",
                            refused);
                }
                boolean closedMeanwhile;
                synchronized (lock) {
                    closedMeanwhile = closing;
                    if (!closedMeanwhile) {
                        allocation = created;
                        abandonedAllocate = false;
                        // started under the lock, so a close that sees the allocation also waits for its refresher
                        threads.add(refresher);
                        refresher.start();
                    }
                }
                if (closedMeanwhile) {
                    // close() waits for this exchange, so the connection is still open for the zero-lifetime Refresh
                    created.deallocate();
                    throw new IOException("the TURN client is closed");
                }
                return created;
            }
            var error = response.errorCode().orElseThrow(() -> new TurnException("error response without ERROR-CODE"));
            if (error.code() == ErrorCode.TRY_ALTERNATE) {
                redirect(response, tried, deadline);
                continue;
            }
            if (error.code() == ErrorCode.UNKNOWN_ATTRIBUTE && current.dontFragment()
                    && response.attribute(UnknownAttributes.class)
                    .map(unknown -> unknown.types().contains(StunAttribute.DontFragment.TYPE))
                    .orElse(false)) {
                current = current.withDontFragment(false);
                continue;
            }
            throw new TurnException("Allocate failed: " + error.code() + " " + error.reason(), error.code());
        }
    }

    /// Deletes, with a zero-lifetime Refresh, the allocation an earlier abandoned Allocate may have left on the server,
    /// since the server answers any new Allocate on this 5-tuple 437 Allocation Mismatch while it exists (RFC 8656
    /// section 7.2); the abandoned mark stays set when the server does not answer, so the next Allocate tries again.
    ///
    /// @throws IOException if the server did not answer the Refresh before the deadline
    private void deleteAbandonedAllocation(long deadline) throws IOException, InterruptedException {
        synchronized (lock) {
            if (!abandonedAllocate) {
                return;
            }
        }
        try {
            transact(StunMethod.REFRESH, List.of(new StunAttribute.Lifetime(Duration.ZERO)), remaining(deadline));
        } catch (TurnException _) {
            // The server answered, so no allocation of the abandoned Allocate is left.
        }
        synchronized (lock) {
            abandonedAllocate = false;
        }
    }

    /// Deletes, with a zero-lifetime Refresh (RFC 8656 section 7), an allocation the server may have granted to an
    /// Allocate this client refused or abandoned, so that it does not hold its relayed address and quota until its
    /// lifetime runs out; a failure is ignored, since the server deletes the allocation then anyway.
    private void deleteRefusedAllocation() {
        try {
            transact(StunMethod.REFRESH, List.of(new StunAttribute.Lifetime(Duration.ZERO)), timers.closeTimeout());
        } catch (IOException _) {
            // The server deletes the allocation when its lifetime runs out anyway.
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
        }
    }

    /// {@return the relayed addresses of an Allocate success response, the requested family first, keeping only the
    /// families the request asked for (RFC 8656 section 7.3)}
    ///
    /// @throws TurnException if the response relays none of them
    private static List<InetSocketAddress> relayedAddresses(StunMessage response, TurnAllocationOptions options)
            throws TurnException {
        var result = new ArrayList<InetSocketAddress>(2);
        for (var family : options.dualStack()
                ? List.of(StunAddressFamily.IPV4, StunAddressFamily.IPV6)
                : List.of(options.family())) {
            response.attributes(StunAttribute.XorRelayedAddress.class).stream()
                    .map(StunAttribute.XorRelayedAddress::address)
                    .filter(address -> StunAddressFamily.of(address.getAddress()) == family)
                    .findFirst()
                    .ifPresent(result::add);
        }
        if (result.isEmpty()) {
            throw new TurnException("the Allocate response relays no requested address family");
        }
        return List.copyOf(result);
    }

    /// Runs an authenticated request to the server and returns its final response, success or error.
    ///
    /// Answers 401 challenges and 438 stale nonces by retrying with fresh credentials; any other error is returned.
    /// A 401 to a signed request is retried only when it names another realm, since a retry with the same username,
    /// realm and password is forbidden (RFC 8489 section 9.2.5).
    ///
    /// @throws TurnException if the server rejects the credentials, or its challenge does not fit in a request
    StunMessage transact(StunMethod method, List<StunAttribute> attributes, Duration timeout)
            throws IOException, InterruptedException {
        var deadline = Timeouts.deadline(clock.nanos(), timeout);
        for (var attempt = 0; attempt < 4; attempt++) {
            ensureOpen();
            StunKey signingKey;
            StunIntegrity signingIntegrity;
            var all = new ArrayList<>(attributes);
            synchronized (lock) {
                signingKey = key;
                signingIntegrity = integrity;
                if (signingKey != null) {
                    all.addAll(credentialAttributes());
                }
            }
            var request = StunMessage.request(method, all);
            ByteBuffer encoded;
            try {
                encoded = signingKey == null
                        ? request.encode(true)
                        : request.encode(signingKey, signingIntegrity, true);
            } catch (IllegalArgumentException exception) {
                // the realm, nonce and password algorithms a challenge set are echoed in every signed request, and
                // a server may send more of them than one request can carry
                throw new TurnException("the TURN server's challenge does not fit in a request", exception);
            }
            var key = signingKey;
            var current = link;
            var allocate = method.equals(StunMethod.ALLOCATE);
            var response = current.transactions().execute(request, _ -> {
                        if (!allocate || !allocateRetransmissionsStopped) {
                            current.send(encoded.duplicate());
                        }
                    }, schedule(deadline),
                    message -> authentic(message, key)).message();
            if (response.messageClass() != StunClass.ERROR_RESPONSE) {
                return response;
            }
            var error = response.errorCode().orElse(null);
            if (error == null) {
                return response;
            }
            if (error.code() == ErrorCode.UNAUTHENTICATED) {
                if (signingKey != null && !challengeChangesRealm(response)) {
                    throw new TurnException("the TURN server rejected the credentials", ErrorCode.UNAUTHENTICATED);
                }
                acceptChallenge(response);
                continue;
            }
            if (error.code() == ErrorCode.STALE_NONCE && response.has(Nonce.class)) {
                acceptChallenge(response);
                continue;
            }
            return response;
        }
        throw new TurnException("the TURN server kept challenging the request", ErrorCode.UNAUTHENTICATED);
    }

    /// {@return the bytes a request signed with the current credentials takes beyond its own attributes: the header,
    /// the credential attributes, the integrity attribute and `FINGERPRINT`}
    int requestOverhead() {
        synchronized (lock) {
            var credentials = key == null ? List.<StunAttribute>of() : credentialAttributes();
            return StunMessage.request(StunMethod.CREATE_PERMISSION, credentials).encodedLength(integrity, true);
        }
    }

    /// {@return the credential attributes of a signed request}; the caller holds [#lock].
    private List<StunAttribute> credentialAttributes() {
        var result = new ArrayList<StunAttribute>(5);
        if (userHash) {
            result.add(new StunAttribute.UserHash(StunKey.userHash(credentials.username(), realm)));
        } else {
            result.add(new StunAttribute.Username(StunKey.opaqueString(credentials.username())));
        }
        result.add(new Realm(realm));
        result.add(new Nonce(nonce));
        if (offeredAlgorithms != null) {
            result.add(offeredAlgorithms);
            // the chosen entry keeps the parameters the server listed with it
            var entry = offeredAlgorithms.algorithms().indexOf(algorithm.code());
            result.add(new StunAttribute.PasswordAlgorithm(algorithm.code(), offeredAlgorithms.parameters().get(entry)));
        }
        return result;
    }

    /// {@return whether a 401 names a realm other than the one the last request was signed for}
    private boolean challengeChangesRealm(StunMessage response) {
        synchronized (lock) {
            return response.attribute(Realm.class).map(value -> !value.value().equals(realm)).orElse(false);
        }
    }

    /// Takes the realm, nonce and password algorithms of a 401 or 438 response and derives the new key.
    ///
    /// @throws TurnException if the challenge lacks a realm or nonce, or the server offers no supported algorithm
    private void acceptChallenge(StunMessage response) throws TurnException {
        var newNonce = response.attribute(Nonce.class)
                .orElseThrow(() -> new TurnException("the challenge has no NONCE", ErrorCode.UNAUTHENTICATED));
        synchronized (lock) {
            var newRealm = response.attribute(Realm.class).map(Realm::value).orElse(realm);
            if (newRealm == null) {
                throw new TurnException("the challenge has no REALM", ErrorCode.UNAUTHENTICATED);
            }
            var offered = response.attribute(PasswordAlgorithms.class);
            if (newNonce.passwordAlgorithmsFeature() && offered.isEmpty()) {
                throw new TurnException("the nonce cookie announces PASSWORD-ALGORITHMS but the challenge has none",
                        ErrorCode.UNAUTHENTICATED);
            }
            if (offered.isPresent()) {
                // RFC 8489 9.2.5: a PASSWORD-ALGORITHMS with no supported algorithm forbids a retry, cookie or not
                algorithm = offered.get().firstSupported()
                        .orElseThrow(() -> new TurnException("the server offers no supported password algorithm",
                                ErrorCode.UNAUTHENTICATED));
                offeredAlgorithms = offered.get();
                integrity = StunIntegrity.HMAC_SHA256;
            }
            userHash = newNonce.usernameAnonymityFeature();
            realm = newRealm;
            nonce = newNonce.value();
            var previous = key;
            key = StunKey.longTerm(StunKey.opaqueString(credentials.username()), realm, credentials.password(), algorithm);
            if (previous != null && !previous.equals(key)) {
                // a new realm or algorithm replaced the key, which nothing signs with any more
                previous.forget();
            }
        }
    }

    /// {@return whether a response to a request signed with `key` is authentic}
    ///
    /// A 400 Bad Request without message integrity is never authentic, whether or not the request was signed: it could
    /// come from anyone who saw the transaction id, so it is discarded and the transaction goes on waiting for the
    /// server's answer. Any other response answers an unsigned request. A response to a signed one must verify, except
    /// a 401 or 438 challenge: an unsigned 300 Try Alternate or 420 Unknown Attribute would move the allocation to a
    /// relay of its choosing or drop `DONT-FRAGMENT`, so it is discarded the same way. Any response but a 401 or 438
    /// whose `NONCE` cookie announces password algorithms without carrying `PASSWORD-ALGORITHMS` is discarded too.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
    private static boolean authentic(StunMessage response, StunKey key) {
        var signed = response.integrity().isPresent();
        if (!signed && response.messageClass() == StunClass.ERROR_RESPONSE
                && response.errorCode().map(error -> error.code() == ErrorCode.BAD_REQUEST).orElse(false)) {
            return false;
        }
        var challenge = response.messageClass() == StunClass.ERROR_RESPONSE
                && response.errorCode().map(error -> UNAUTHENTICATED_ERRORS.contains(error.code())).orElse(false);
        if (!challenge && response.attribute(PasswordAlgorithms.class).isEmpty()
                && response.attribute(Nonce.class).map(Nonce::passwordAlgorithmsFeature).orElse(false)) {
            return false;
        }
        if (key == null) {
            return true;
        }
        if (signed) {
            return response.verifyIntegrity(key);
        }
        return challenge;
    }

    /// {@return the retransmission schedule that fits before `deadline`}
    private StunRetransmission schedule(long deadline) throws TurnException {
        var left = deadline - clock.nanos();
        if (left <= 0) {
            throw new TurnException("the TURN request timed out");
        }
        if (link.isStream()) {
            return StunRetransmission.ofReliable(Duration.ofNanos(left));
        }
        return StunRetransmission.UDP.truncatedTo(Duration.ofNanos(left));
    }

    /// {@return the time left until `deadline`, at least one nanosecond}
    private Duration remaining(long deadline) {
        return Duration.ofNanos(Math.max(1, deadline - clock.nanos()));
    }

    /// Sends raw bytes to the server: a STUN message or a ChannelData message.
    void sendRaw(ByteBuffer message) throws IOException {
        ensureOpen();
        link.send(message);
    }

    /// Sends a ChannelData message carrying `data`'s remaining bytes, which are consumed, framing it straight into the
    /// buffer that goes to the network.
    void sendChannelData(int channel, ByteBuffer data, FrameWriter.Accounting accounting) throws IOException {
        ensureOpen();
        link.sendChannelData(channel, data, accounting);
    }

    /// Sends a Send indication carrying `data`'s remaining bytes to `peer`, which are consumed, framing it straight
    /// into the buffer that goes to the network.
    void sendIndication(InetSocketAddress peer, boolean dontFragment, ByteBuffer data, FrameWriter.Accounting accounting)
            throws IOException {
        ensureOpen();
        link.sendIndication(peer, dontFragment, data, accounting);
    }

    /// {@return whether the connection to the server is a stream}
    boolean isStream() {
        return link.isStream();
    }

    /// Fails unless the client is open.
    private void ensureOpen() throws IOException {
        if (closed) {
            throw new IOException("the TURN client is closed");
        }
    }

    /// Reads messages from one link until it closes; the end of the current link fails the allocation, the end of
    /// a link a redirection replaced does nothing.
    private void readLoop(Link reading) {
        try {
            switch (reading) {
                case UdpLink udp -> readDatagrams(udp);
                case StreamLink stream -> readStream(stream);
            }
        } catch (IOException exception) {
            if (!closed && reading == link && LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, () -> "TURN connection to " + server.host() + " ended", exception);
            }
        } finally {
            reading.close();
            reading.transactions().close();
            if (reading == link) {
                var current = allocation;
                if (current != null) {
                    current.markFailed();
                }
            }
        }
    }

    /// Reads datagrams from the UDP socket.
    private void readDatagrams(UdpLink udp) throws IOException {
        var buffer = ByteBuffer.allocate(MAX_MESSAGE);
        while (!closed && udp == link) {
            buffer.clear();
            InetSocketAddress source;
            try {
                source = udp.endpoint().receive(buffer);
            } catch (java.net.PortUnreachableException exception) {
                // An ICMP error for an earlier datagram; the socket is still usable.
                continue;
            }
            var arrival = clock.nanos();
            if (!source.equals(udp.server())) {
                continue;
            }
            buffer.flip();
            dispatch(udp, buffer, arrival);
        }
    }

    /// Reads framed messages from the stream: STUN messages by their header length, ChannelData padded to four
    /// bytes.
    private void readStream(StreamLink stream) throws IOException {
        var buffer = ByteBuffer.allocate(MAX_MESSAGE * 2);
        while (!closed && stream == link) {
            if (stream.connection().read(buffer) < 0) {
                throw new EOFException("the TURN server closed the connection");
            }
            buffer.flip();
            while (true) {
                if (buffer.remaining() < 4) {
                    break;
                }
                var first = buffer.get(buffer.position()) & 0xFF;
                int frame;
                int message;
                if (first < 0x40) {
                    frame = StunMessage.frameLength(buffer);
                    message = frame;
                } else if (first < 0x80) {
                    frame = ChannelData.streamFrameLength(buffer);
                    message = ChannelData.HEADER_LENGTH + (buffer.getShort(buffer.position() + 2) & 0xFFFF);
                } else {
                    throw new IOException("the TURN server sent an unframed byte 0x" + Integer.toHexString(first));
                }
                if (buffer.remaining() < frame) {
                    break;
                }
                var arrival = clock.nanos();
                dispatch(stream, buffer.slice(buffer.position(), message), arrival);
                buffer.position(buffer.position() + frame);
            }
            buffer.compact();
        }
    }

    /// Routes one message from the server: ChannelData and Data indications to the allocation, responses to their
    /// transactions.
    ///
    /// A message the parsers fail on is dropped: over UDP anyone who spoofs the server's address can send one, so a
    /// parser fault must never end the reading thread, which would fail the allocation.
    private void dispatch(Link source, ByteBuffer packet, long arrival) {
        try {
            route(source, packet, arrival);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "dropped a TURN message that could not be read", exception);
            }
        }
    }

    /// Routes one message for [#dispatch(Link, ByteBuffer, long)]; a Data indication carrying an unknown
    /// comprehension-required attribute is discarded (RFC 8489 section 6.3).
    private void route(Link source, ByteBuffer packet, long arrival) {
        var current = allocation;
        if (ChannelData.isChannelData(packet)) {
            if (current != null) {
                current.onChannelData(packet, arrival);
            }
            return;
        }
        if (!StunMessage.isStun(packet)) {
            return;
        }
        if (current != null && (packet.getShort(packet.position()) & 0xFFFF) == DATA_INDICATION_TYPE
                && current.onDataIndication(packet, arrival)) {
            return;
        }
        StunMessage message;
        try {
            message = StunMessage.decode(packet);
        } catch (StunFormatException exception) {
            return;
        }
        if (message.messageClass().isResponse()) {
            source.transactions().complete(message);
        } else if (message.messageClass() == StunClass.INDICATION && StunMethod.DATA.equals(message.method()) && current != null
                && message.unknownComprehensionRequired().isEmpty()) {
            current.onDataIndication(message, arrival);
        }
    }

    /// Deletes the allocation, if any, with a zero-lifetime Refresh (waiting at most one second), closes the
    /// connection, which ends the reading, refresh and writer threads, and waits for them to end, unless it runs on
    /// one of them, so a call to the allocation's [TurnDataReceiver] still running delays the return. Calling it again
    /// has no effect.
    ///
    /// An Allocate still running gets the same second to finish, so that an allocation the server grants meanwhile
    /// is deleted too, as is one the server may have granted to an Allocate abandoned by an interrupt or a timeout
    /// before its response arrived, or to an Allocate still retransmitting when that second ends (which stops
    /// retransmitting). The deletion takes about two seconds at most however the server and the network behave. The
    /// wait for the threads that follows ends as soon as they return, which they do at once when the
    /// [TurnDataReceiver] does not block and the stack's [DatagramEndpoint] and [StreamConnection] end a receive,
    /// read or write in progress when they are closed, as their contracts require; a receiver that blocks, or a custom
    /// endpoint or connection that does not end its blocked call, holds the close up for as long. A caller whose thread
    /// is interrupted gets the same waits, and its interrupt status is set again on return.
    @Override
    public void close() {
        TurnAllocation current;
        synchronized (lock) {
            if (closing) {
                return;
            }
            closing = true;
            current = allocation;
        }
        // the waits are bounded, and cutting them short would leave a granted allocation on the server
        var interrupted = Thread.interrupted();
        try {
            if (current != null) {
                current.deallocate();
            } else {
                interrupted |= awaitAllocations();
                boolean abandoned;
                synchronized (lock) {
                    // an Allocate still running after the wait may have been granted though its response was lost,
                    // like one that was abandoned, signed or not
                    abandoned = allocation == null && (abandonedAllocate || allocating > 0);
                    if (abandoned && allocating > 0) {
                        allocateRetransmissionsStopped = true;
                    }
                }
                if (abandoned) {
                    deleteRefusedAllocation();
                }
            }
        } finally {
            if (interrupted || Thread.interrupted()) {
                Thread.currentThread().interrupt();
            }
        }
        Link connection;
        StunKey used;
        List<Thread> started;
        synchronized (lock) {
            closed = true;
            connection = link;
            used = key;
            started = List.copyOf(threads);
        }
        connection.transactions().close();
        connection.close();
        if (used != null) {
            used.forget();
        }
        // a socket closed while its reader is blocked on it is released by that reader once it wakes, so the socket is
        // only gone once the reader ended
        awaitThreads(started, connection);
    }

    /// Waits for `started` to end, except the calling thread, and for the writer thread of `connection`; an interrupt
    /// does not cut the wait short, and the interrupt status is set again on return.
    private static void awaitThreads(List<Thread> started, Link connection) {
        var current = Thread.currentThread();
        var wasInterrupted = Thread.interrupted();
        try {
            for (var thread : started) {
                if (thread == current) {
                    continue;
                }
                while (true) {
                    try {
                        thread.join();
                        break;
                    } catch (InterruptedException exception) {
                        wasInterrupted = true;
                    }
                }
            }
            while (true) {
                try {
                    connection.awaitThreads();
                    break;
                } catch (InterruptedException exception) {
                    wasInterrupted = true;
                }
            }
        } finally {
            if (wasInterrupted) {
                current.interrupt();
            }
        }
    }

    /// Waits up to the close timeout for the running Allocate exchanges to end, an interrupt not cutting the wait
    /// short.
    ///
    /// @return whether the thread was interrupted while it waited, its interrupt status then being clear
    private boolean awaitAllocations() {
        var deadline = System.nanoTime() + timers.closeTimeout().toNanos();
        var interrupted = false;
        synchronized (lock) {
            while (allocating > 0) {
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    break;
                }
                try {
                    lock.wait(Math.max(1, left / 1_000_000));
                } catch (InterruptedException exception) {
                    interrupted = true;
                }
            }
        }
        return interrupted;
    }

    /// {@return whether [#close()] ran}
    boolean isClosed() {
        return closed;
    }

    /// {@return the maximum datagram a peer can receive through the relay without fragmentation}
    int maxPayloadSize(InetSocketAddress relayed) {
        var serverHeader = (link.remoteAddress().getAddress() instanceof Inet4Address ? 20 : 40) + (link.isStream() ? 20 : 8);
        var peerHeader = (relayed.getAddress() instanceof Inet4Address ? 20 : 40) + 8;
        return Math.min(1500 - serverHeader - ChannelData.HEADER_LENGTH, 1500 - peerHeader);
    }

    /// The connection to the server.
    private sealed interface Link permits UdpLink, StreamLink {
        /// Sends one STUN message of the client's own, a request it waits for an answer to: on a stream, a full send
        /// queue never drops it to make room for relayed data, since a request is sent only once there.
        void send(ByteBuffer message) throws IOException;

        /// Sends a ChannelData message carrying `data`'s remaining bytes, which are consumed; a stream reports the
        /// frame to `accounting`, unless it is `null`.
        void sendChannelData(int channel, ByteBuffer data, FrameWriter.Accounting accounting) throws IOException;

        /// Sends a Send indication carrying `data`'s remaining bytes to `peer`, which are consumed; a stream reports
        /// the frame to `accounting`, unless it is `null`.
        void sendIndication(InetSocketAddress peer, boolean dontFragment, ByteBuffer data, FrameWriter.Accounting accounting)
                throws IOException;

        /// {@return the requests outstanding on this connection, which end with it}
        StunClientTransactions transactions();

        /// {@return the local address}
        InetSocketAddress localAddress();

        /// {@return the server address}
        InetSocketAddress remoteAddress();

        /// {@return whether the connection is a stream}
        boolean isStream();

        /// Waits, after [#close()], for the threads of the link itself to end; a link without threads of its own
        /// returns at once.
        ///
        /// @throws InterruptedException if the calling thread is interrupted while it waits
        default void awaitThreads() throws InterruptedException {
        }

        /// Closes the connection.
        void close();
    }

    /// A UDP socket that talks to one server.
    ///
    /// ChannelData messages are framed in a direct buffer the socket sends from without the copy a heap buffer
    /// costs, so relaying a datagram copies it once.
    private static final class UdpLink implements Link {
        /// The socket.
        private final DatagramEndpoint endpoint;

        /// The server address, resolved.
        private final InetSocketAddress server;

        /// The buffer ChannelData messages and Send indications are framed in, as long as the longest STUN message;
        /// guarded by itself.
        private final ByteBuffer channelFrame = ByteBuffer.allocateDirect(20 + 0xFFFF);

        /// The requests outstanding on the link.
        private final StunClientTransactions transactions;

        /// Creates a link.
        UdpLink(DatagramEndpoint endpoint, InetSocketAddress server, MonotonicClock clock) {
            this.endpoint = endpoint;
            this.server = server;
            this.transactions = new StunClientTransactions(clock);
        }

        /// {@return the socket}
        DatagramEndpoint endpoint() {
            return endpoint;
        }

        /// {@return the server address}
        InetSocketAddress server() {
            return server;
        }

        @Override
        public void send(ByteBuffer message) throws IOException {
            endpoint.send(message, server);
        }

        @Override
        public void sendChannelData(int channel, ByteBuffer data, FrameWriter.Accounting accounting) throws IOException {
            synchronized (channelFrame) {
                channelFrame.clear();
                ChannelData.encodeInto(channelFrame, channel, data, false);
                endpoint.send(channelFrame.flip(), server);
            }
        }

        @Override
        public void sendIndication(InetSocketAddress peer, boolean dontFragment, ByteBuffer data,
                                   FrameWriter.Accounting accounting) throws IOException {
            synchronized (channelFrame) {
                channelFrame.clear();
                SendIndication.encodeInto(channelFrame, peer, dontFragment, data);
                endpoint.send(channelFrame.flip(), server);
            }
        }

        @Override
        public StunClientTransactions transactions() {
            return transactions;
        }

        @Override
        public InetSocketAddress localAddress() {
            return endpoint.localAddress();
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return server;
        }

        @Override
        public boolean isStream() {
            return false;
        }

        @Override
        public void close() {
            endpoint.close();
        }
    }

    /// A TCP or TLS connection to the server, whose messages a [FrameWriter] writes in order from its own thread.
    private static final class StreamLink implements Link {
        /// The connection.
        private final StreamConnection connection;

        /// The writer of the connection.
        private final FrameWriter writer;

        /// The requests outstanding on the link.
        private final StunClientTransactions transactions;

        /// Creates a link over a connection and starts its writer thread, closing the connection when the thread
        /// cannot be started.
        ///
        /// @throws IllegalStateException if the stack's thread factory refuses the writer thread
        StreamLink(StreamConnection connection, ParleyRuntime runtime, MonotonicClock clock) {
            this.connection = connection;
            this.transactions = new StunClientTransactions(clock);
            try {
                this.writer = new FrameWriter(connection, runtime.asSingleFactory(ParleyThreadRole.WRITER), clock,
                        FrameWriter.DEFAULT_MAX_QUEUED_BYTES, STREAM_STALL_TIMEOUT, () -> {
                        });
            } catch (Throwable failure) {
                try {
                    connection.close();
                } catch (IOException closing) {
                    failure.addSuppressed(closing);
                }
                throw failure;
            }
        }

        /// {@return the connection}
        StreamConnection connection() {
            return connection;
        }

        @Override
        public void send(ByteBuffer message) throws IOException {
            var frame = writer.acquire(message.remaining());
            frame.put(message).flip();
            if (!writer.submitControl(frame)) {
                throw new IOException("the frame is longer than the send queue of the TURN connection");
            }
        }

        @Override
        public void sendChannelData(int channel, ByteBuffer data, FrameWriter.Accounting accounting) throws IOException {
            var length = data.remaining();
            var frame = writer.acquire(ChannelData.HEADER_LENGTH + ((length + 3) & ~3));
            ChannelData.encodeInto(frame, channel, data, true);
            submitData(frame.flip(), length, accounting);
        }

        @Override
        public void sendIndication(InetSocketAddress peer, boolean dontFragment, ByteBuffer data,
                                   FrameWriter.Accounting accounting) throws IOException {
            var length = data.remaining();
            var frame = writer.acquire(SendIndication.length(peer, length, dontFragment));
            SendIndication.encodeInto(frame, peer, dontFragment, data);
            submitData(frame.flip(), length, accounting);
        }

        /// Queues a frame relaying a datagram of `length` bytes, reported to `accounting` unless it is `null`.
        private void submitData(ByteBuffer frame, int length, FrameWriter.Accounting accounting) throws IOException {
            if (!writer.submit(frame, accounting, length)) {
                throw new IOException("the frame is longer than the send queue of the TURN connection");
            }
        }

        @Override
        public StunClientTransactions transactions() {
            return transactions;
        }

        @Override
        public InetSocketAddress localAddress() {
            return connection.localAddress();
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return connection.remoteAddress();
        }

        @Override
        public boolean isStream() {
            return true;
        }

        @Override
        public void close() {
            writer.close();
            try {
                connection.close();
            } catch (IOException _) {
                // A failed close leaves nothing to release.
            }
        }

        @Override
        public void awaitThreads() throws InterruptedException {
            writer.awaitTermination();
        }
    }
}
