package com.github.auties00.parley.mdns;

import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/// Resolves the `<uuid>.local` names of remote mDNS ICE candidates with one-shot multicast DNS queries.
///
/// A query asks for `A` and `AAAA` with the unicast-response bit set, from an ephemeral port, so a responder that
/// follows RFC 6762 section 6.7 answers the resolver directly; it goes to the group of each socket's family,
/// `224.0.0.251` and, when an IPv6 socket could be opened, `[ff02::fb]`. Some responders answer every query on the
/// group instead (Chrome's does, for the names of its host candidates), so the resolver also listens on the groups
/// it can join. Only names in the format the mDNS ICE draft defines (a version 4 UUID followed by `.local`)
/// are resolved, and a name that answers with more than one address resolves to nothing, as the draft recommends.
///
/// Answers are untrusted: one is accepted only for a name a lookup is waiting for, and only from source port 5353
/// (RFC 6762 section 6) of an on-link source (section 11), so a host elsewhere, or an unprivileged application on
/// the link, cannot plant mappings. Accepted answers are cached for their time to
/// live, at most two minutes, in a cache of at most [#CACHE_CAPACITY] names that evicts the least recently used.
/// Only Internet-class records count; a goodbye (a record with a time to live of zero, RFC 6762 section 10.1) never
/// answers a lookup and removes the address it withdraws from the cache.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6762.html RFC 6762: Multicast DNS
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-mmusic-mdns-ice-candidates-03 draft-ietf-mmusic-mdns-ice-candidates-03: Using Multicast DNS to protect privacy when exposing ICE candidates
public final class MdnsResolver implements AutoCloseable {
    /// The diagnostic context of the resolver, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("mdns");

    /// The most names the cache holds.
    public static final int CACHE_CAPACITY = 256;

    /// The port every multicast DNS response comes from (RFC 6762 section 6).
    private static final int MDNS_PORT = 5353;

    /// The format of the names the resolver accepts.
    private static final Pattern ICE_NAME = Pattern.compile(
            "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\.local$");

    /// How often a query is repeated while the resolver waits, the one-second interval of RFC 6762 section 5.2.
    private static final long REPEAT_NANOS = Duration.ofSeconds(1).toNanos();

    /// The sockets queries are sent from, one per address family.
    private final List<MdnsChannel> channels;

    /// The clock of cache lifetimes and lookup timeouts.
    private final MonotonicClock clock;

    /// The sockets that only receive: members of the multicast groups, for the answers sent there.
    private final List<MdnsChannel> listeners;

    /// Whether a source address is on a local link.
    private final Predicate<? super InetAddress> onLink;

    /// The outstanding lookups by name; a lookup stays while any caller of [#resolve(String, Duration)] waits on it.
    private final Map<String, Lookup> lookups = new ConcurrentHashMap<>();

    /// The cached answers by name, least recently used first; guarded by itself.
    private final LinkedHashMap<String, Cached> cache = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Cached> eldest) {
            return size() > CACHE_CAPACITY;
        }
    };

    /// The source of query ids.
    private final SecureRandom random = new SecureRandom();

    /// The answers dropped because no lookup waited for them or their source was not on-link.
    private final java.util.concurrent.atomic.AtomicLong rejectedAnswers = new java.util.concurrent.atomic.AtomicLong();

    /// Whether [#close()] ran.
    private volatile boolean closed;

    /// Creates a resolver over a socket and starts its reading thread; it accepts answers from loopback, link-local,
    /// private (`10/8`, `172.16/12`, `192.168/16`) and unique local (`fc00::/7`) sources.
    ///
    /// @param channel       the socket
    /// @param threadFactory the factory of the reading thread
    MdnsResolver(MdnsChannel channel, ThreadFactory threadFactory) {
        this(List.of(Objects.requireNonNull(channel, "channel cannot be null")), threadFactory, OnLink.PRIVATE_SCOPE);
    }

    /// Creates a resolver over several sockets and starts one reading thread for each.
    ///
    /// @param channels      the sockets, not empty; each sends queries to its [MdnsChannel#group()]
    /// @param threadFactory the factory of the reading threads
    /// @param onLink        whether an answer's source address is on a local link
    /// @throws IllegalArgumentException if `channels` is empty
    MdnsResolver(List<MdnsChannel> channels, ThreadFactory threadFactory, Predicate<? super InetAddress> onLink) {
        this(channels, List.of(), threadFactory, onLink);
    }

    /// Creates a resolver that sends its queries from `channels` and also reads the answers that reach `listeners`,
    /// and starts one reading thread for each socket.
    ///
    /// A listener is a member of a multicast DNS group: it receives the answers a responder sends to the group
    /// rather than to the querier's port, and never sends.
    ///
    /// @param channels      the sockets, not empty; each sends queries to its [MdnsChannel#group()]
    /// @param listeners     the sockets that only receive, possibly empty
    /// @param threadFactory the factory of the reading threads
    /// @param onLink        whether an answer's source address is on a local link
    /// @throws IllegalArgumentException if `channels` is empty
    /// @throws IllegalStateException    if `threadFactory` refuses a reading thread; the sockets are then closed
    MdnsResolver(List<MdnsChannel> channels, List<MdnsChannel> listeners, ThreadFactory threadFactory,
                 Predicate<? super InetAddress> onLink) {
        this(channels, listeners, threadFactory, onLink, MonotonicClock.system());
    }

    /// Creates a resolver over sockets of the application's own, such as an in-memory link of a test, that sends its
    /// queries from `channels` and also reads the answers that reach `listeners`, and starts one reading thread for
    /// each socket.
    ///
    /// A listener is a member of a multicast DNS group: it receives the answers a responder sends to the group
    /// rather than to the querier's port, and never sends.
    ///
    /// @param channels  the sockets, not empty; each sends queries to its [MdnsChannel#group()]
    /// @param listeners the sockets that only receive, possibly empty
    /// @param onLink    whether an answer's source address is on a local link
    /// @param runtime   the runtime whose [ParleyThreadRole#READER] threads read the sockets and whose clock measures
    ///                  the lifetime of cached answers and the timeout of lookups
    /// @throws IllegalArgumentException if `channels` is empty
    /// @throws IllegalStateException    if the runtime refuses a reading thread; the sockets are then closed
    public MdnsResolver(List<MdnsChannel> channels, List<MdnsChannel> listeners, Predicate<? super InetAddress> onLink,
                        ParleyRuntime runtime) {
        this(channels, listeners, Objects.requireNonNull(runtime, "runtime cannot be null")
                .asSingleFactory(ParleyThreadRole.READER), onLink, runtime.clock());
    }

    /// Creates a resolver as [#MdnsResolver(List,List,ThreadFactory,Predicate)] does, measuring the lifetime of
    /// cached answers and the timeout of lookups on `clock`.
    ///
    /// @param channels      the sockets, not empty; each sends queries to its [MdnsChannel#group()]
    /// @param listeners     the sockets that only receive, possibly empty
    /// @param threadFactory the factory of the reading threads
    /// @param onLink        whether an answer's source address is on a local link
    /// @param clock         the clock of cache lifetimes and lookup timeouts
    /// @throws IllegalArgumentException if `channels` is empty
    /// @throws IllegalStateException    if `threadFactory` refuses a reading thread; the sockets are then closed
    MdnsResolver(List<MdnsChannel> channels, List<MdnsChannel> listeners, ThreadFactory threadFactory,
                 Predicate<? super InetAddress> onLink, MonotonicClock clock) {
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
        this.channels = List.copyOf(channels);
        this.listeners = List.copyOf(listeners);
        this.onLink = Objects.requireNonNull(onLink, "onLink cannot be null");
        if (this.channels.isEmpty()) {
            throw new IllegalArgumentException("a resolver needs a socket");
        }
        try {
            for (var channel : this.listeners) {
                ContextThreads.start(logContext, threadFactory, () -> readLoop(channel));
            }
            for (var channel : this.channels) {
                ContextThreads.start(logContext, threadFactory, () -> readLoop(channel));
            }
        } catch (IllegalStateException refused) {
            // Closing the sockets ends the readers already started
            this.listeners.forEach(MdnsChannel::close);
            this.channels.forEach(MdnsChannel::close);
            throw refused;
        }
    }

    /// {@return a resolver whose queries leave from ephemeral UDP ports of `stack`, an IPv4 one and, when it can be
    /// bound, an IPv6 one, and which also listens on the multicast DNS groups it can join, accepting answers from the
    /// subnets of the stack's interfaces and from link-local sources}
    ///
    /// The query sockets are plain [NetworkStack#bindUdp(InetSocketAddress)] sockets: a one-shot query from a port
    /// other than 5353 is answered by unicast to that port (RFC 6762 sections 5.1 and 6.7). A responder that answers
    /// on the group instead reaches the [group members][NetworkStack#bindMulticast(InetSocketAddress)] the resolver
    /// opens next to them; a group the stack cannot join leaves the resolver with the unicast answers only.
    ///
    /// @param stack the network stack
    /// @throws IOException if the IPv4 query socket cannot be bound
    public static MdnsResolver open(NetworkStack stack) throws IOException {
        return open(stack, stack.threadFactory(), MonotonicClock.system());
    }

    /// {@return a resolver opened as [#open(NetworkStack)] opens it, whose sockets are read on the
    /// [readers][ParleyRuntime#readerThreads(NetworkStack)] of `stack` and which measures time on the runtime's
    /// clock}
    ///
    /// @param stack   the network stack
    /// @param runtime the runtime
    /// @throws IOException if the IPv4 query socket cannot be bound
    public static MdnsResolver open(NetworkStack stack, ParleyRuntime runtime) throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return open(stack, MdnsThreads.readers(stack, runtime), runtime.clock());
    }

    /// {@return a resolver opened as [#open(NetworkStack)] opens it, whose reading threads come from `readers` and
    /// which measures time on `clock`}
    ///
    /// @param stack   the network stack
    /// @param readers the factory of the reading threads
    /// @param clock   the clock of cache lifetimes and lookup timeouts
    /// @throws IOException if the IPv4 query socket cannot be bound
    static MdnsResolver open(NetworkStack stack, ThreadFactory readers, MonotonicClock clock) throws IOException {
        Objects.requireNonNull(readers, "readers cannot be null");
        Objects.requireNonNull(clock, "clock cannot be null");
        var channels = new ArrayList<MdnsChannel>(2);
        channels.add(new EndpointChannel(stack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("0.0.0.0"), 0)),
                MdnsChannel.IPV4_GROUP));
        try {
            channels.add(new EndpointChannel(stack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("::"), 0)),
                    MdnsChannel.IPV6_GROUP));
        } catch (IOException | RuntimeException _) {
            // No IPv6 on this host: queries go over IPv4 only.
        }
        var listeners = new ArrayList<MdnsChannel>(2);
        for (var channel : channels) {
            try {
                listeners.add(new EndpointChannel(stack.bindMulticast(channel.group()), channel.group()));
            } catch (IOException | RuntimeException _) {
                // No membership for this family: only the answers sent to the query socket arrive.
            }
        }
        try {
            return new MdnsResolver(channels, listeners, readers, new OnLink.InterfaceSubnets(stack), clock);
        } catch (RuntimeException exception) {
            channels.forEach(MdnsChannel::close);
            listeners.forEach(MdnsChannel::close);
            throw exception;
        }
    }

    /// {@return whether `name` has the format of an mDNS ICE candidate name, `<uuid v4>.local`}
    ///
    /// @param name the name, compared case-insensitively
    public static boolean isIceName(String name) {
        return ICE_NAME.matcher(name.toLowerCase(Locale.ROOT)).matches();
    }

    /// Resolves a name, blocking until an answer arrives or the timeout elapses.
    ///
    /// @param name    the name, `<uuid>.local`
    /// @param timeout the longest time to wait
    /// @return the address, or an empty optional when the name is not an ICE name, nobody answered, or the answer
    ///         held more than one address
    /// @throws InterruptedException if the calling thread is interrupted
    public Optional<InetAddress> resolve(String name, Duration timeout) throws InterruptedException {
        Objects.requireNonNull(name, "name cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var key = name.toLowerCase(Locale.ROOT);
        if (closed || !isIceName(key)) {
            return Optional.empty();
        }
        Cached cached;
        synchronized (cache) {
            cached = cache.get(key);
        }
        if (cached != null && cached.expiresAt - clock.nanos() > 0) {
            return Optional.of(cached.address);
        }
        // Callers of one name share a lookup; each holds it until it returns, so the caller with the shortest
        // timeout cannot remove the entry the others still wait on, which would turn their answer away
        var lookup = lookups.compute(key, (_, existing) -> {
            var shared = existing == null ? new Lookup() : existing;
            shared.waiters++;
            return shared;
        });
        var deadline = Timeouts.deadline(clock.nanos(), timeout);
        try {
            while (true) {
                var now = clock.nanos();
                if (deadline - now <= 0 || closed) {
                    return Optional.empty();
                }
                sendQuery(key);
                var result = lookup.await(Math.min(REPEAT_NANOS, deadline - now), clock);
                if (result != null) {
                    return result.size() == 1 ? Optional.of(result.getFirst()) : Optional.empty();
                }
            }
        } finally {
            lookups.computeIfPresent(key, (_, existing) -> existing != lookup || --existing.waiters > 0 ? existing : null);
        }
    }

    /// {@return the number of names cached}
    int cachedNames() {
        synchronized (cache) {
            return cache.size();
        }
    }

    /// {@return the answers dropped because no lookup waited for their name, or their source was not on-link or not
    /// port 5353}
    long rejectedAnswers() {
        return rejectedAnswers.get();
    }

    /// Sends a one-shot query for `A` and `AAAA` on every socket, ignoring a failure (the next repeat may succeed).
    private void sendQuery(String name) {
        var query = new MdnsMessage(random.nextInt(0x10000), false, List.of(
                new MdnsMessage.Question(name, MdnsMessage.TYPE_A, true),
                new MdnsMessage.Question(name, MdnsMessage.TYPE_AAAA, true)), List.of());
        for (var channel : channels) {
            try {
                channel.send(query.encode(), channel.group());
            } catch (IOException | RuntimeException _) {
                // A lost query is repeated after a second.
            }
        }
    }

    /// Reads responses from one socket until the resolver closes, completing the lookups they answer.
    ///
    /// A failed receive while the resolver is open is retried as [MdnsReads] paces it, and the socket is given up
    /// only after that, with a warning.
    private void readLoop(MdnsChannel channel) {
        var buffer = ByteBuffer.allocate(MdnsMessage.MAX_LENGTH);
        var reads = new MdnsReads();
        while (!closed) {
            buffer.clear();
            InetSocketAddress source;
            try {
                source = channel.receive(buffer);
                reads.succeeded();
            } catch (IOException exception) {
                if (closed || !reads.retry(exception, "resolver")) {
                    return;
                }
                continue;
            }
            buffer.flip();
            MdnsMessage message;
            try {
                message = MdnsMessage.decode(buffer);
            } catch (MdnsFormatException exception) {
                continue;
            }
            if (!message.response()) {
                continue;
            }
            // RFC 6762 section 6: a response from a port other than 5353 is silently ignored, which keeps an
            // unprivileged application on the link from answering for a name; unicast replies to one-shot queries
            // come from 5353 too (section 6.7)
            if (source == null || source.getAddress() == null || source.getPort() != MDNS_PORT
                    || !onLink.test(source.getAddress())) {
                rejectedAnswers.incrementAndGet();
                continue;
            }
            var byName = new HashMap<String, List<InetAddress>>();
            var ttls = new HashMap<String, Long>();
            for (var answer : message.answers()) {
                var resolved = answer.address();
                if (resolved.isEmpty()) {
                    continue;
                }
                var address = resolved.get();
                var name = answer.name().toLowerCase(Locale.ROOT);
                if (answer.goodbye()) {
                    evict(name, address);
                    continue;
                }
                if (!lookups.containsKey(name)) {
                    rejectedAnswers.incrementAndGet();
                    continue;
                }
                byName.computeIfAbsent(name, _ -> new ArrayList<>()).add(address);
                ttls.merge(name, answer.ttl(), Math::min);
            }
            byName.forEach((name, addresses) -> {
                var distinct = addresses.stream().distinct().toList();
                if (distinct.size() == 1) {
                    var ttl = Math.min(ttls.get(name), 120);
                    var entry = new Cached(distinct.getFirst(), clock.nanos() + Duration.ofSeconds(ttl).toNanos());
                    synchronized (cache) {
                        cache.put(name, entry);
                    }
                }
                var lookup = lookups.get(name);
                if (lookup != null) {
                    lookup.complete(distinct);
                }
            });
        }
    }

    /// Forgets the cached answer of `name` when it holds `address`, the address a goodbye withdraws.
    ///
    /// RFC 6762 section 10.1 has a querier keep a withdrawn record for one more second; a candidate address is
    /// dropped at once instead, since ICE gains nothing from pairing an address its owner has given up.
    private void evict(String name, InetAddress address) {
        synchronized (cache) {
            var cached = cache.get(name);
            if (cached != null && cached.address.equals(address)) {
                cache.remove(name);
            }
        }
    }

    /// Closes the sockets; lookups in progress return an empty optional. Calling it again has no effect.
    @Override
    public void close() {
        closed = true;
        channels.forEach(MdnsChannel::close);
        listeners.forEach(MdnsChannel::close);
        lookups.values().forEach(lookup -> lookup.complete(List.of()));
    }

    /// A cached answer.
    ///
    /// @param address   the address
    /// @param expiresAt the time of the resolver's clock the answer expires at
    private record Cached(InetAddress address, long expiresAt) {
    }

    /// An outstanding lookup.
    private static final class Lookup {
        /// The callers waiting on the lookup; read and written only inside the [#lookups] map's `compute` functions,
        /// which run atomically for one name.
        private int waiters;

        /// The lock guarding [#result].
        private final Object lock = new Object();

        /// The addresses answered, or `null` before an answer; guarded by [#lock].
        private List<InetAddress> result;

        /// Records an answer and wakes the waiting threads.
        void complete(List<InetAddress> addresses) {
            synchronized (lock) {
                if (result == null) {
                    result = List.copyOf(addresses);
                    lock.notifyAll();
                }
            }
        }

        /// {@return the answer, or `null` when `nanos` of `clock` elapsed first}
        List<InetAddress> await(long nanos, MonotonicClock clock) throws InterruptedException {
            var deadline = clock.nanos() + nanos;
            synchronized (lock) {
                while (result == null) {
                    var left = deadline - clock.nanos();
                    if (left <= 0) {
                        return null;
                    }
                    java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(lock, left);
                }
                return result;
            }
        }
    }
}
