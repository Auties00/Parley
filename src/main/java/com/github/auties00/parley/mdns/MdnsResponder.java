package com.github.auties00.parley.mdns;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.threads.ContextThreads;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;

/// Answers multicast DNS queries for the `<uuid>.local` names that hide local host candidate addresses.
///
/// A responder listens on one socket per address family: [#open(NetworkStack)] joins `224.0.0.251` on every
/// interface with an IPv4 address and `[ff02::fb]` on every interface with an IPv6 address, so peers that query over
/// either family, IPv6-only links included, get an answer.
///
/// [#register(InetAddress)] generates a fresh name for an address (one name per address, reused when the same
/// address is registered again), answers `A`, `AAAA` and `ANY` queries for it at once, and announces it twice one
/// second apart (RFC 6762 section 8.3), starting one second after registration; it answers queries for it:
/// with a multicast response to a query from port 5353, and a legacy unicast response (the query id echoed, the
/// question repeated, a ten-second time to live) to a query from any other port. Names are not probed, as the mDNS
/// ICE draft allows for UUID names. The first announcement waits the second probing would have taken, because the
/// peer learns a name through signaling and asks for it right away (Firefox within 150 ms): an announcement in that
/// second would hold its answer back under the rate limit below, until the peer's ICE checks had turned the
/// candidate into a peer-reflexive one.
///
/// A question with the unicast-response bit from port 5353 is answered on the group too, as RFC 6762 section 5.4
/// allows: every mDNS stack of a host shares that port, so a unicast datagram to it reaches only one of them (section
/// 15.1), and on a host where the system's resolver and a browser both listen it is often not the browser's.
///
/// A record is multicast on a socket at most once a second, as RFC 6762 section 6 requires, so a host on the link
/// that repeats a query cannot make the responder flood the link with answers: a record asked for within a second of
/// its last multicast there, announcements included, is multicast once that second is over, in one response however
/// many queries asked for it meanwhile. Legacy unicast answers go to the querier alone and are not delayed.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6762.html RFC 6762: Multicast DNS
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-mmusic-mdns-ice-candidates-03 draft-ietf-mmusic-mdns-ice-candidates-03: Using Multicast DNS to protect privacy when exposing ICE candidates
public final class MdnsResponder implements AutoCloseable {
    /// The logger of the responder.
    private static final System.Logger LOGGER = ContextLogger.of(MdnsResponder.class);

    /// The diagnostic context of the responder, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("mdns");

    /// The time to live of a multicast answer, in seconds: the 120 RFC 6762 section 10 recommends for host records.
    static final long TTL = 120;

    /// The time to live of a legacy unicast answer, at most ten seconds per RFC 6762 section 6.7.
    static final long LEGACY_TTL = 10;

    /// The delay between the two unsolicited announcements of a name, the one second RFC 6762 section 8.3 requires.
    static final Duration ANNOUNCE_INTERVAL = Duration.ofSeconds(1);

    /// The delay between the registration of a name and its first announcement, about the 750 milliseconds RFC 6762
    /// section 8.1 gives probing, which UUID names skip, rounded to the rate limit's second, so the answer to a peer
    /// that resolves the name as soon as signaling delivers it is not held back.
    static final Duration ANNOUNCE_DELAY = Duration.ofSeconds(1);

    /// The shortest time between two multicasts of one record on one socket, the one second of RFC 6762 section 6.
    static final Duration MULTICAST_INTERVAL = Duration.ofSeconds(1);

    /// The most names one goodbye response withdraws: an address and an `NSEC` record of a `<uuid>.local` name take
    /// about 120 bytes, so 32 of them stay well inside [MdnsMessage#MAX_LENGTH].
    static final int GOODBYES_PER_MESSAGE = 32;

    /// The factory of the reading threads and of the thread that sends the announcements.
    private final ThreadFactory threadFactory;

    /// The sockets, one per address family.
    private final List<MdnsChannel> channels;

    /// Whether a query's source is on a local link; queries from anywhere else are ignored.
    private final Predicate<? super InetAddress> onLink;

    /// The registered addresses by name.
    private final Map<String, InetAddress> addresses = new ConcurrentHashMap<>();

    /// The registered names by address.
    private final Map<InetAddress, String> names = new ConcurrentHashMap<>();

    /// The clock the multicast interval of a record is measured on.
    private final MonotonicClock clock;

    /// The lock of [#multicasts].
    private final Object multicastLock = new Object();

    /// When the records of each name were last multicast on each socket, and which of them wait for the interval to
    /// pass; guarded by [#multicastLock].
    private final Map<MulticastKey, Multicasts> multicasts = new HashMap<>();

    /// Whether [#close()] ran; set under [#multicastLock], which the threads that wait to announce or multicast wait
    /// on, so the close wakes them.
    private volatile boolean closed;

    /// The threads that announce a name or wait to multicast records asked for too soon, which [#close()] waits for.
    private final Set<Thread> timers = ConcurrentHashMap.newKeySet();

    /// The reading threads that have not given up their socket; the responder closes itself when the last one does.
    private final AtomicInteger readers;

    /// Creates a responder over a socket bound to port 5353 and starts its reading thread; it answers queries from
    /// loopback, link-local, private (`10/8`, `172.16/12`, `192.168/16`) and unique local (`fc00::/7`) sources.
    ///
    /// @param channel       the socket
    /// @param threadFactory the factory of the reading thread
    MdnsResponder(MdnsChannel channel, ThreadFactory threadFactory) {
        this(List.of(Objects.requireNonNull(channel, "channel cannot be null")), threadFactory, OnLink.PRIVATE_SCOPE);
    }

    /// Creates a responder over several sockets bound to port 5353, one per address family, and starts one reading
    /// thread for each.
    ///
    /// @param channels      the sockets, not empty
    /// @param threadFactory the factory of the reading threads
    /// @param onLink        whether a query's source address is on a local link; a query from any other source is
    ///                      ignored, so a host elsewhere cannot learn the address behind a name (RFC 6762 section 11)
    /// @throws IllegalArgumentException if `channels` is empty
    /// @throws IllegalStateException    if `threadFactory` refuses a reading thread; the sockets are then closed
    MdnsResponder(List<MdnsChannel> channels, ThreadFactory threadFactory, Predicate<? super InetAddress> onLink) {
        this(channels, threadFactory, onLink, MonotonicClock.system());
    }

    /// Creates a responder over sockets of the application's own, such as ones bound to port 5353 on its interfaces
    /// or an in-memory link of a test, one per address family, and starts one reading thread for each.
    ///
    /// @param channels the sockets, not empty; the responder owns them from now on and closes them when it closes
    /// @param onLink   whether a query's source address is on a local link; a query from any other source is
    ///                 ignored, so a host elsewhere cannot learn the address behind a name (RFC 6762 section 11)
    /// @param runtime  the runtime whose [ParleyThreadRole#READER] threads read the sockets, whose
    ///                 [ParleyThreadRole#TIMER] threads announce names and multicast records later, and whose clock
    ///                 measures the multicast intervals and announcement delays
    /// @throws IllegalArgumentException if `channels` is empty
    /// @throws IllegalStateException    if the runtime refuses a reading thread; the sockets are then closed
    public MdnsResponder(List<MdnsChannel> channels, Predicate<? super InetAddress> onLink, ParleyRuntime runtime) {
        this(channels, Objects.requireNonNull(runtime, "runtime cannot be null")
                .asSingleFactory(ParleyThreadRole.READER), onLink, runtime.clock());
    }

    /// Creates a responder that measures the multicast interval of its records on `clock`.
    MdnsResponder(List<MdnsChannel> channels, ThreadFactory threadFactory, Predicate<? super InetAddress> onLink,
                  MonotonicClock clock) {
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
        this.onLink = Objects.requireNonNull(onLink, "onLink cannot be null");
        this.threadFactory = Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
        this.channels = List.copyOf(channels);
        if (this.channels.isEmpty()) {
            throw new IllegalArgumentException("a responder needs a socket");
        }
        this.readers = new AtomicInteger(this.channels.size());
        try {
            for (var channel : this.channels) {
                ContextThreads.start(logContext, threadFactory, () -> readLoop(channel));
            }
        } catch (IllegalStateException refused) {
            // Closing the sockets ends the readers already started
            closed = true;
            this.channels.forEach(MdnsChannel::close);
            throw refused;
        }
    }

    /// {@return a responder on the multicast DNS groups of both families, each socket opened with
    /// [NetworkStack#bindMulticast(InetSocketAddress)]: `224.0.0.251:5353` and `[ff02::fb]:5353`}
    ///
    /// A family whose socket the stack cannot open is left out, as long as the other one opens. The reading threads
    /// come from the stack's [NetworkStack#threadFactory()]. Queries are answered only when they come from the
    /// subnet of one of the stack's interfaces, or from a loopback or link-local address.
    ///
    /// @param stack the network stack
    /// @throws IOException if neither socket can be opened
    /// @spec https://www.rfc-editor.org/rfc/rfc6762.html RFC 6762: Multicast DNS
    public static MdnsResponder open(NetworkStack stack) throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        return open(stack, stack.threadFactory(), MonotonicClock.system());
    }

    /// {@return a responder on the multicast DNS groups of both families, as [#open(NetworkStack)] opens it, whose
    /// threads come from `runtime` and which measures time on its clock}
    ///
    /// The sockets are read on the [readers][ParleyRuntime#readerThreads(NetworkStack)] of `stack`, and names are
    /// announced and records multicast later on the runtime's [ParleyThreadRole#TIMER] threads.
    ///
    /// @param stack   the network stack
    /// @param runtime the runtime
    /// @throws IOException if neither socket can be opened
    /// @spec https://www.rfc-editor.org/rfc/rfc6762.html RFC 6762: Multicast DNS
    public static MdnsResponder open(NetworkStack stack, ParleyRuntime runtime) throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return open(stack, MdnsThreads.readers(stack, runtime), runtime.clock());
    }

    /// {@return a responder on the multicast DNS groups of both families, as [#open(NetworkStack)] opens it, whose
    /// reading threads come from `readers` and which measures time on `clock`}
    ///
    /// The threads that announce names and multicast records later come from `readers` too, or, when
    /// [ParleyRuntime#asSingleFactory(ParleyThreadRole)] returned `readers`, from the [ParleyThreadRole#TIMER] role of
    /// its runtime.
    ///
    /// @param stack   the network stack
    /// @param readers the factory of the reading threads
    /// @param clock   the clock of the multicast intervals and announcement delays
    /// @throws IOException if neither socket can be opened
    static MdnsResponder open(NetworkStack stack, ThreadFactory readers, MonotonicClock clock) throws IOException {
        Objects.requireNonNull(stack, "stack cannot be null");
        Objects.requireNonNull(readers, "readers cannot be null");
        Objects.requireNonNull(clock, "clock cannot be null");
        var channels = new ArrayList<MdnsChannel>(2);
        IOException failure = null;
        for (var group : List.of(MdnsChannel.IPV4_GROUP, MdnsChannel.IPV6_GROUP)) {
            try {
                channels.add(new EndpointChannel(stack.bindMulticast(group), group));
            } catch (IOException exception) {
                if (failure == null) {
                    failure = exception;
                } else {
                    failure.addSuppressed(exception);
                }
            }
        }
        if (channels.isEmpty()) {
            throw failure;
        }
        return new MdnsResponder(channels, readers, new OnLink.InterfaceSubnets(stack), clock);
    }

    /// Registers an address under a fresh `<uuid>.local` name, or returns the name it already has.
    ///
    /// A new name is answered for at once and announced one second later and again one second after that, from a
    /// thread of the responder's, unless the responder is closed meanwhile; the call does not wait for the
    /// announcements.
    ///
    /// @param address the address to hide
    /// @return the name
    /// @throws IllegalStateException if the responder is closed, by [#close()] or because none of its sockets can be
    ///                               read any more, or if its factory refuses the thread that announces the name,
    ///                               which is then not registered
    public String register(InetAddress address) {
        Objects.requireNonNull(address, "address cannot be null");
        if (closed) {
            throw new IllegalStateException("the mDNS responder is closed");
        }
        var existing = names.get(address);
        if (existing != null) {
            return existing;
        }
        var name = UUID.randomUUID() + ".local";
        var previous = names.putIfAbsent(address, name);
        if (previous != null) {
            return previous;
        }
        addresses.put(name, address);
        try {
            ContextThreads.start(logContext, ParleyRuntime.roleThreads(threadFactory, ParleyThreadRole.TIMER),
                    () -> runTimer(() -> announceTwice(name, address)));
        } catch (IllegalStateException refused) {
            addresses.remove(name, address);
            names.remove(address, name);
            throw refused;
        }
        return name;
    }

    /// Sends the two announcements of a name, [#ANNOUNCE_DELAY] after its registration and [#ANNOUNCE_INTERVAL] apart,
    /// unless the responder closed or the name was dropped meanwhile; a single multicast frame is often lost on a
    /// wireless link, hence the second.
    private void announceTwice(String name, InetAddress address) {
        for (var delay : List.of(ANNOUNCE_DELAY, ANNOUNCE_INTERVAL)) {
            if (!awaitOpen(delay) || !address.equals(addresses.get(name))) {
                return;
            }
            announce(name, address);
        }
    }

    /// Runs the body of a thread that announces a name or waits to multicast records, unless the responder closed,
    /// keeping the thread in [#timers] meanwhile so that [#close()] waits for it.
    private void runTimer(Runnable body) {
        var thread = Thread.currentThread();
        timers.add(thread);
        try {
            // a close that missed this thread in its snapshot of the timers set the flag first, so the body is skipped
            if (!closed) {
                body.run();
            }
        } finally {
            timers.remove(thread);
        }
    }

    /// Waits `delay`, or until the responder closes or the thread is interrupted, if sooner.
    ///
    /// @return whether the responder is still open and the thread was not interrupted; the interrupt status is kept
    private boolean awaitOpen(Duration delay) {
        var deadline = clock.nanos() + delay.toNanos();
        synchronized (multicastLock) {
            while (!closed) {
                var left = deadline - clock.nanos();
                if (left <= 0) {
                    return true;
                }
                try {
                    TimeUnit.NANOSECONDS.timedWait(multicastLock, left);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
            return false;
        }
    }

    /// Sends one unsolicited multicast response for a name on every socket, ignoring a failure.
    private void announce(String name, InetAddress address) {
        for (var channel : channels) {
            multicast(channel, List.of(new Asked(name, address, true)));
        }
    }

    /// Multicasts the records of `asked` on `channel` in one response, except those multicast there less than
    /// [#MULTICAST_INTERVAL] ago, which a thread of the responder's factory multicasts once the interval is over;
    /// a failure to send is ignored.
    private void multicast(MdnsChannel channel, List<Asked> asked) {
        var answers = new ArrayList<MdnsMessage.Answer>(asked.size());
        var additionals = new ArrayList<MdnsMessage.Answer>(asked.size());
        var deferred = new ArrayList<MulticastKey>(0);
        synchronized (multicastLock) {
            if (closed) {
                return;
            }
            var now = clock.nanos();
            for (var item : asked) {
                var key = new MulticastKey(channel, item.name());
                var records = multicasts.computeIfAbsent(key, _ -> new Multicasts());
                var address = item.positive() && records.address.claim(now);
                var nsec = records.nsec.claim(now);
                if (address) {
                    answers.add(MdnsMessage.Answer.address(item.name(), item.address(), TTL, true));
                }
                if (nsec) {
                    (address ? additionals : answers).add(nsec(item.name(), item.address(), TTL, true));
                }
                records.address.due |= item.positive() && !address;
                records.nsec.due |= !nsec;
                if ((records.address.due || records.nsec.due) && !records.scheduled) {
                    records.scheduled = true;
                    deferred.add(key);
                }
            }
        }
        if (!answers.isEmpty()) {
            try {
                channel.send(new MdnsMessage(0, true, List.of(), answers, additionals).encode(), channel.group());
            } catch (IOException | RuntimeException exception) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot multicast an mDNS response", exception);
                }
            }
        }
        for (var key : deferred) {
            try {
                ContextThreads.start(logContext, ParleyRuntime.roleThreads(threadFactory, ParleyThreadRole.TIMER),
                        () -> runTimer(() -> multicastLater(key)));
            } catch (IllegalStateException refused) {
                // The records are multicast again the next time they are asked for once the interval is over
                synchronized (multicastLock) {
                    var records = multicasts.get(key);
                    if (records != null) {
                        records.scheduled = false;
                    }
                }
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot defer an mDNS response", refused);
                }
            }
        }
    }

    /// Waits until the records of a name that were asked for too soon may be multicast again on their socket, then
    /// multicasts them, unless the responder closed or the name was dropped meanwhile.
    private void multicastLater(MulticastKey key) {
        long wait;
        synchronized (multicastLock) {
            var records = multicasts.get(key);
            if (records == null) {
                return;
            }
            wait = records.eligibleAt() - clock.nanos();
        }
        if (wait > 0 && !awaitOpen(Duration.ofNanos(wait))) {
            return;
        }
        boolean positive;
        synchronized (multicastLock) {
            var records = multicasts.get(key);
            if (records == null) {
                return;
            }
            positive = records.address.due;
            records.address.due = false;
            records.nsec.due = false;
            records.scheduled = false;
        }
        var address = addresses.get(key.name());
        if (!closed && address != null) {
            multicast(key.channel(), List.of(new Asked(key.name(), address, positive)));
        }
    }

    /// Reads queries from one socket until the responder closes, answering the ones about registered names on that
    /// socket.
    ///
    /// A failed receive while the responder is open is retried as [MdnsReads] paces it; once it gives the socket up,
    /// the thread ends, and the last thread to end closes the responder, so that [#register(InetAddress)] reports a
    /// responder nobody can reach instead of handing out names it never answers for.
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
                if (closed) {
                    return;
                }
                if (!reads.retry(exception, "responder")) {
                    if (readers.decrementAndGet() == 0) {
                        close();
                    }
                    return;
                }
                continue;
            }
            buffer.flip();
            try {
                var query = MdnsMessage.decode(buffer);
                if (!query.response()) {
                    answer(channel, query, source);
                }
            } catch (MdnsFormatException | RuntimeException exception) {
                if (LOGGER.isLoggable(Level.TRACE)) {
                    LOGGER.log(Level.TRACE, "ignoring a malformed mDNS message", exception);
                }
            }
        }
    }

    /// Answers the questions of one query about registered names, on the socket the query arrived on.
    ///
    /// Each registered name is answered once, however many questions repeat it: a query can repeat a name with two-
    /// byte compression pointers while every answer carries the whole name, so answering each repeat would let an
    /// on-link host reflect a response sixteen times its query's size at a spoofed neighbour.
    ///
    /// A question for a type the name has no record of (the `AAAA` of an IPv4 name, say) is answered with an `NSEC`
    /// record asserting that only its address type exists, as RFC 6762 section 6.1 requires, and a positive answer
    /// carries the same record as additional data: a querier that asks for both address types, as browsers do, then
    /// finishes at once instead of waiting out the type nobody answers.
    ///
    /// A multicast answer the query already lists in its answer section with at least half of [#TTL] left is not
    /// sent, the known-answer suppression of RFC 6762 section 7.1; a legacy unicast querier always gets its answer.
    void answer(MdnsChannel channel, MdnsMessage query, InetSocketAddress source) {
        if (source.getAddress() == null || !onLink.test(source.getAddress())) {
            return;
        }
        var legacy = source.getPort() != 5353;
        // per name asked about, whether a question asked for its address type (or any type)
        var asked = new LinkedHashMap<String, Boolean>();
        var answered = new ArrayList<MdnsMessage.Question>();
        for (var question : query.questions()) {
            var address = addresses.get(question.name());
            if (address == null || !question.internet()) {
                continue;
            }
            var type = address instanceof Inet4Address ? MdnsMessage.TYPE_A : MdnsMessage.TYPE_AAAA;
            var positive = question.type() == type || question.type() == MdnsMessage.TYPE_ANY;
            var previous = asked.putIfAbsent(question.name(), positive);
            if (previous == null) {
                answered.add(question);
            } else if (positive && !previous) {
                asked.put(question.name(), true);
            }
        }
        if (asked.isEmpty()) {
            return;
        }
        if (!legacy) {
            var multicast = new ArrayList<Asked>(asked.size());
            asked.forEach((name, positive) -> {
                var address = addresses.get(name);
                if (address != null && !known(query, name, address, positive)) {
                    multicast.add(new Asked(name, address, positive));
                }
            });
            if (!multicast.isEmpty()) {
                multicast(channel, multicast);
            }
            return;
        }
        var answers = new ArrayList<MdnsMessage.Answer>(asked.size());
        var additionals = new ArrayList<MdnsMessage.Answer>(asked.size());
        asked.forEach((name, positive) -> {
            var address = addresses.get(name);
            if (address == null) {
                return;
            }
            if (positive) {
                answers.add(MdnsMessage.Answer.address(name, address, LEGACY_TTL, false));
                additionals.add(nsec(name, address, LEGACY_TTL, false));
            } else {
                answers.add(nsec(name, address, LEGACY_TTL, false));
            }
        });
        if (answers.isEmpty()) {
            return;
        }
        var response = new MdnsMessage(query.id(), true, answered, answers, additionals);
        try {
            channel.send(response.encode(), source);
        } catch (IOException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "cannot send an mDNS answer", exception);
            }
        }
    }

    /// {@return whether the answer section of `query` lists the record a multicast response would answer with, the
    /// address record of `name` when `positive` and its `NSEC` record otherwise, with a time to live of at least half
    /// of [#TTL]}
    private static boolean known(MdnsMessage query, String name, InetAddress address, boolean positive) {
        var type = !positive ? MdnsMessage.TYPE_NSEC : address instanceof Inet4Address ? MdnsMessage.TYPE_A : MdnsMessage.TYPE_AAAA;
        for (var answer : query.answers()) {
            if (answer.type() == type && answer.recordClass() == MdnsMessage.CLASS_IN && answer.ttl() >= TTL / 2
                    && answer.name().equals(name)
                    && Arrays.equals(answer.data(), positive ? address.getAddress() : nsec(name, address, TTL, true).data())) {
                return true;
            }
        }
        return false;
    }

    /// {@return the `NSEC` record asserting that a registered name has only the address type of `address`}
    private static MdnsMessage.Answer nsec(String name, InetAddress address, long ttl, boolean cacheFlush) {
        return MdnsMessage.Answer.nsec(name, address instanceof Inet4Address ? MdnsMessage.TYPE_A : MdnsMessage.TYPE_AAAA,
                ttl, cacheFlush);
    }

    /// Withdraws every name, closes the sockets and forgets the names, and returns once the threads that announce names
    /// or wait to multicast records have ended. A caller whose thread is interrupted gets the same wait, and its
    /// interrupt status is set again on return. Calling it again has no effect.
    ///
    /// Before the sockets close, each registered name's address and `NSEC` records are multicast once on every
    /// socket with a time to live of zero, the goodbye of RFC 6762 section 10.1, so hosts on the link drop them from
    /// their caches at once instead of keeping a dead name for the 120 seconds its announcements gave; a failure to
    /// send is ignored.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc6762.html RFC 6762: Multicast DNS
    @Override
    public void close() {
        synchronized (multicastLock) {
            if (closed) {
                return;
            }
            closed = true;
            multicasts.clear();
            multicastLock.notifyAll();
        }
        var registered = List.copyOf(addresses.entrySet());
        for (var channel : channels) {
            sendGoodbyes(channel, registered);
        }
        channels.forEach(MdnsChannel::close);
        addresses.clear();
        names.clear();
        var interrupted = false;
        for (var thread : List.copyOf(timers)) {
            if (thread == Thread.currentThread()) {
                continue;
            }
            while (true) {
                try {
                    thread.join();
                    break;
                } catch (InterruptedException exception) {
                    interrupted = true;
                }
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    /// Multicasts the goodbye of every name in `registered` on `channel`, in as few responses as fit
    /// [#GOODBYES_PER_MESSAGE] names each.
    private void sendGoodbyes(MdnsChannel channel, List<Map.Entry<String, InetAddress>> registered) {
        for (var start = 0; start < registered.size(); start += GOODBYES_PER_MESSAGE) {
            var batch = registered.subList(start, Math.min(registered.size(), start + GOODBYES_PER_MESSAGE));
            var answers = new ArrayList<MdnsMessage.Answer>(batch.size() * 2);
            for (var entry : batch) {
                answers.add(MdnsMessage.Answer.address(entry.getKey(), entry.getValue(), 0, true));
                answers.add(nsec(entry.getKey(), entry.getValue(), 0, true));
            }
            try {
                channel.send(new MdnsMessage(0, true, List.of(), answers, List.of()).encode(), channel.group());
            } catch (IOException | RuntimeException exception) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot multicast an mDNS goodbye", exception);
                }
            }
        }
    }

    /// A registered name asked about, with whether its address record was asked for or only its `NSEC` record.
    ///
    /// @param name     the name
    /// @param address  the address registered under it
    /// @param positive whether the address record is asked for, the `NSEC` record coming along as additional data
    private record Asked(String name, InetAddress address, boolean positive) {
    }

    /// The records of one name on one socket.
    ///
    /// @param channel the socket
    /// @param name    the name
    private record MulticastKey(MdnsChannel channel, String name) {
    }

    /// When the address and `NSEC` records of one name were last multicast on one socket, and whether a thread waits
    /// to multicast the ones asked for too soon; guarded by the responder's multicast lock.
    private static final class Multicasts {
        /// The address record.
        final Multicast address = new Multicast();

        /// The `NSEC` record.
        final Multicast nsec = new Multicast();

        /// Whether a thread waits to multicast the due records.
        boolean scheduled;

        /// {@return the time from which every due record may be multicast again}
        long eligibleAt() {
            var at = Long.MIN_VALUE;
            if (address.due) {
                at = Math.max(at, address.lastNanos + MULTICAST_INTERVAL.toNanos());
            }
            if (nsec.due) {
                at = Math.max(at, nsec.lastNanos + MULTICAST_INTERVAL.toNanos());
            }
            return at;
        }
    }

    /// When one record was last multicast on one socket.
    private static final class Multicast {
        /// Whether the record was ever multicast.
        boolean sent;

        /// The clock reading of its last multicast.
        long lastNanos;

        /// Whether it was asked for too soon and waits for the interval to pass.
        boolean due;

        /// {@return whether the record may be multicast at `now`, recording the multicast when it may}
        boolean claim(long now) {
            if (sent && now - lastNanos < MULTICAST_INTERVAL.toNanos()) {
                return false;
            }
            sent = true;
            lastNanos = now;
            return true;
        }
    }
}
