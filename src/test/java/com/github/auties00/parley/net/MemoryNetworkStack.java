package com.github.auties00.parley.net;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Predicate;

/// An in-memory UDP network for tests: endpoints of every stack built on one [Network] reach each other by address,
/// a datagram sent to a multicast group reaches every endpoint that joined it with [#bindMulticast(InetSocketAddress)],
/// every datagram sent is recorded, and a drop filter simulates loss. A socket bound to the wildcard address sends
/// from the stack's first interface address of its family, as a host's routing would pick. TCP is not supported.
///
/// A stack built with a [Nat] sits behind it: datagrams to anything but another host of the same NAT leave from a
/// mapping on the NAT's public address, allocated and filtered as RFC 4787 describes for the NAT's [NatType], and
/// datagrams to a mapping reach the host only when the filter lets them in. Mappings never expire; [Nat#rebind()]
/// drops them.
///
/// @spec https://www.rfc-editor.org/rfc/rfc4787.html RFC 4787: Network Address Translation (NAT) Behavioral Requirements for Unicast UDP
public final class MemoryNetworkStack implements NetworkStack {
    /// The network the stack's endpoints join.
    private final Network network;

    /// The interfaces the stack reports.
    private volatile List<NetworkInterfaceAddress> interfaces;

    /// The endpoints the stack bound.
    private final List<MemoryEndpoint> endpoints = new CopyOnWriteArrayList<>();

    /// The thread factory.
    private final ThreadFactory threadFactory = Thread.ofVirtual().name("memory-net-", 0).factory();

    /// The NAT the stack's host sits behind, or `null` for a host on the public network.
    private final Nat nat;

    /// Creates a stack.
    ///
    /// @param network    the shared network
    /// @param interfaces the interfaces to report
    public MemoryNetworkStack(Network network, List<NetworkInterfaceAddress> interfaces) {
        this(network, interfaces, null);
    }

    /// Creates a stack whose host sits behind a NAT.
    ///
    /// @param network    the shared network
    /// @param interfaces the interfaces to report, with the host's private addresses
    /// @param nat        the NAT, from [Network#nat(InetAddress, NatType, boolean)], or `null` for none
    public MemoryNetworkStack(Network network, List<NetworkInterfaceAddress> interfaces, Nat nat) {
        this.network = network;
        this.interfaces = List.copyOf(interfaces);
        this.nat = nat;
        if (nat != null) {
            interfaces.forEach(address -> nat.hosts.add(address.address()));
        }
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) {
        var port = local.getPort() == 0 ? network.nextPort.incrementAndGet() : local.getPort();
        var bound = local.getAddress();
        if (bound.isAnyLocalAddress()) {
            var family = bound instanceof java.net.Inet4Address;
            bound = interfaces.stream().map(NetworkInterfaceAddress::address)
                    .filter(candidate -> (candidate instanceof java.net.Inet4Address) == family)
                    .findFirst().orElse(bound);
        }
        var address = new InetSocketAddress(bound, port);
        var endpoint = new MemoryEndpoint(network, address, nat);
        network.endpoints.put(address, endpoint);
        endpoints.add(endpoint);
        return endpoint;
    }

    /// Replaces the interfaces the stack reports, as a network change does: endpoints bound on an address no
    /// interface carries any more are closed, as the socket of a vanished interface stops working.
    ///
    /// @param interfaces the interfaces from now on
    public void setInterfaces(List<NetworkInterfaceAddress> interfaces) {
        this.interfaces = List.copyOf(interfaces);
        var addresses = interfaces.stream().map(NetworkInterfaceAddress::address).toList();
        if (nat != null) {
            nat.hosts.addAll(addresses);
        }
        for (var endpoint : endpoints) {
            if (!addresses.contains(endpoint.address.getAddress()) && !endpoint.address.getAddress().isAnyLocalAddress()) {
                endpoint.close();
                endpoints.remove(endpoint);
            }
        }
    }

    @Override
    public DatagramEndpoint bindMulticast(InetSocketAddress group) throws IOException {
        if (!group.getAddress().isMulticastAddress()) {
            throw new IllegalArgumentException("not a multicast group: " + group);
        }
        var family = group.getAddress() instanceof java.net.Inet4Address;
        var local = interfaces.stream()
                .map(NetworkInterfaceAddress::address)
                .filter(address -> (address instanceof java.net.Inet4Address) == family)
                .findFirst()
                .orElseThrow(() -> new IOException("no interface of the family of " + group));
        var address = new InetSocketAddress(local, group.getPort());
        var endpoint = new MemoryEndpoint(network, address, nat);
        network.endpoints.put(address, endpoint);
        network.groups.computeIfAbsent(group, _ -> new CopyOnWriteArrayList<>()).add(endpoint);
        endpoint.group = group;
        return endpoint;
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        throw new IOException("TCP is not simulated");
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
        throw new IOException("TLS is not simulated");
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local) throws IOException {
        throw new IOException("TCP is not simulated");
    }

    @Override
    public List<NetworkInterfaceAddress> interfaceAddresses() {
        return interfaces;
    }

    @Override
    public ThreadFactory threadFactory() {
        return threadFactory;
    }

    /// A shared network.
    public static final class Network {
        /// The endpoints by address.
        private final Map<InetSocketAddress, MemoryEndpoint> endpoints = new ConcurrentHashMap<>();

        /// The members of each multicast group.
        private final Map<InetSocketAddress, List<MemoryEndpoint>> groups = new ConcurrentHashMap<>();

        /// Every datagram sent, in order.
        private final List<Sent> sent = new CopyOnWriteArrayList<>();

        /// The next ephemeral port.
        private final AtomicInteger nextPort = new AtomicInteger(40_000);

        /// The filter of datagrams to drop.
        private volatile Predicate<Sent> drop = _ -> false;

        /// How long every datagram travels, in nanoseconds; `0` delivers it at once.
        private volatile long delayNanos;

        /// The thread that delivers delayed datagrams, in the order they were sent; created by [#delay(Duration)].
        private volatile ScheduledExecutorService delayer;

        /// The delay of each delivery, or `null` for none.
        private volatile Consumer<Runnable> latency;

        /// The DSCP value each endpoint was marked with, by address.
        private final Map<InetSocketAddress, Integer> trafficClasses = new ConcurrentHashMap<>();

        /// The NATs by public address.
        private final Map<InetAddress, Nat> nats = new ConcurrentHashMap<>();

        /// The decision of each datagram's transit, or `null` to route every one at once.
        private volatile Transit transit;

        /// The datagrams queued at an endpoint or being processed by its reader: added when a datagram reaches an
        /// inbox, and released when the reader asks for the next one, or the endpoint closes.
        private final AtomicInteger unsettled = new AtomicInteger();

        /// Decides the transit of each datagram sent: whether it travels, when, and how many times.
        @FunctionalInterface
        public interface Transit {
            /// Decides the transit of one datagram, after it was recorded and the drop filter let it through.
            ///
            /// @param sent  the datagram
            /// @param route routes the datagram onward (through the sender's NAT, then to its destination) each time
            ///              it runs, on the thread that runs it; running it never, once or twice loses, delivers or
            ///              duplicates the datagram
            void transit(Sent sent, Runnable route);
        }

        /// Hands every datagram sent from now on to `transit`, which routes it when and as often as it decides; `null`
        /// routes each at once again. The [#latency(Consumer)] and [#delay(Duration)] of the network do not apply
        /// while a transit is set.
        ///
        /// @param transit the decision of each datagram's transit, or `null`
        public void transit(Transit transit) {
            this.transit = transit;
        }

        /// {@return the datagrams queued at an endpoint or being processed by the endpoint's reader}
        ///
        /// A datagram counts from the moment it reaches an endpoint's inbox until the endpoint's reader asks for the
        /// next datagram, so `0` means every datagram routed so far was read and its reader came back for more.
        public int unsettled() {
            return unsettled.get();
        }

        /// Waits until every datagram counted by [#unsettled()] was processed, or sits at an endpoint nobody reads
        /// any more ([#unread()]), in real time.
        ///
        /// A datagram at an abandoned endpoint is never read, so waiting for it would only spend the timeout, on
        /// every settle of a trace; it is left to [#unread()], which names the endpoint.
        ///
        /// @param timeout the longest wait
        /// @return whether every routed datagram was processed or abandoned in time
        /// @throws InterruptedException if the wait is interrupted
        public boolean awaitSettled(Duration timeout) throws InterruptedException {
            var deadline = System.nanoTime() + timeout.toNanos();
            // the endpoints are looked at outside the lock of the count, which their close and receive take while they
            // hold their own; a reader that ends notifies nobody, so the wait looks again every few milliseconds
            while (unsettled.get() - abandonedCount() > 0) {
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    return false;
                }
                synchronized (unsettled) {
                    if (unsettled.get() > 0) {
                        unsettled.wait(Math.max(1, Math.min(5, left / 1_000_000)));
                    }
                }
            }
            return true;
        }

        /// {@return the datagrams waiting at, or held by, endpoints nobody reads any more}
        private int abandonedCount() {
            var count = 0;
            for (var endpoint : endpoints.values()) {
                count += endpoint.abandoned();
            }
            return count;
        }

        /// {@return the endpoints nobody reads any more that still hold datagrams, each with how many}: an endpoint
        /// still open whose last reader thread ended, with no thread in its `receive`
        public Map<InetSocketAddress, Integer> unread() {
            var unread = new java.util.LinkedHashMap<InetSocketAddress, Integer>();
            for (var endpoint : endpoints.values()) {
                var count = endpoint.abandoned();
                if (count > 0) {
                    unread.put(endpoint.address, count);
                }
            }
            return unread;
        }

        /// {@return the addresses of the endpoints bound and not closed, unicast and multicast}
        public List<InetSocketAddress> openEndpoints() {
            return List.copyOf(endpoints.keySet());
        }

        /// Counts a datagram that reached an inbox.
        private void arrived() {
            unsettled.incrementAndGet();
        }

        /// Releases datagrams that were processed or will never be.
        private void settled(int count) {
            if (count <= 0) {
                return;
            }
            synchronized (unsettled) {
                if (unsettled.addAndGet(-count) <= 0) {
                    unsettled.notifyAll();
                }
            }
        }

        /// Creates a NAT with a public address on this network.
        ///
        /// @param publicAddress the NAT's public address
        /// @param type          how it maps and filters
        /// @param hairpinning   whether a host's datagram to the NAT's own public address loops back to the mapping
        ///                      it names
        /// @return the NAT, to build the stacks behind it with
        public Nat nat(InetAddress publicAddress, NatType type, boolean hairpinning) {
            var nat = new Nat(this, publicAddress, type, hairpinning);
            nats.put(publicAddress, nat);
            return nat;
        }

        /// Delivers a datagram to the endpoint, multicast group or NAT mapping its destination names; an endpoint
        /// behind a NAT is reachable only from the hosts of the same NAT.
        ///
        /// @param behind the NAT the datagram is sent behind, or `null` when it travels on the public network
        private void deliver(Sent sent, Nat behind) {
            if (sent.to().getAddress().isMulticastAddress()) {
                groups.getOrDefault(sent.to(), List.of()).forEach(member -> member.enqueue(sent));
                return;
            }
            var target = endpoints.get(sent.to());
            if (target != null) {
                if (target.nat == null || target.nat == behind) {
                    target.enqueue(sent);
                }
                return;
            }
            var nat = nats.get(sent.to().getAddress());
            if (nat != null) {
                nat.inbound(sent);
            }
        }

        /// {@return the DSCP value of every endpoint marked so far, by address}
        public Map<InetSocketAddress, Integer> trafficClasses() {
            return Map.copyOf(trafficClasses);
        }

        /// {@return every datagram sent so far}
        public List<Sent> sent() {
            return List.copyOf(sent);
        }

        /// Delays every datagram sent from now on: `latency` receives its delivery and runs it once the datagram's
        /// one-way delay has passed, such as on a simulated clock's scheduler; `null` delivers at once again.
        ///
        /// A latency that runs deliveries in the order it receives them keeps the order datagrams were sent in.
        ///
        /// @param latency the delay of each delivery, or `null` for none
        public void latency(Consumer<Runnable> latency) {
            this.latency = latency;
        }

        /// Sets the filter of datagrams to drop; they are still recorded.
        ///
        /// @param drop the filter
        public void drop(Predicate<Sent> drop) {
            this.drop = drop;
        }

        /// Makes every datagram sent from now on take `oneWay` in real time to arrive, without reordering any; the
        /// delivering thread is a daemon.
        ///
        /// @param oneWay the one-way delay, `0` to deliver at once again
        public synchronized void delay(Duration oneWay) {
            if (delayer == null) {
                delayer = Executors.newSingleThreadScheduledExecutor(task -> {
                    var thread = new Thread(task, "memory-network-delay");
                    thread.setDaemon(true);
                    return thread;
                });
            }
            delayNanos = oneWay.toNanos();
        }

        /// Delivers a datagram once the network's delay has passed.
        private void travel(Runnable delivery) {
            var delay = delayNanos;
            if (delay <= 0) {
                delivery.run();
                return;
            }
            delayer.schedule(delivery, delay, TimeUnit.NANOSECONDS);
        }
    }

    /// How a NAT maps and filters, in the terms of RFC 4787 and the classic names of RFC 3489.
    public enum NatType {
        /// Endpoint-independent mapping and filtering: anyone may send to a mapping.
        FULL_CONE,

        /// Endpoint-independent mapping, address-dependent filtering: only IP addresses the host sent to may answer.
        RESTRICTED_CONE,

        /// Endpoint-independent mapping, address- and port-dependent filtering: only the addresses and ports the host
        /// sent to may answer.
        PORT_RESTRICTED_CONE,

        /// Address- and port-dependent mapping and filtering: every destination gets a mapping of its own, and only
        /// that destination may answer through it.
        SYMMETRIC
    }

    /// A NAT on a [Network], which the stacks built with it sit behind.
    public static final class Nat {
        /// The network.
        private final Network network;

        /// The public address.
        private final InetAddress publicAddress;

        /// The behaviour.
        private final NatType type;

        /// Whether hairpinning is on.
        private final boolean hairpinning;

        /// The private addresses of the hosts behind the NAT.
        private final Set<InetAddress> hosts = ConcurrentHashMap.newKeySet();

        /// The mappings by key: the private source, plus the destination for a symmetric NAT.
        private final Map<List<InetSocketAddress>, Mapping> mappings = new ConcurrentHashMap<>();

        /// The mappings by public port.
        private final Map<Integer, Mapping> byPort = new ConcurrentHashMap<>();

        /// Datagrams the filter refused.
        private final AtomicInteger filtered = new AtomicInteger();

        /// Creates a NAT.
        private Nat(Network network, InetAddress publicAddress, NatType type, boolean hairpinning) {
            this.network = network;
            this.publicAddress = publicAddress;
            this.type = type;
            this.hairpinning = hairpinning;
        }

        /// Drops every mapping, as a NAT that restarted or timed its bindings out does: what arrives for an old
        /// mapping is lost, and the next datagram of each host leaves from a new one, on another port.
        public void rebind() {
            mappings.clear();
            byPort.clear();
        }

        /// {@return the datagrams the filter refused so far}
        public int filtered() {
            return filtered.get();
        }

        /// {@return the public address}
        public InetAddress publicAddress() {
            return publicAddress;
        }

        /// Sends a datagram from a host behind the NAT: straight to another host of the NAT, else from the mapping
        /// of its source (and destination, when symmetric) on the public address.
        private void outbound(Sent sent) {
            if (hosts.contains(sent.to().getAddress())) {
                network.deliver(sent, this);
                return;
            }
            var key = type == NatType.SYMMETRIC ? List.of(sent.from(), sent.to()) : List.of(sent.from());
            var mapping = mappings.computeIfAbsent(key, _ -> {
                var created = new Mapping(sent.from(), new InetSocketAddress(publicAddress, network.nextPort.incrementAndGet()));
                byPort.put(created.external.getPort(), created);
                return created;
            });
            mapping.contacted.add(sent.to());
            var translated = new Sent(mapping.external, sent.to(), sent.bytes());
            if (sent.to().getAddress().equals(publicAddress)) {
                if (hairpinning) {
                    inbound(translated);
                }
                return;
            }
            network.deliver(translated, null);
        }

        /// Lets a datagram to a mapping in when the NAT's filter allows its source.
        private void inbound(Sent sent) {
            var mapping = byPort.get(sent.to().getPort());
            if (mapping == null) {
                filtered.incrementAndGet();
                return;
            }
            var allowed = switch (type) {
                case FULL_CONE -> true;
                case RESTRICTED_CONE -> mapping.contacted.stream().anyMatch(address -> address.getAddress().equals(sent.from().getAddress()));
                case PORT_RESTRICTED_CONE, SYMMETRIC -> mapping.contacted.contains(sent.from());
            };
            if (!allowed) {
                filtered.incrementAndGet();
                return;
            }
            var target = network.endpoints.get(mapping.internal);
            if (target != null) {
                target.enqueue(new Sent(sent.from(), mapping.internal, sent.bytes()));
            }
        }

        /// One mapping.
        private static final class Mapping {
            /// The private source.
            private final InetSocketAddress internal;

            /// The public address and port.
            private final InetSocketAddress external;

            /// The destinations the host sent to through it.
            private final Set<InetSocketAddress> contacted = ConcurrentHashMap.newKeySet();

            Mapping(InetSocketAddress internal, InetSocketAddress external) {
                this.internal = internal;
                this.external = external;
            }
        }
    }

    /// One recorded datagram.
    ///
    /// @param from  the source
    /// @param to    the destination
    /// @param bytes the datagram
    public record Sent(InetSocketAddress from, InetSocketAddress to, byte[] bytes) {
        /// {@return the datagram as a read-only buffer}
        public ByteBuffer buffer() {
            return ByteBuffer.wrap(bytes).asReadOnlyBuffer();
        }
    }

    /// One endpoint.
    private static final class MemoryEndpoint implements DatagramEndpoint {
        /// The network.
        private final Network network;

        /// The address.
        private final InetSocketAddress address;

        /// The received datagrams.
        private final LinkedBlockingQueue<Sent> inbox = new LinkedBlockingQueue<>();

        /// Whether the endpoint closed.
        private volatile boolean closed;

        /// Whether the reader holds a datagram it took and has not come back for the next one; guarded by this
        /// endpoint.
        private boolean holding;

        /// The threads inside [#receive(ByteBuffer)]; guarded by this endpoint.
        private int reading;

        /// The thread that called [#receive(ByteBuffer)] last, or `null` before the first call; guarded by this
        /// endpoint.
        private Thread lastReader;

        /// The multicast group the endpoint joined, or `null`.
        private volatile InetSocketAddress group;

        /// The NAT the endpoint sits behind, or `null`.
        private final Nat nat;

        /// Creates an endpoint.
        MemoryEndpoint(Network network, InetSocketAddress address, Nat nat) {
            this.network = network;
            this.address = address;
            this.nat = nat;
        }

        @Override
        public InetSocketAddress localAddress() {
            return address;
        }

        @Override
        public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
            if (closed) {
                throw new IOException("closed");
            }
            var bytes = new byte[datagram.remaining()];
            datagram.get(bytes);
            var sent = new Sent(address, remote, bytes);
            network.sent.add(sent);
            if (network.drop.test(sent)) {
                return;
            }
            var transit = network.transit;
            if (transit != null) {
                transit.transit(sent, () -> routeNow(sent));
                return;
            }
            var latency = network.latency;
            if (latency != null) {
                latency.accept(() -> route(sent));
                return;
            }
            route(sent);
        }

        /// Hands a datagram to the NAT the endpoint sits behind, or to the network, at once.
        private void routeNow(Sent sent) {
            if (nat != null && !sent.to().getAddress().isMulticastAddress()) {
                nat.outbound(sent);
                return;
            }
            network.deliver(sent, null);
        }

        /// Queues a datagram for the reader, unless the endpoint closed.
        private void enqueue(Sent sent) {
            synchronized (this) {
                if (closed) {
                    return;
                }
                network.arrived();
                inbox.add(sent);
            }
        }

        /// Hands a datagram to the NAT the endpoint sits behind, or to the network, once the network's delay has
        /// passed.
        private void route(Sent sent) {
            if (nat != null && !sent.to().getAddress().isMulticastAddress()) {
                network.travel(() -> nat.outbound(sent));
                return;
            }
            network.travel(() -> network.deliver(sent, null));
        }

        /// {@return the datagrams queued at this endpoint or held by its reader when nobody reads it any more, else
        /// `0`}: the endpoint is open, no thread is in [#receive(ByteBuffer)], and the thread that called it last ended
        synchronized int abandoned() {
            if (closed || reading > 0 || lastReader == null || lastReader.isAlive()) {
                return 0;
            }
            return inbox.size() + (holding ? 1 : 0);
        }

        @Override
        public InetSocketAddress receive(ByteBuffer destination) throws IOException {
            synchronized (this) {
                reading++;
                lastReader = Thread.currentThread();
                if (holding) {
                    holding = false;
                    network.settled(1);
                }
            }
            try {
                return take(destination);
            } finally {
                synchronized (this) {
                    reading--;
                }
            }
        }

        /// Takes the next datagram for [#receive(ByteBuffer)].
        private InetSocketAddress take(ByteBuffer destination) throws IOException {
            try {
                while (true) {
                    if (closed) {
                        throw new IOException("closed");
                    }
                    var next = inbox.poll(20, TimeUnit.MILLISECONDS);
                    if (next != null) {
                        synchronized (this) {
                            if (closed) {
                                // close counted only what was still queued
                                network.settled(1);
                                throw new IOException("closed");
                            }
                            holding = true;
                        }
                        destination.put(next.bytes(), 0, Math.min(next.bytes().length, destination.remaining()));
                        return next.from();
                    }
                }
            } catch (InterruptedException exception) {
                throw new IOException(exception);
            }
        }

        @Override
        public boolean setTrafficClass(int dscp) {
            if (dscp < 0 || dscp > 63) {
                throw new IllegalArgumentException("dscp must be in 0..63: " + dscp);
            }
            network.trafficClasses.put(address, dscp);
            return true;
        }

        @Override
        public void close() {
            synchronized (this) {
                if (!closed) {
                    closed = true;
                    // a datagram a reader polls meanwhile is released by that reader, so only what is drained counts
                    var drained = new java.util.ArrayList<Sent>();
                    inbox.drainTo(drained);
                    network.settled(drained.size() + (holding ? 1 : 0));
                    holding = false;
                }
            }
            network.endpoints.remove(address, this);
            var joined = group;
            if (joined != null) {
                network.groups.getOrDefault(joined, List.of()).remove(this);
            }
        }
    }
}
