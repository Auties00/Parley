package com.github.auties00.parley.ice;

import com.github.auties00.parley.mdns.MdnsResolver;
import com.github.auties00.parley.mdns.MdnsResponder;
import com.github.auties00.parley.mdns.MemoryMdnsLink;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Predicate;

/// Wires two ICE agents to each other as a signalling channel would: each trickles its candidates and its end of
/// candidates to the other, through an optional filter, and records the events it saw.
final class IceTestPeers implements AutoCloseable {
    /// The first agent, conventionally the offerer.
    final IceAgent first;

    /// The second agent.
    final IceAgent second;

    /// The events of the first agent.
    final List<IceEvent> firstEvents = new CopyOnWriteArrayList<>();

    /// The events of the second agent.
    final List<IceEvent> secondEvents = new CopyOnWriteArrayList<>();

    /// Builds both agents and exchanges their parameters; gathering is not started.
    ///
    /// @param firstBuilder  the builder of the first agent
    /// @param secondBuilder the builder of the second agent
    /// @param toSecond      which of the first agent's candidates reach the second
    /// @param toFirst       which of the second agent's candidates reach the first
    IceTestPeers(IceAgent.Builder firstBuilder, IceAgent.Builder secondBuilder,
                 Predicate<IceCandidate> toSecond, Predicate<IceCandidate> toFirst) {
        this(firstBuilder, secondBuilder, toSecond, toFirst, event -> {
        });
    }

    /// Builds both agents as [#IceTestPeers(IceAgent.Builder, IceAgent.Builder, Predicate, Predicate)] does, running
    /// `beforeRecord` on the dispatch thread of either agent before an event is recorded, so a test can hold an event
    /// back from the lists as a busy dispatcher would.
    ///
    /// @param beforeRecord what runs on the dispatch thread before each event is recorded
    IceTestPeers(IceAgent.Builder firstBuilder, IceAgent.Builder secondBuilder,
                 Predicate<IceCandidate> toSecond, Predicate<IceCandidate> toFirst, Consumer<IceEvent> beforeRecord) {
        var firstRef = new AtomicReference<IceAgent>();
        var secondRef = new AtomicReference<IceAgent>();
        first = firstBuilder.eventListener(event -> {
            beforeRecord.accept(event);
            firstEvents.add(event);
            forward(event, secondRef.get(), toSecond);
        }).build();
        firstRef.set(first);
        second = secondBuilder.eventListener(event -> {
            beforeRecord.accept(event);
            secondEvents.add(event);
            forward(event, firstRef.get(), toFirst);
        }).build();
        secondRef.set(second);
        first.setRemoteParameters(second.localParameters());
        second.setRemoteParameters(first.localParameters());
    }

    /// Starts gathering on both agents.
    void gather() {
        first.gather();
        second.gather();
    }

    /// Waits until both agents have a selected pair.
    void awaitConnected(Duration timeout) throws Exception {
        if (!first.awaitConnected(timeout) || !second.awaitConnected(timeout)) {
            throw new AssertionError("ICE did not connect within " + timeout + ": " + first.statistics() + " / " + second.statistics());
        }
    }

    /// Hands a trickled candidate or the end of candidates to the other agent.
    private static void forward(IceEvent event, IceAgent other, Predicate<IceCandidate> filter) {
        if (other == null) {
            return;
        }
        try {
            switch (event) {
                case IceEvent.CandidateGathered(var candidate, var server) when filter.test(candidate) -> other.addRemoteCandidate(candidate);
                case IceEvent.GatheringStateChanged(var state) when state == IceGatheringState.COMPLETE -> other.endOfRemoteCandidates();
                default -> {
                }
            }
        } catch (IllegalStateException closed) {
            // The other agent closed first.
        }
    }

    @Override
    public void close() {
        first.close();
        second.close();
    }

    /// {@return whether sockets can bind any address of 127.0.0.0/8, as on Windows and Linux but not macOS}
    static boolean loopbackAliases() {
        try (var socket = new java.net.Socket()) {
            socket.bind(new java.net.InetSocketAddress(java.net.InetAddress.ofLiteral("127.0.0.2"), 0));
            return true;
        } catch (java.io.IOException exception) {
            return false;
        }
    }

    /// {@return a builder restricted to the IPv4 loopback interface}
    static IceAgent.Builder loopbackBuilder() {
        return loopbackBuilder(true, false);
    }

    /// {@return a builder restricted to the loopback addresses of the families asked for: `127.0.0.1`, `::1` or both}
    ///
    /// @param ipv4 whether to gather on the IPv4 loopback address
    /// @param ipv6 whether to gather on the IPv6 loopback address
    static IceAgent.Builder loopbackBuilder(boolean ipv4, boolean ipv6) {
        return IceAgent.builder()
                .addressFilter(address -> address.loopback() && (address.address() instanceof Inet4Address
                        ? ipv4 : ipv6))
                .loopbackCandidates(true);
    }

    /// {@return whether a UDP socket can be bound on `::1`, which an IPv6 test needs}
    static boolean ipv6Loopback() {
        try (var socket = new java.net.DatagramSocket(new java.net.InetSocketAddress(
                java.net.InetAddress.ofLiteral("::1"), 0))) {
            return true;
        } catch (java.io.IOException exception) {
            return false;
        }
    }

    /// Whether a source is on a local link, for the in-memory mDNS links of the tests: the private, link-local and
    /// loopback sources a host on the link sends from.
    static final java.util.function.Predicate<java.net.InetAddress> ON_LINK = address -> address.isLoopbackAddress()
            || address.isLinkLocalAddress() || address.isSiteLocalAddress();

    /// {@return a runtime whose every thread comes from `threads`}
    static com.github.auties00.parley.net.ParleyRuntime runtime(java.util.concurrent.ThreadFactory threads) {
        return com.github.auties00.parley.net.ParleyRuntime.builder().threads(threads).build();
    }

    /// {@return a responder on the in-memory socket `channel`, its threads virtual}
    static MdnsResponder memoryResponder(com.github.auties00.parley.mdns.MdnsChannel channel) {
        return new MdnsResponder(List.of(channel), ON_LINK, runtime(Thread.ofVirtual().name("mdns-", 0).factory()));
    }

    /// {@return an mDNS factory whose responder and resolver share an in-memory link}
    static IceAgent.MdnsFactory memoryMdns(MemoryMdnsLink link, String ip) {
        var runtime = runtime(Thread.ofVirtual().name("mdns-", 0).factory());
        return new IceAgent.MdnsFactory() {
            @Override
            public MdnsResponder openResponder() {
                return new MdnsResponder(List.of(link.channel(ip, 5353)), ON_LINK, runtime);
            }

            @Override
            public MdnsResolver openResolver() {
                return new MdnsResolver(List.of(link.channel(ip, 50000 + (int) (Math.random() * 10000))), List.of(),
                        ON_LINK, runtime);
            }
        };
    }

    /// A receiver that queues copies of what it receives.
    static final class Inbox implements com.github.auties00.parley.net.PacketReceiver {
        private final LinkedBlockingQueue<byte[]> packets = new LinkedBlockingQueue<>();

        @Override
        public void receive(ByteBuffer packet, long arrivalNanos) {
            var bytes = new byte[packet.remaining()];
            packet.get(bytes);
            packets.add(bytes);
        }

        /// {@return the next packet, or `null` after the timeout}
        byte[] next(Duration timeout) throws InterruptedException {
            return packets.poll(timeout.toMillis(), TimeUnit.MILLISECONDS);
        }
    }

    /// {@return the loopback address}
    static InetAddress loopback() {
        return InetAddress.ofLiteral("127.0.0.1");
    }
}
