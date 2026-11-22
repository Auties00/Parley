package com.github.auties00.parley.ice;

import com.github.auties00.parley.mdns.MdnsResolver;
import com.github.auties00.parley.mdns.MdnsResponder;
import com.github.auties00.parley.mdns.MemoryMdnsLink;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAddressFamily;
import com.github.auties00.parley.turn.TestCertificates;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;

import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Regression tests for untrusted remote candidates (the per-generation cap, bounded and deduplicated mDNS
/// resolution), the privacy and priority of reflexive and relayed candidates, the W3C members of candidate events,
/// `stuns:` gathering, an unavailable mDNS responder, and the builder-registered receiver.
@DisplayName("IceAgent hardening")
@Timeout(60)
class IceHardeningTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    private static List<IceEvent.CandidateGathered> gathered(List<IceEvent> events) {
        return events.stream().filter(IceEvent.CandidateGathered.class::isInstance)
                .map(IceEvent.CandidateGathered.class::cast).toList();
    }

    @Test
    @DisplayName("keeps at most 100 remote candidates per generation and counts the rest")
    void remoteCandidateCap() throws Exception {
        try (var agent = loopbackBuilder().tcpCandidates(false).build()) {
            agent.setRemoteParameters(IceParameters.generate());
            for (var index = 0; index < 120; index++) {
                agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 127.0.0.1 " + (20000 + index)
                        + " typ host"));
            }
            assertEquals(IceAgent.MAX_REMOTE_CANDIDATES, agent.remoteCandidates().size());
            assertEquals(20, agent.statistics().remoteCandidatesDropped());
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 127.0.0.1 30000 typ host"));
            assertEquals(1, agent.remoteCandidates().size(), "a new generation starts a new budget");
        }
    }

    @Test
    @DisplayName("queues at most 32 .local names, resolving each name once")
    void boundedResolutions() throws Exception {
        var link = new MemoryMdnsLink();
        var timers = new IceTimers(Duration.ofMillis(50), com.github.auties00.parley.stun.StunRetransmission.UDP,
                Duration.ofSeconds(1), Duration.ofMillis(500), Duration.ofSeconds(5), Duration.ofSeconds(10),
                Duration.ofSeconds(30), Duration.ofSeconds(1), Duration.ofSeconds(5));
        try (var agent = loopbackBuilder().tcpCandidates(false).timers(timers)
                .mdnsFactory(IceTestPeers.memoryMdns(link, "10.0.0.9")).build()) {
            agent.setRemoteParameters(IceParameters.generate());
            for (var index = 0; index < 40; index++) {
                var name = UUID.randomUUID() + ".local";
                agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 " + name + " 9 typ host"));
                agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706431 " + name + " 10 typ host"));
            }
            assertTrue(agent.pendingResolutionCount() <= IceAgent.MAX_PENDING_RESOLUTIONS,
                    "pending: " + agent.pendingResolutionCount());
            assertTrue(agent.statistics().remoteCandidatesDropped() >= 2 * (40 - IceAgent.MAX_PENDING_RESOLUTIONS) - 2,
                    "dropped: " + agent.statistics().remoteCandidatesDropped());
        }
    }

    @Test
    @DisplayName("resolves a .local name carried by two candidates once and pairs both")
    void deduplicatedResolution() throws Exception {
        var link = new MemoryMdnsLink();
        var responder = new MdnsResponder(link.channel("10.0.0.2", 5353), Thread.ofVirtual().factory());
        try (responder; var agent = loopbackBuilder().tcpCandidates(false)
                .mdnsFactory(IceTestPeers.memoryMdns(link, "10.0.0.9")).build()) {
            var name = responder.register(InetAddress.ofLiteral("127.0.0.1"));
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 " + name + " 40000 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706431 " + name + " 40001 typ host"));
            await(() -> agent.remoteCandidates().size() == 2, "both candidates resolved");
            assertEquals(0, agent.pendingResolutionCount());
        }
    }

    @Test
    @DisplayName("resolves a .local name while names queued before it still wait for answers that never come")
    void concurrentResolutions() throws Exception {
        var link = new MemoryMdnsLink();
        var responder = new MdnsResponder(link.channel("10.0.0.2", 5353), Thread.ofVirtual().factory());
        var timers = new IceTimers(Duration.ofMillis(50), com.github.auties00.parley.stun.StunRetransmission.UDP,
                Duration.ofSeconds(1), Duration.ofMillis(500), Duration.ofSeconds(5), Duration.ofSeconds(10),
                Duration.ofSeconds(30), Duration.ofSeconds(1), Duration.ofSeconds(5));
        try (responder; var agent = loopbackBuilder().tcpCandidates(false).timers(timers)
                .mdnsFactory(IceTestPeers.memoryMdns(link, "10.0.0.9")).build()) {
            var name = responder.register(InetAddress.ofLiteral("127.0.0.1"));
            agent.setRemoteParameters(IceParameters.generate());
            for (var index = 0; index < 3; index++) {
                agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 " + UUID.randomUUID()
                        + ".local 9 typ host"));
            }
            var start = System.nanoTime();
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706431 " + name + " 40000 typ host"));
            await(() -> agent.remoteCandidates().size() == 1, "the answered name resolved");
            var elapsed = Duration.ofNanos(System.nanoTime() - start);
            assertTrue(elapsed.compareTo(Duration.ofSeconds(3)) < 0,
                    "the answered name waited behind the silent ones: " + elapsed);
            assertEquals(3, agent.pendingResolutionCount(), "the silent names still wait");
        }
    }

    @Test
    @DisplayName("pairs a .local candidate of a new remote generation whose name was still resolving for the old one")
    void resolutionAcrossGenerations() throws Exception {
        var link = new MemoryMdnsLink();
        var gate = new java.util.concurrent.atomic.AtomicBoolean();
        var queries = new java.util.concurrent.atomic.AtomicInteger();
        var inner = link.channel("10.0.0.2", 5353);
        var gated = new com.github.auties00.parley.mdns.MdnsChannel() {
            @Override
            public void send(ByteBuffer message, InetSocketAddress target) throws IOException {
                if (gate.get()) {
                    inner.send(message, target);
                }
            }

            @Override
            public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                var start = destination.position();
                var source = inner.receive(destination);
                // a query has the QR bit of its flags (the third byte) clear; announcements set it
                if (destination.position() - start > 2 && (destination.get(start + 2) & 0x80) == 0) {
                    queries.incrementAndGet();
                }
                return source;
            }

            @Override
            public int localPort() {
                return inner.localPort();
            }

            @Override
            public void close() {
                inner.close();
            }
        };
        var responder = new MdnsResponder(gated, Thread.ofVirtual().factory());
        try (responder; var agent = loopbackBuilder().tcpCandidates(false)
                .mdnsFactory(IceTestPeers.memoryMdns(link, "10.0.0.9")).build()) {
            agent.gather();
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "the host candidate");
            assertFalse(agent.localCandidates().isEmpty());
            var name = responder.register(InetAddress.ofLiteral("127.0.0.1"));
            var old = IceParameters.generate();
            agent.setRemoteParameters(old);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 " + name + " 40000 typ host ufrag "
                    + old.usernameFragment()));
            await(() -> queries.get() > 0, "the old generation's query sent");
            assertEquals(1, agent.pendingResolutionCount(), "the old generation's name still waits");
            var fresh = IceParameters.generate();
            agent.setRemoteParameters(fresh);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 " + name + " 40000 typ host ufrag "
                    + fresh.usernameFragment()));
            gate.set(true);
            await(() -> agent.statistics().pairs().stream().anyMatch(pair -> pair.pair().remote().port() == 40000
                    && pair.pair().remote().usernameFragment().equals(Optional.of(fresh.usernameFragment()))),
                    "a pair with the new generation's candidate");
            await(() -> agent.pendingResolutionCount() == 0, "no name left waiting");
            assertEquals(1, agent.remoteCandidates().size(), agent.remoteCandidates().toString());
            assertTrue(agent.statistics().pairs().stream().noneMatch(pair -> pair.pair().remote().usernameFragment()
                    .equals(Optional.of(old.usernameFragment()))), "a pair with the old generation's candidate");
        }
    }

    @Test
    @DisplayName("gives every relayed candidate a unique local preference, UDP above TCP above TLS")
    void relayLocalPreference() {
        var seen = new HashSet<Integer>();
        for (var index = 0; index < 50; index++) {
            for (var family : StunAddressFamily.values()) {
                for (var protocol : IceProtocol.values()) {
                    var preference = IceAgent.relayLocalPreference(index, family, protocol);
                    assertTrue(preference >= 0 && preference <= 0xFFFF);
                    assertTrue(seen.add(preference), "duplicate " + preference);
                }
            }
        }
        assertTrue(IceAgent.relayLocalPreference(5, StunAddressFamily.IPV4, IceProtocol.UDP)
                > IceAgent.relayLocalPreference(0, StunAddressFamily.IPV6, IceProtocol.TCP));
        assertTrue(IceAgent.relayLocalPreference(0, StunAddressFamily.IPV4, IceProtocol.TCP)
                > IceAgent.relayLocalPreference(0, StunAddressFamily.IPV4, IceProtocol.TLS));
        assertTrue(IceAgent.relayLocalPreference(0, StunAddressFamily.IPV4, IceProtocol.UDP)
                > IceAgent.relayLocalPreference(1, StunAddressFamily.IPV4, IceProtocol.UDP));
    }

    @Test
    @DisplayName("signals relayed and reflexive candidates with their server, relay protocol and a hidden raddr")
    void relayedCandidateMembers() throws Exception {
        try (var server = TestTurnServer.start()) {
            var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP), server.stunUri()),
                    Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD));
            for (var policy : List.of(HostCandidatePolicy.MDNS, HostCandidatePolicy.EXPOSE)) {
                var events = new CopyOnWriteArrayList<IceEvent>();
                try (var agent = loopbackBuilder().tcpCandidates(false).iceServers(List.of(turn)).hostCandidatePolicy(policy)
                        .mdnsFactory(IceTestPeers.memoryMdns(new MemoryMdnsLink(), "10.0.0.1"))
                        .eventListener(events::add).build()) {
                    agent.gather();
                    await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "gathering to end");
                    await(() -> gathered(events).stream().anyMatch(event -> event.candidate().type() == IceCandidateType.RELAY),
                            "the relayed candidate");
                    var relay = gathered(events).stream().filter(event -> event.candidate().type() == IceCandidateType.RELAY)
                            .findFirst().orElseThrow();
                    assertEquals(Optional.of(server.turnUri(TurnTransport.UDP)), relay.server());
                    assertEquals(Optional.of(IceProtocol.UDP), relay.candidate().relayProtocol());
                    var reflexive = gathered(events).stream()
                            .filter(event -> event.candidate().type() == IceCandidateType.SERVER_REFLEXIVE).findFirst();
                    reflexive.ifPresent(event -> assertEquals(Optional.of(server.stunUri()), event.server()));
                    var hidden = new InetSocketAddress(InetAddress.ofLiteral("0.0.0.0"), 9);
                    if (policy == HostCandidatePolicy.MDNS) {
                        assertEquals(Optional.of(hidden), relay.candidate().relatedAddress());
                        reflexive.ifPresent(event -> assertEquals(Optional.of(hidden), event.candidate().relatedAddress()));
                    } else {
                        assertFalse(relay.candidate().relatedAddress().orElseThrow().equals(hidden));
                    }
                    assertTrue(gathered(events).stream().filter(event -> event.candidate().type() == IceCandidateType.HOST)
                            .allMatch(event -> event.server().isEmpty()));
                }
            }
        }
    }

    @Test
    @DisplayName("gathers an active TCP server-reflexive candidate from a stuns: server, and a passive one where the port can be shared")
    void secureStun() throws Exception {
        var sharing = com.github.auties00.parley.net.PortSharing.supported();
        // the Windows exclusive-bind execution of the build sets the property, so this test runs the fallback there
        assertFalse(Boolean.getBoolean("parley.test.exclusiveBind") && sharing,
                "the exclusive-bind execution must run without port sharing");
        try (var server = TestTurnServer.start()) {
            var stack = NetworkStack.system(Thread.ofVirtual().name("stuns-", 0).factory(), TestCertificates.clientContext());
            var url = URI.create("stuns:localhost:" + server.tlsAddress().getPort());
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = loopbackBuilder().networkStack(stack).iceServers(List.of(IceServer.of(url.toString())))
                    .hostCandidatePolicy(HostCandidatePolicy.NONE).eventListener(events::add).build()) {
                agent.gather();
                await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering to end");
                var reflexive = gathered(events).stream()
                        .filter(event -> event.candidate().type() == IceCandidateType.SERVER_REFLEXIVE).toList();
                var active = reflexive.stream().filter(event -> event.candidate().tcpType().equals(Optional.of(IceTcpType.ACTIVE)))
                        .findFirst().orElseThrow(() -> new AssertionError("no active reflexive candidate in " + events));
                assertEquals(IceProtocol.TCP, active.candidate().protocol());
                assertEquals(9, active.candidate().port());
                assertEquals(Optional.of(url), active.server());
                var passive = reflexive.stream().filter(event -> event.candidate().tcpType().equals(Optional.of(IceTcpType.PASSIVE)))
                        .findFirst();
                assertEquals(sharing, passive.isPresent(), () -> "port sharing " + sharing + ", events " + events);
                passive.ifPresent(event -> {
                    assertEquals(IceProtocol.TCP, event.candidate().protocol());
                    assertTrue(event.candidate().port() != 9 && event.candidate().port() > 0);
                    assertEquals(Optional.of(url), event.server());
                    assertEquals(Optional.of(new InetSocketAddress(InetAddress.ofLiteral("0.0.0.0"), 9)),
                            event.candidate().relatedAddress(), "the related address hides the listener under NONE");
                });
                assertEquals(sharing ? 2 : 1, reflexive.size(), reflexive::toString);
                assertTrue(events.stream().noneMatch(IceEvent.CandidateError.class::isInstance), events.toString());
                assertEquals(sharing ? 2 : 1, server.bindings(), "one binding over TLS per reflexive candidate");
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"bind", "unsupported"})
    @DisplayName("leaves out only the passive stuns: candidate, with no candidate error, when the stack cannot share the listener's port")
    void secureStunWithoutPortSharing(String refusal) throws Exception {
        try (var server = TestTurnServer.start()) {
            var system = NetworkStack.system(Thread.ofVirtual().name("stuns-", 0).factory(), TestCertificates.clientContext());
            // the bound connect of the system stack on Windows' default exclusive bind fails with a BindException; a
            // stack that cannot choose the local end throws UnsupportedOperationException
            var stack = new NetworkStack() {
                @Override
                public com.github.auties00.parley.net.DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
                    return system.bindUdp(local);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
                    return system.connectTcp(remote, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTcp(InetSocketAddress remote, Duration timeout,
                                                                                  InetSocketAddress local) throws IOException {
                    return system.connectTcp(remote, timeout, local);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
                    return system.connectTls(remote, serverName, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout,
                                                                                  InetSocketAddress local) throws IOException {
                    if (refusal.equals("bind")) {
                        throw new java.net.BindException("Address already in use: bind");
                    }
                    throw new UnsupportedOperationException("this network stack cannot choose the local end of a connection");
                }

                @Override
                public com.github.auties00.parley.net.StreamListener listenTcp(InetSocketAddress local) throws IOException {
                    return system.listenTcp(local);
                }

                @Override
                public com.github.auties00.parley.net.StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
                    return system.listenTcp(local, shared);
                }

                @Override
                public List<com.github.auties00.parley.net.NetworkInterfaceAddress> interfaceAddresses() throws IOException {
                    return system.interfaceAddresses();
                }

                @Override
                public java.util.concurrent.ThreadFactory threadFactory() {
                    return system.threadFactory();
                }
            };
            var url = URI.create("stuns:localhost:" + server.tlsAddress().getPort());
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = loopbackBuilder().networkStack(stack).iceServers(List.of(IceServer.of(url.toString())))
                    .hostCandidatePolicy(HostCandidatePolicy.NONE).eventListener(events::add).build()) {
                agent.gather();
                await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering to end");
                var reflexive = gathered(events).stream()
                        .filter(event -> event.candidate().type() == IceCandidateType.SERVER_REFLEXIVE).toList();
                assertEquals(1, reflexive.size(), reflexive::toString);
                assertEquals(Optional.of(IceTcpType.ACTIVE), reflexive.getFirst().candidate().tcpType());
                assertTrue(events.stream().noneMatch(IceEvent.CandidateError.class::isInstance), events.toString());
                assertEquals(1, server.bindings(), "only the active candidate's binding reached the server");
            }
        }
    }

    @Test
    @DisplayName("drops a stuns: reflexive candidate that repeats an exposed host candidate")
    void secureStunRedundant() throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = NetworkStack.system(Thread.ofVirtual().name("stuns-", 0).factory(), TestCertificates.clientContext());
            var url = URI.create("stuns:localhost:" + server.tlsAddress().getPort());
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = loopbackBuilder().networkStack(stack).iceServers(List.of(IceServer.of(url.toString())))
                    .eventListener(events::add).build()) {
                agent.gather();
                await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering to end");
                await(() -> server.bindings() >= 1, "a binding over TLS");
                assertTrue(gathered(events).stream().noneMatch(event -> event.candidate().type() == IceCandidateType.SERVER_REFLEXIVE),
                        "on loopback the mapping is the host address itself: " + events);
                assertTrue(gathered(events).stream().anyMatch(event -> event.candidate().protocol() == IceProtocol.TCP));
            }
        }
    }

    @Test
    @DisplayName("gathers IPv4 and IPv6 relayed candidates from one dual-stack TURN allocation")
    void dualStackRelay() throws Exception {
        assumeTrue(ipv6Loopback(), "no IPv6 loopback");
        try (var server = TestTurnServer.start()) {
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = dualStackBuilder(server).eventListener(events::add).build()) {
                agent.gather();
                await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering to end");
                var relays = gathered(events).stream().filter(event -> event.candidate().type() == IceCandidateType.RELAY).toList();
                assertEquals(2, relays.size(), events::toString);
                assertEquals(1, server.allocations(), "one Allocate carries both families");
                assertTrue(relays.stream().anyMatch(event -> event.candidate().address().contains(":")));
                assertTrue(relays.stream().anyMatch(event -> !event.candidate().address().contains(":")));
                assertEquals(2, relays.stream().map(event -> event.candidate().priority()).distinct().count());
                assertTrue(events.stream().noneMatch(IceEvent.CandidateError.class::isInstance), events.toString());
            }
        }
    }

    @Test
    @DisplayName("keeps the IPv4 relay and reports the server's 440 when it refuses the IPv6 half of a dual allocation")
    void dualStackRelayRefused() throws Exception {
        assumeTrue(ipv6Loopback(), "no IPv6 loopback");
        try (var server = TestTurnServer.start()) {
            server.dualStack(TestTurnServer.DualStack.REFUSE_IPV6);
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = dualStackBuilder(server).eventListener(events::add).build()) {
                agent.gather();
                await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering to end");
                var relays = gathered(events).stream().filter(event -> event.candidate().type() == IceCandidateType.RELAY).toList();
                assertEquals(1, relays.size(), events::toString);
                assertFalse(relays.getFirst().candidate().address().contains(":"));
                var error = events.stream().filter(IceEvent.CandidateError.class::isInstance).map(IceEvent.CandidateError.class::cast)
                        .findFirst().orElseThrow(() -> new AssertionError("no candidate error in " + events));
                assertEquals(440, error.errorCode());
                assertEquals(server.turnUri(TurnTransport.UDP), error.server());
                assertEquals(1, server.allocations(), "the refused family is never asked for again");
            }
        }
    }

    @Test
    @DisplayName("allocates IPv6 separately from a TURN server that ignores ADDITIONAL-ADDRESS-FAMILY or refuses IPv4")
    void dualStackRelayFallback() throws Exception {
        assumeTrue(ipv6Loopback(), "no IPv6 loopback");
        for (var behaviour : List.of(TestTurnServer.DualStack.IGNORE, TestTurnServer.DualStack.REFUSE_IPV4)) {
            try (var server = TestTurnServer.start()) {
                server.dualStack(behaviour);
                var events = new CopyOnWriteArrayList<IceEvent>();
                try (var agent = dualStackBuilder(server).eventListener(events::add).build()) {
                    agent.gather();
                    await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering to end");
                    var relays = gathered(events).stream().filter(event -> event.candidate().type() == IceCandidateType.RELAY).toList();
                    assertTrue(relays.stream().anyMatch(event -> event.candidate().address().contains(":")), behaviour + ": " + events);
                    if (behaviour == TestTurnServer.DualStack.IGNORE) {
                        assertEquals(2, relays.size(), events::toString);
                        assertEquals(2, server.allocations());
                        assertTrue(events.stream().noneMatch(IceEvent.CandidateError.class::isInstance), events.toString());
                    } else {
                        assertEquals(1, relays.size(), events::toString);
                        assertTrue(events.stream().anyMatch(event -> event instanceof IceEvent.CandidateError error
                                && error.errorCode() == 440), events.toString());
                    }
                }
            }
        }
    }

    /// {@return a builder with UDP host candidates on both loopback addresses and the UDP TURN server of `server`}
    private static IceAgent.Builder dualStackBuilder(TestTurnServer server) {
        var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)), Optional.of(TestTurnServer.USERNAME),
                Optional.of(TestTurnServer.PASSWORD));
        return IceAgent.builder()
                .addressFilter(address -> address.loopback())
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .iceServers(List.of(turn));
    }

    /// {@return whether `::1` can be bound}
    private static boolean ipv6Loopback() {
        try (var channel = java.nio.channels.DatagramChannel.open()) {
            channel.bind(new InetSocketAddress(InetAddress.ofLiteral("::1"), 0));
            return true;
        } catch (IOException | UnsupportedOperationException exception) {
            return false;
        }
    }

    @Test
    @DisplayName("withholds host candidates and reports an error when the mDNS responder cannot open")
    void responderUnavailable() throws Exception {
        var events = new CopyOnWriteArrayList<IceEvent>();
        var failing = new IceAgent.MdnsFactory() {
            @Override
            public MdnsResponder openResponder() throws IOException {
                throw new IOException("port 5353 is taken");
            }

            @Override
            public MdnsResolver openResolver() throws IOException {
                throw new IOException("no resolver either");
            }
        };
        try (var agent = loopbackBuilder().tcpCandidates(false).hostCandidatePolicy(HostCandidatePolicy.MDNS)
                .mdnsFactory(failing).eventListener(events::add).build()) {
            agent.gather();
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "gathering to end");
            await(() -> events.stream().anyMatch(IceEvent.CandidateError.class::isInstance), "the candidate error");
            assertTrue(gathered(events).stream().noneMatch(event -> event.candidate().type() == IceCandidateType.HOST),
                    "a host candidate nobody can resolve was signalled: " + events);
            var error = events.stream().filter(IceEvent.CandidateError.class::isInstance)
                    .map(IceEvent.CandidateError.class::cast).findFirst().orElseThrow();
            assertEquals(IceAgent.MDNS_SERVER, error.server());
            assertTrue(error.localAddress().isEmpty(), "the error exposes the host address the MDNS policy hides: " + error);
            assertEquals(IceEvent.CandidateError.UNREACHABLE, error.errorCode());
        }
    }

    @Test
    @DisplayName("delivers datagrams to the receiver set in the builder, before any setReceiver call")
    void builderReceiver() throws Exception {
        var inbox = new IceTestPeers.Inbox();
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING).tcpCandidates(false),
                loopbackBuilder().role(IceRole.CONTROLLED).tcpCandidates(false).receiver(inbox),
                candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            var payload = "first".getBytes(StandardCharsets.UTF_8);
            byte[] received = null;
            for (var attempt = 0; attempt < 20 && received == null; attempt++) {
                peers.first.send(ByteBuffer.wrap(payload));
                received = inbox.next(Duration.ofMillis(250));
            }
            assertArrayEquals(payload, received);
        }
    }

    @Test
    @DisplayName("marks every UDP socket, those bound before and after, with the DSCP value of setTrafficClass")
    void trafficClass() throws Exception {
        var network = new com.github.auties00.parley.net.MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var stack = new com.github.auties00.parley.net.MemoryNetworkStack(network,
                List.of(new com.github.auties00.parley.net.NetworkInterfaceAddress("eth0", InetAddress.ofLiteral("10.0.0.1"),
                        24, false, false, false), new com.github.auties00.parley.net.NetworkInterfaceAddress("eth1",
                        InetAddress.ofLiteral("10.0.1.1"), 24, false, false, false)));
        try (var agent = IceAgent.builder().networkStack(stack).tcpCandidates(false).eventListener(events::add)
                .build()) {
            assertThrows(IllegalArgumentException.class, () -> agent.setTrafficClass(64));
            assertThrows(IllegalArgumentException.class, () -> agent.setTrafficClass(-1));
            assertTrue(agent.setTrafficClass(46), "no socket refused the value");
            agent.gather();
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (!events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE))
                    && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(2, network.trafficClasses().size(), "both host sockets are marked when bound");
            assertTrue(network.trafficClasses().values().stream().allMatch(value -> value == 46));
            assertTrue(agent.setTrafficClass(10));
            assertTrue(network.trafficClasses().values().stream().allMatch(value -> value == 10));
        }
    }

    @Test
    @DisplayName("returns false from awaitConnected on a timeout and throws only once failed or closed")
    void awaitConnectedSemantics() throws Exception {
        var agent = loopbackBuilder().tcpCandidates(false).build();
        assertFalse(agent.awaitConnected(Duration.ofMillis(50)));
        agent.close();
        assertThrows(IceException.class, () -> agent.awaitConnected(Duration.ofMillis(50)));
    }

    @Test
    @DisplayName("awaitGatheringComplete returns true once the candidates are reported, false on a timeout, and at once when closed")
    void awaitGatheringComplete() throws Exception {
        var events = new CopyOnWriteArrayList<IceEvent>();
        try (var agent = loopbackBuilder().tcpCandidates(false).eventListener(events::add).build()) {
            assertFalse(agent.awaitGatheringComplete(Duration.ofMillis(50)), "gathering never started");
            assertFalse(agent.awaitGatheringComplete(Duration.ofSeconds(-1)), "a negative timeout does not wait");
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(TIMEOUT));
            assertEquals(IceGatheringState.COMPLETE, agent.gatheringState());
            assertFalse(agent.localCandidates().isEmpty());
            assertTrue(agent.awaitGatheringComplete(Duration.ZERO), "already complete: no wait");
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(Long.MAX_VALUE)));
        }
        try (var agent = loopbackBuilder().tcpCandidates(false).candidatePoolSize(1).build()) {
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "the pool to fill");
            assertFalse(agent.awaitGatheringComplete(Duration.ofMillis(50)), "pooled candidates are not reported yet");
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ZERO));
            assertFalse(agent.localCandidates().isEmpty());
        }
        var agent = loopbackBuilder().tcpCandidates(false).build();
        var result = new java.util.concurrent.CompletableFuture<Boolean>();
        var waiter = Thread.ofVirtual().start(() -> {
            try {
                result.complete(agent.awaitGatheringComplete(Duration.ofDays(1)));
            } catch (Throwable failure) {
                result.completeExceptionally(failure);
            }
        });
        await(() -> waiter.getState() == Thread.State.WAITING || waiter.getState() == Thread.State.TIMED_WAITING,
                "the waiter to block");
        agent.close();
        assertFalse(result.get(5, java.util.concurrent.TimeUnit.SECONDS), "close wakes the waiter");
        assertFalse(agent.awaitGatheringComplete(Duration.ofDays(1)), "a closed agent never completes");
    }

    @Test
    @DisplayName("fails a pair whose peer answers every check with 487 Role Conflict instead of flipping roles forever")
    void roleConflictStorm() throws Exception {
        var time = new ManualTime();
        var network = new com.github.auties00.parley.net.MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var remote = IceParameters.generate();
        var peerStack = new com.github.auties00.parley.net.MemoryNetworkStack(network, List.of(memoryAddress("10.0.0.2")));
        try (var agent = IceAgent.builder()
                .networkStack(new com.github.auties00.parley.net.MemoryNetworkStack(network, List.of(memoryAddress("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).eventListener(events::add).build();
             var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000))) {
            var answers = new java.util.concurrent.atomic.AtomicInteger();
            var answering = Thread.ofVirtual().start(() -> {
                var buffer = ByteBuffer.allocate(1500);
                try {
                    while (true) {
                        buffer.clear();
                        var source = peer.receive(buffer);
                        var request = com.github.auties00.parley.stun.StunMessage.decode(buffer.flip());
                        var conflict = request.errorResponse(487, "Role Conflict", List.of());
                        peer.send(conflict.encode(remote.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA1, true), source);
                        answers.incrementAndGet();
                    }
                } catch (IOException _) {
                    // Closed.
                }
            });
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering");
            agent.setRemoteParameters(remote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.endOfRemoteCandidates();
            // the conflicts come within a few check intervals: step finely until the pair fails, then jump through the
            // RFC 8863 PAC (about 40 s) that holds the transport off FAILED in coarse steps, so the test sleeps a few
            // hundred times rather than thousands
            for (var step = 0; step < 1000 && agent.statistics().pairs().stream()
                    .noneMatch(pair -> pair.state() == IceCandidatePairState.FAILED); step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(10));
            }
            for (var step = 0; step < 200 && agent.state() != IceTransportState.FAILED; step++) {
                time.advanceSlowly(Duration.ofMillis(500), Duration.ofMillis(500));
            }
            assertEquals(IceTransportState.FAILED, agent.state(), agent.statistics()::toString);
            var answered = answers.get();
            assertTrue(answered >= IceAgent.MAX_ROLE_CONFLICTS + 1 && answered <= IceAgent.MAX_ROLE_CONFLICTS + 3,
                    "answers " + answered);
            time.advanceSlowly(Duration.ofSeconds(2), Duration.ofMillis(50));
            assertEquals(answered, answers.get(), "no check after the pair failed");
            peer.close();
            answering.join(Duration.ofSeconds(5));
        }
    }

    @Test
    @DisplayName("fails a pair whose authenticated success responses carry an unknown comprehension-required attribute")
    void unknownAttributeFailsCheck() throws Exception {
        var time = new ManualTime();
        var network = new com.github.auties00.parley.net.MemoryNetworkStack.Network();
        var remote = IceParameters.generate();
        var peerStack = new com.github.auties00.parley.net.MemoryNetworkStack(network, List.of(memoryAddress("10.0.0.2")));
        var events = new CopyOnWriteArrayList<IceEvent>();
        try (var agent = IceAgent.builder()
                .networkStack(new com.github.auties00.parley.net.MemoryNetworkStack(network, List.of(memoryAddress("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING)
                .eventListener(events::add).build();
             var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000))) {
            var answering = answerChecks(peer, remote, () -> true);
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering");
            agent.setRemoteParameters(remote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.endOfRemoteCandidates();
            for (var step = 0; step < 1000 && agent.statistics().pairs().stream()
                    .noneMatch(pair -> pair.state() == IceCandidatePairState.FAILED
                            || pair.state() == IceCandidatePairState.SUCCEEDED); step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(10));
            }
            assertTrue(agent.statistics().pairs().stream().allMatch(pair -> pair.state() == IceCandidatePairState.FAILED),
                    agent.statistics()::toString);
            assertTrue(agent.selectedPair().isEmpty());
            peer.close();
            answering.join(Duration.ofSeconds(5));
        }
    }

    @Test
    @DisplayName("lets consent expire when the authenticated consent responses carry an unknown comprehension-required attribute")
    void unknownAttributeRefusesConsent() throws Exception {
        var time = new ManualTime();
        var network = new com.github.auties00.parley.net.MemoryNetworkStack.Network();
        var remote = IceParameters.generate();
        var peerStack = new com.github.auties00.parley.net.MemoryNetworkStack(network, List.of(memoryAddress("10.0.0.2")));
        var events = new CopyOnWriteArrayList<IceEvent>();
        var plain = new java.util.concurrent.atomic.AtomicBoolean(true);
        try (var agent = IceAgent.builder()
                .networkStack(new com.github.auties00.parley.net.MemoryNetworkStack(network, List.of(memoryAddress("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING)
                .eventListener(events::add).build();
             var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000))) {
            var answering = answerChecks(peer, remote, () -> !plain.get());
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering");
            agent.setRemoteParameters(remote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.endOfRemoteCandidates();
            for (var step = 0; step < 1000 && agent.selectedPair().isEmpty(); step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(10));
            }
            assertTrue(agent.selectedPair().isPresent(), agent.statistics()::toString);
            plain.set(false);
            for (var step = 0; step < 200 && agent.state() != IceTransportState.DISCONNECTED
                    && agent.state() != IceTransportState.FAILED; step++) {
                time.advanceSlowly(Duration.ofMillis(200), Duration.ofMillis(10));
            }
            assertTrue(agent.state() == IceTransportState.DISCONNECTED || agent.state() == IceTransportState.FAILED,
                    "consent is not refreshed: " + agent.state());
            peer.close();
            answering.join(Duration.ofSeconds(5));
        }
    }

    /// Answers every Binding request `peer` receives with an authenticated success response, adding the
    /// comprehension-required attribute 0x0030 while `unknown` holds.
    private static Thread answerChecks(com.github.auties00.parley.net.DatagramEndpoint peer, IceParameters remote,
                                       BooleanSupplier unknown) {
        return Thread.ofVirtual().start(() -> {
            var buffer = ByteBuffer.allocate(1500);
            try {
                while (true) {
                    buffer.clear();
                    var source = peer.receive(buffer);
                    var request = com.github.auties00.parley.stun.StunMessage.decode(buffer.flip());
                    var attributes = new java.util.ArrayList<com.github.auties00.parley.stun.StunAttribute>();
                    attributes.add(new com.github.auties00.parley.stun.StunAttribute.XorMappedAddress(source));
                    if (unknown.getAsBoolean()) {
                        attributes.add(new com.github.auties00.parley.stun.StunAttribute.Unknown(0x0030,
                                ByteBuffer.wrap(new byte[]{1, 2, 3, 4})));
                    }
                    var response = request.successResponse(attributes);
                    peer.send(response.encode(remote.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA1, true), source);
                }
            } catch (IOException _) {
                // Closed.
            }
        });
    }

    @Test
    @DisplayName("closes the oldest ICE-TCP connections beyond the unclaimed cap and the rest when no valid check claims them")
    void acceptFlood() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(IceTestPeers.loopbackAliases(), "127.0.0.0/8 is not all loopback here");
        var timers = new IceTimers(Duration.ofMillis(50), com.github.auties00.parley.stun.StunRetransmission.UDP,
                Duration.ofSeconds(1), Duration.ofMillis(500), Duration.ofSeconds(5), Duration.ofMillis(800),
                Duration.ofSeconds(30), Duration.ofSeconds(1), Duration.ofSeconds(5));
        var events = new CopyOnWriteArrayList<IceEvent>();
        try (var agent = loopbackBuilder().timers(timers).eventListener(events::add).build()) {
            agent.gather();
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "gathering");
            var passive = agent.localCandidates().stream()
                    .filter(candidate -> candidate.tcpType().equals(Optional.of(IceTcpType.PASSIVE)))
                    .findFirst().orElseThrow().socketAddress().orElseThrow();
            var sockets = new java.util.ArrayList<java.net.Socket>();
            try {
                for (var index = 0; index < IceAgent.MAX_UNCLAIMED_TCP + 8; index++) {
                    var socket = new java.net.Socket();
                    socket.bind(new java.net.InetSocketAddress(java.net.InetAddress.ofLiteral("127.0.0." + (10 + index)), 0));
                    socket.connect(passive, 2_000);
                    socket.setSoTimeout(5_000);
                    sockets.add(socket);
                }
                await(() -> agent.unclaimedTcpCount() == IceAgent.MAX_UNCLAIMED_TCP, "the cap to fill");
                for (var socket : sockets) {
                    assertEquals(-1, socket.getInputStream().read(), "every unclaimed connection is closed");
                }
                await(() -> agent.unclaimedTcpCount() == 0, "the unclaimed connections to be released");
            } finally {
                for (var socket : sockets) {
                    socket.close();
                }
            }
        }
    }

    @Test
    @DisplayName("returns from close() promptly while every server is still gathering, and reports nothing after")
    void closeDuringGathering() throws Exception {
        try (var server = TestTurnServer.start()) {
            server.silent(true);
            var stack = NetworkStack.system(Thread.ofVirtual().name("closing-", 0).factory(), TestCertificates.clientContext());
            var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP), server.turnUri(TurnTransport.TCP),
                    server.turnUri(TurnTransport.TLS)), Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD));
            var stun = IceServer.of(server.stunUri().toString());
            var events = new CopyOnWriteArrayList<IceEvent>();
            var agent = loopbackBuilder().networkStack(stack).iceServers(List.of(turn, stun)).eventListener(events::add).build();
            agent.gather();
            Thread.sleep(100);
            var start = System.nanoTime();
            agent.close();
            assertTrue(System.nanoTime() - start < Duration.ofSeconds(3).toNanos(), "close took too long");
            assertEquals(IceTransportState.CLOSED, agent.state());
            Thread.sleep(500);
            var closedAt = events.indexOf(new IceEvent.StateChanged(IceTransportState.CLOSED));
            assertTrue(closedAt >= 0, events.toString());
            assertEquals(closedAt, events.size() - 1, "no event after CLOSED: " + events);
            assertThrows(IllegalStateException.class, agent::gather);
        }
    }

    @Test
    @DisplayName("refuses a turns: server whose trusted certificate names another host, so no relay leaks the credentials")
    void secureTurnWrongHostName() throws Exception {
        try (var server = TestTurnServer.start()) {
            var system = NetworkStack.system(Thread.ofVirtual().name("turns-", 0).factory(), TestCertificates.clientContext());
            // turn.invalid reaches the server, whose certificate the client trusts but which names only localhost and
            // 127.0.0.1: endpoint identification alone must refuse it
            var stack = new NetworkStack() {
                @Override
                public com.github.auties00.parley.net.DatagramEndpoint bindUdp(java.net.InetSocketAddress local) throws java.io.IOException {
                    return system.bindUdp(local);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTcp(java.net.InetSocketAddress remote, Duration timeout) throws java.io.IOException {
                    return system.connectTcp(remote, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTls(java.net.InetSocketAddress remote, String serverName, Duration timeout) throws java.io.IOException {
                    var target = remote.getHostString().equals("turn.invalid")
                            ? new java.net.InetSocketAddress(java.net.InetAddress.ofLiteral("127.0.0.1"), remote.getPort())
                            : remote;
                    return system.connectTls(target, serverName, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamListener listenTcp(java.net.InetSocketAddress local) throws java.io.IOException {
                    return system.listenTcp(local);
                }

                @Override
                public List<com.github.auties00.parley.net.NetworkInterfaceAddress> interfaceAddresses() throws java.io.IOException {
                    return system.interfaceAddresses();
                }

                @Override
                public java.util.concurrent.ThreadFactory threadFactory() {
                    return system.threadFactory();
                }
            };
            var url = URI.create("turns:turn.invalid:" + server.tlsAddress().getPort() + "?transport=tcp");
            var turn = new IceServer(List.of(url), Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD));
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = loopbackBuilder().networkStack(stack).iceServers(List.of(turn)).tcpCandidates(false)
                    .eventListener(events::add).build()) {
                agent.gather();
                await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering to end");
                assertTrue(events.stream().anyMatch(event -> event instanceof IceEvent.CandidateError error
                        && error.server().equals(url)), events.toString());
                assertTrue(gathered(events).stream().noneMatch(event -> event.candidate().type() == IceCandidateType.RELAY));
                assertEquals(0, server.allocations(), "no Allocate reached the server");
            }
        }
    }

    @Test
    @DisplayName("reports a stuns: server whose certificate is not trusted as a candidate error and still completes")
    void secureStunUntrustedCertificate() throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = NetworkStack.system(Thread.ofVirtual().name("stuns-", 0).factory());
            var url = URI.create("stuns:localhost:" + server.tlsAddress().getPort());
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = loopbackBuilder().networkStack(stack).iceServers(List.of(IceServer.of(url.toString())))
                    .eventListener(events::add).build()) {
                agent.gather();
                await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering to end");
                assertTrue(events.stream().anyMatch(event -> event instanceof IceEvent.CandidateError error
                        && error.server().equals(url) && error.errorCode() == IceEvent.CandidateError.UNREACHABLE), events.toString());
                assertTrue(gathered(events).stream().noneMatch(event -> event.candidate().type() == IceCandidateType.SERVER_REFLEXIVE));
            }
        }
    }

    /// {@return an interface address for the in-memory network}
    private static com.github.auties00.parley.net.NetworkInterfaceAddress memoryAddress(String ip) {
        return new com.github.auties00.parley.net.NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("drops remote candidates at wildcard, multicast and broadcast addresses or port 0, and caps the peer's pacing")
    void unusableRemotes() throws Exception {
        try (var agent = loopbackBuilder().build()) {
            agent.setRemoteParameters(IceParameters.generate());
            for (var address : List.of("0.0.0.0 9000", "224.0.0.251 5353", "255.255.255.255 9000", "127.0.0.1 0", ":: 9000",
                    "ff02::1 9000")) {
                agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 " + address + " typ host"));
            }
            assertTrue(agent.remoteCandidates().isEmpty(), agent.remoteCandidates().toString());
            assertEquals(6, agent.statistics().remoteCandidatesDropped());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 tcp 2130706431 127.0.0.1 0 typ host tcptype active"));
            assertEquals(1, agent.remoteCandidates().size(), "an active TCP candidate may carry port 0");
            agent.setRemotePacing(Duration.ofDays(1000));
            assertEquals(Duration.ofMinutes(1), agent.pacing());
        }
    }
}
