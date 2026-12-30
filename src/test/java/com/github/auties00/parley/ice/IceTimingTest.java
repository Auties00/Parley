package com.github.auties00.parley.ice;

import com.github.auties00.parley.diagnostics.JfrCapture;
import static org.junit.jupiter.api.Assertions.assertThrows;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunMessage;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the timers of the ICE agent in simulated time over an in-memory network: `Ta` pacing and check
/// retransmission (RFC 8445 sections 6.1.4 and 14), and consent freshness (RFC 7675).
@DisplayName("IceAgent timers")
@Timeout(60)
class IceTimingTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static List<StunMessage> bindingRequestsTo(MemoryNetworkStack.Network network, String ip) {
        return network.sent().stream()
                .filter(sent -> sent.to().getAddress().getHostAddress().equals(ip))
                .map(sent -> {
                    try {
                        return StunMessage.decode(sent.buffer());
                    } catch (StunFormatException exception) {
                        throw new AssertionError(exception);
                    }
                })
                .filter(message -> message.messageClass() == StunClass.REQUEST)
                .toList();
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out");
            }
            Thread.sleep(5);
        }
    }

    /// Advances `time` in 100 ms steps, pausing in real time between them, until `condition` holds or `limit` of
    /// simulated time has passed.
    private static void advanceUntil(ManualTime time, BooleanSupplier condition, Duration limit) throws InterruptedException {
        var end = time.nanos() + limit.toNanos();
        while (!condition.getAsBoolean() && time.nanos() < end) {
            time.advanceSlowly(Duration.ofMillis(100), Duration.ofMillis(100));
        }
    }

    @Test
    @DisplayName("paces checks Ta = 50 ms apart and retransmits after RTO = 500 ms")
    void pacing() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).eventListener(events::add)
                .build()) {
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706175 10.0.0.3 9000 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:3 1 udp 1694498815 10.0.0.4 9000 typ srflx raddr 10.0.0.9 rport 1"));
            time.advance(Duration.ZERO);
            assertEquals(1, network.sent().size());
            assertEquals(1, bindingRequestsTo(network, "10.0.0.2").size());
            time.advance(Duration.ofMillis(50));
            assertEquals(2, network.sent().size());
            assertEquals(1, bindingRequestsTo(network, "10.0.0.3").size());
            time.advance(Duration.ofMillis(50));
            assertEquals(3, network.sent().size());
            time.advance(Duration.ofMillis(399));
            assertEquals(3, network.sent().size());
            time.advance(Duration.ofMillis(1));
            assertEquals(4, network.sent().size());
            assertEquals(2, bindingRequestsTo(network, "10.0.0.2").size());
            var first = bindingRequestsTo(network, "10.0.0.2");
            assertEquals(first.get(0).transactionId(), first.get(1).transactionId());
            assertTrue(first.getFirst().has(StunAttribute.IceControlling.class));
            assertTrue(first.getFirst().has(StunAttribute.Priority.class));
            assertEquals(IceTransportState.CHECKING, agent.state());
        }
    }

    @Test
    @DisplayName("turns DISCONNECTED after 10 s and FAILED after 30 s without consent responses")
    void consent() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLED);
        // the events of these agents alone: another agent of the JVM may lose consent too
        var connection = "con" + java.util.UUID.randomUUID().toString().substring(0, 12);
        try (var jfr = JfrCapture.of("parley.IceConsentExpired", "parley.IceTransportState");
             var peers = com.github.auties00.parley.diagnostics.LogContext.EMPTY.withConnection(connection)
                     .call(() -> new IceTestPeers(first, second, candidate -> true, candidate -> true))) {
            peers.gather();
            await(() -> peers.first.localCandidates().size() == 1 && peers.second.localCandidates().size() == 1
                    && !peers.first.remoteCandidates().isEmpty() && !peers.second.remoteCandidates().isEmpty());
            for (var step = 0; step < 400 && peers.first.state() != IceTransportState.COMPLETED; step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(10));
            }
            assertEquals(IceTransportState.COMPLETED, peers.first.state(), () -> peers.first.statistics() + " / " + peers.second.statistics());
            var consentBefore = consentChecks(peers.first);
            time.advanceSlowly(Duration.ofSeconds(7), Duration.ofMillis(100));
            assertTrue(consentChecks(peers.first) > consentBefore, "consent checks are sent every 4 to 6 seconds");
            assertEquals(IceTransportState.COMPLETED, peers.first.state());
            network.drop(sent -> sent.from().getAddress().getHostAddress().equals("10.0.0.2"));
            // A response the peer sent before the drop is stamped when the agent's reader takes it, which can be
            // seconds of simulated time later on a loaded host, so the clock runs until each state with a bound
            // instead of a fixed advance: the last consent is at most one 6 s interval before the drop, so
            // DISCONNECTED comes 4 to 16 s after it, plus that reader lag
            var dropped = time.nanos();
            advanceUntil(time, () -> peers.first.state() == IceTransportState.DISCONNECTED, Duration.ofSeconds(25));
            assertEquals(IceTransportState.DISCONNECTED, peers.first.state());
            assertTrue(time.nanos() - dropped >= Duration.ofSeconds(4).toNanos(), "DISCONNECTED needs 10 s without consent");
            advanceUntil(time, () -> peers.first.state() == IceTransportState.FAILED, Duration.ofSeconds(40));
            assertEquals(IceTransportState.FAILED, peers.first.state());
            assertTrue(time.nanos() - dropped >= Duration.ofSeconds(24).toNanos(), "FAILED needs 30 s without consent");
            assertTrue(peers.first.selectedPair().isEmpty());
            assertTrue(peers.firstEvents.contains(new IceEvent.StateChanged(IceTransportState.DISCONNECTED)));
            var expired = jfr.await("parley.IceConsentExpired", event -> connection.equals(event.getString(
                    "connection")));
            assertTrue(expired.getDuration("silence").compareTo(Duration.ofSeconds(30)) >= 0);
            assertEquals("ice", expired.getString("component"));
            assertTrue(jfr.dumped("parley.IceConsentExpired").stream()
                    .filter(event -> connection.equals(event.getString("connection")))
                    .anyMatch(event -> event.getString("localCandidate").startsWith("host udp 10.0.0.1:")));
            jfr.await("parley.IceTransportState", event -> connection.equals(event.getString("connection"))
                    && "DISCONNECTED".equals(event.getString("previousState")) && "FAILED".equals(event.getString("state")));
        }
    }

    @ParameterizedTest
    @EnumSource(IceRole.class)
    @DisplayName("fails over to another valid pair within seconds when the selected path dies, and stays connected")
    void consentFailover(IceRole firstRole) throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network,
                        List.of(address("10.0.0.1"), new NetworkInterfaceAddress("eth1", InetAddress.ofLiteral("10.0.1.1"), 24, false, false, false))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(firstRole);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network,
                        List.of(address("10.0.0.2"), new NetworkInterfaceAddress("eth1", InetAddress.ofLiteral("10.0.1.2"), 24, false, false, false))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(firstRole.opposite());
        try (var peers = new IceTestPeers(first, second, candidate -> true, candidate -> true)) {
            peers.gather();
            await(() -> peers.first.localCandidates().size() == 2 && peers.second.localCandidates().size() == 2
                    && peers.first.remoteCandidates().size() == 2 && peers.second.remoteCandidates().size() == 2);
            for (var step = 0; step < 600 && (peers.first.state() != IceTransportState.COMPLETED
                    || peers.second.state() != IceTransportState.COMPLETED); step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(10));
            }
            assertEquals(IceTransportState.COMPLETED, peers.first.state(), () -> peers.first.statistics().toString());
            // a call well past the 30 s consent expiry, so the fallback pairs' first checks are long stale
            time.advanceSlowly(Duration.ofSeconds(40), Duration.ofMillis(100));
            assertEquals(IceTransportState.COMPLETED, peers.first.state());
            var dead = peers.first.selectedPair().orElseThrow();
            var deadFirst = dead.local().address();
            var deadSecond = dead.remote().address();
            network.drop(sent -> sent.from().getAddress().getHostAddress().equals(deadFirst)
                    || sent.to().getAddress().getHostAddress().equals(deadFirst)
                    || sent.from().getAddress().getHostAddress().equals(deadSecond)
                    || sent.to().getAddress().getHostAddress().equals(deadSecond));
            time.advanceSlowly(Duration.ofSeconds(20), Duration.ofMillis(100));
            for (var agent : List.of(peers.first, peers.second)) {
                var state = agent.state();
                assertTrue(state == IceTransportState.CONNECTED || state == IceTransportState.COMPLETED,
                        () -> agent.role() + " is " + state + ": " + agent.statistics());
                var now = agent.selectedPair().orElseThrow();
                assertTrue(!now.local().address().equals(deadFirst) && !now.local().address().equals(deadSecond)
                        && !now.remote().address().equals(deadFirst) && !now.remote().address().equals(deadSecond),
                        () -> "the selected pair avoids the dead addresses: " + now);
            }
            time.advanceSlowly(Duration.ofSeconds(40), Duration.ofMillis(100));
            for (var agent : List.of(peers.first, peers.second)) {
                var state = agent.state();
                assertTrue(state == IceTransportState.CONNECTED || state == IceTransportState.COMPLETED,
                        () -> "the fallback pair keeps its consent: " + agent.role() + " is " + state);
            }
        }
    }

    @ParameterizedTest(name = "{0} ms one way")
    @ValueSource(ints = {0, 25, 75})
    @DisplayName("nominates a pair both agents select when every datagram takes longer than Ta to arrive")
    void nominatesOverLatency(int oneWayMillis) throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var delays = time.scheduler();
        // both agents check at once, so each one's request crosses the other's and a response arrives after the next
        // check of the same pair already left
        network.latency(delivery -> delays.schedule(Duration.ofMillis(oneWayMillis).toNanos(), delivery));
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, candidate -> true, candidate -> true)) {
            peers.gather();
            await(() -> !peers.first.remoteCandidates().isEmpty() && !peers.second.remoteCandidates().isEmpty());
            for (var step = 0; step < 500 && !(nominatedAndSelected(peers.first) && nominatedAndSelected(peers.second));
                 step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(2));
            }
            for (var agent : List.of(peers.first, peers.second)) {
                assertTrue(nominatedAndSelected(agent), () -> agent.role() + " selected no nominated pair within 5 s: "
                        + agent.state() + " " + agent.statistics());
            }
            assertEquals(peers.first.selectedPair().orElseThrow().local().address(),
                    peers.second.selectedPair().orElseThrow().remote().address());
        }
    }

    /// {@return whether an agent selected a pair that is nominated}
    private static boolean nominatedAndSelected(IceAgent agent) {
        return agent.statistics().pairs().stream().anyMatch(pair -> pair.selected() && pair.nominated());
    }

    private static long consentChecks(IceAgent agent) {
        return agent.statistics().pairs().stream().mapToLong(IceCandidatePairStatistics::consentRequestsSent).sum();
    }

    @Test
    @DisplayName("answers a check with XOR-MAPPED-ADDRESS signed by the local password, and 401 to a forged one")
    void answersChecks() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var local = IceParameters.generate();
        var remote = IceParameters.generate();
        try (var agent = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).localParameters(local).role(IceRole.CONTROLLED)
                .eventListener(events::add).build()) {
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            agent.setRemoteParameters(remote);
            var host = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            var peerStack = new MemoryNetworkStack(network, List.of(address("10.0.0.5")));
            try (var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.5"), 7000))) {
                var check = StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING, List.of(
                        new StunAttribute.Username(local.usernameFragment() + ":" + remote.usernameFragment()),
                        new StunAttribute.Priority(1845501695L), new StunAttribute.IceControlling(1L)));
                peer.send(check.encode(local.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA1, true), host);
                var buffer = java.nio.ByteBuffer.allocate(1500);
                peer.receive(buffer);
                var response = StunMessage.decode(buffer.flip());
                assertEquals(StunClass.SUCCESS_RESPONSE, response.messageClass());
                assertEquals(check.transactionId(), response.transactionId());
                assertEquals(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.5"), 7000),
                        response.attribute(StunAttribute.XorMappedAddress.class).orElseThrow().address());
                assertTrue(response.verifyIntegrity(local.key()));
                assertTrue(agent.remoteCandidates().stream().anyMatch(candidate -> candidate.type() == IceCandidateType.PEER_REFLEXIVE
                        && candidate.priority() == 1845501695L));

                var forged = StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING, List.of(
                        new StunAttribute.Username(local.usernameFragment() + ":" + remote.usernameFragment())));
                peer.send(forged.encode(remote.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA1, true), host);
                buffer.clear();
                peer.receive(buffer);
                var rejection = StunMessage.decode(buffer.flip());
                assertEquals(401, rejection.errorCode().orElseThrow().code());

                var conflicting = StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING, List.of(
                        new StunAttribute.Username(local.usernameFragment() + ":" + remote.usernameFragment()),
                        new StunAttribute.Priority(1L), new StunAttribute.IceControlled(0L)));
                peer.send(conflicting.encode(local.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA1, true), host);
                buffer.clear();
                peer.receive(buffer);
                var conflictAnswer = StunMessage.decode(buffer.flip());
                assertTrue(conflictAnswer.messageClass() == StunClass.SUCCESS_RESPONSE
                        ? agent.role() == IceRole.CONTROLLING
                        : conflictAnswer.errorCode().orElseThrow().code() == 487);
            }
        }
    }

    @Test
    @DisplayName("answers a MESSAGE-INTEGRITY-SHA256 check, and its 487 and 420 errors, signed with SHA-256 (RFC 8489 9.1.4)")
    void answersSha256Checks() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var local = IceParameters.generate();
        var remote = IceParameters.generate();
        try (var agent = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).localParameters(local).role(IceRole.CONTROLLING)
                .eventListener(events::add).build()) {
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            agent.setRemoteParameters(remote);
            var host = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            var peerStack = new MemoryNetworkStack(network, List.of(address("10.0.0.5")));
            try (var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.5"), 7000))) {
                var buffer = java.nio.ByteBuffer.allocate(1500);
                var username = new StunAttribute.Username(local.usernameFragment() + ":" + remote.usernameFragment());
                var check = StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING, List.of(
                        username, new StunAttribute.Priority(1845501695L), new StunAttribute.IceControlled(1L)));
                peer.send(check.encode(local.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA256, true), host);
                peer.receive(buffer);
                var response = StunMessage.decode(buffer.flip());
                assertEquals(StunClass.SUCCESS_RESPONSE, response.messageClass());
                assertEquals(Optional.of(com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA256), response.integrity());
                assertTrue(!response.has(StunAttribute.MessageIntegrity.class), "no SHA-1 MESSAGE-INTEGRITY beside it");
                assertTrue(response.verifyIntegrity(local.key()));

                // a controlling peer with the smallest tie-breaker loses the conflict and gets 487
                var conflicting = StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING, List.of(
                        username, new StunAttribute.Priority(1L), new StunAttribute.IceControlling(0L)));
                peer.send(conflicting.encode(local.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA256, true), host);
                buffer.clear();
                peer.receive(buffer);
                var conflict = StunMessage.decode(buffer.flip());
                assertEquals(487, conflict.errorCode().orElseThrow().code());
                assertEquals(Optional.of(com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA256), conflict.integrity());
                assertTrue(conflict.verifyIntegrity(local.key()));

                var unknown = StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING, List.of(
                        username, new StunAttribute.Priority(1L), new StunAttribute.IceControlled(1L),
                        new StunAttribute.Unknown(0x7F01, java.nio.ByteBuffer.allocate(4))));
                peer.send(unknown.encode(local.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA256, true), host);
                buffer.clear();
                peer.receive(buffer);
                var unknownAnswer = StunMessage.decode(buffer.flip());
                assertEquals(420, unknownAnswer.errorCode().orElseThrow().code());
                assertEquals(Optional.of(com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA256), unknownAnswer.integrity());

                var sha1 = StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING, List.of(
                        username, new StunAttribute.Priority(1L), new StunAttribute.IceControlled(1L)));
                peer.send(sha1.encode(local.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA1, true), host);
                buffer.clear();
                peer.receive(buffer);
                assertEquals(Optional.of(com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA1),
                        StunMessage.decode(buffer.flip()).integrity(), "a SHA-1 check still gets a SHA-1 response");
            }
        }
    }

    @Test
    @DisplayName("replaces a check in flight with a triggered one when the peer's check arrives on its pair (RFC 8445 7.3.1.4)")
    void triggeredOnInProgress() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var local = IceParameters.generate();
        var remote = IceParameters.generate();
        try (var agent = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).localParameters(local).role(IceRole.CONTROLLING)
                .eventListener(events::add).build()) {
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            var host = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            var peerStack = new MemoryNetworkStack(network, List.of(address("10.0.0.5")));
            try (var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.5"), 7000))) {
                // the first check is lost on the way, as on a NAT that has no mapping yet
                network.drop(sent -> sent.to().getAddress().getHostAddress().equals("10.0.0.5"));
                agent.setRemoteParameters(remote);
                agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.5 7000 typ host"));
                time.advance(Duration.ZERO);
                var first = bindingRequestsTo(network, "10.0.0.5");
                assertEquals(1, first.size());
                network.drop(_ -> false);
                var check = StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING, List.of(
                        new StunAttribute.Username(local.usernameFragment() + ":" + remote.usernameFragment()),
                        new StunAttribute.Priority(2130706431L), new StunAttribute.IceControlled(1L)));
                peer.send(check.encode(local.key(), com.github.auties00.parley.stun.StunIntegrity.HMAC_SHA1, true), host);
                var buffer = java.nio.ByteBuffer.allocate(1500);
                peer.receive(buffer);
                assertEquals(StunClass.SUCCESS_RESPONSE, StunMessage.decode(buffer.flip()).messageClass());
                time.advance(Duration.ofMillis(50));
                var requests = bindingRequestsTo(network, "10.0.0.5");
                assertEquals(2, requests.size(), "a triggered check goes out at the next Ta, not at the 500 ms retransmission");
                assertTrue(!requests.get(1).transactionId().equals(first.getFirst().transactionId()),
                        "the triggered check is a new transaction");
                time.advance(Duration.ofSeconds(1));
                assertEquals(1, bindingRequestsTo(network, "10.0.0.5").stream()
                        .filter(request -> request.transactionId().equals(first.getFirst().transactionId())).count(),
                        "the cancelled check is not retransmitted");
            }
        }
    }

    @Test
    @DisplayName("paces checks no faster than the peer's a=ice-pacing, and back at Ta once it is cleared")
    void remotePacing() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).eventListener(events::add)
                .build()) {
            assertThrows(IllegalArgumentException.class, () -> agent.setRemotePacing(Duration.ZERO));
            assertEquals(Duration.ofMillis(50), agent.pacing());
            agent.setRemotePacing(Duration.ofMillis(20));
            assertEquals(Duration.ofMillis(50), agent.pacing(), "a smaller remote value leaves Ta alone");
            agent.setRemotePacing(Duration.ofMillis(200));
            assertEquals(Duration.ofMillis(200), agent.pacing());
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            agent.setRemoteParameters(IceParameters.generate());
            for (var index = 2; index < 8; index++) {
                agent.addRemoteCandidate(IceCandidate.parse("candidate:" + index + " 1 udp " + (2130706431 - index)
                        + " 10.0.0." + index + " 9000 typ host"));
            }
            time.advance(Duration.ZERO);
            assertEquals(1, network.sent().size());
            time.advance(Duration.ofMillis(199));
            assertEquals(1, network.sent().size(), "no check before the remote pacing elapsed");
            time.advance(Duration.ofMillis(1));
            assertEquals(2, network.sent().size());
            time.advance(Duration.ofMillis(200));
            assertEquals(3, network.sent().size());
            agent.clearRemotePacing();
            assertEquals(Duration.ofMillis(50), agent.pacing());
            time.advance(Duration.ofMillis(200));
            assertEquals(4, network.sent().size(), "the check already scheduled keeps its slot");
            time.advance(Duration.ofMillis(50));
            assertEquals(5, network.sent().size());
        }
    }

    @Test
    @DisplayName("counts application packets and bytes the socket refused as discarded on send")
    void discardedOnSend() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var failing = new java.util.concurrent.atomic.AtomicBoolean();
        var first = IceAgent.builder().networkStack(new FailingStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))), failing))
                .tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(10));
            peers.first.send(java.nio.ByteBuffer.wrap(new byte[100]));
            failing.set(true);
            assertThrows(java.io.IOException.class, () -> peers.first.send(java.nio.ByteBuffer.wrap(new byte[40])));
            assertThrows(java.io.IOException.class, () -> peers.first.send(java.nio.ByteBuffer.wrap(new byte[60])));
            var selected = peers.first.statistics().pairs().stream().filter(IceCandidatePairStatistics::selected)
                    .findFirst().orElseThrow();
            assertEquals(1, selected.packetsSent());
            assertEquals(100, selected.bytesSent());
            assertEquals(2, selected.packetsDiscardedOnSend());
            assertEquals(100, selected.bytesDiscardedOnSend());
        }
    }

    @Test
    @DisplayName("connects two agents that hide their host candidates behind mDNS names served through their stacks")
    void mdnsThroughStacks() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .tcpCandidates(false).hostCandidatePolicy(HostCandidatePolicy.MDNS).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .tcpCandidates(false).hostCandidatePolicy(HostCandidatePolicy.MDNS).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(15));
            assertTrue(peers.first.localCandidates().stream().allMatch(IceCandidate::isMdns), peers.first.localCandidates().toString());
            assertTrue(peers.second.localCandidates().stream().allMatch(IceCandidate::isMdns), peers.second.localCandidates().toString());
            await(() -> peers.first.remoteCandidates().stream().allMatch(IceCandidate::isMdns)
                    && peers.second.remoteCandidates().stream().allMatch(IceCandidate::isMdns));
        }
    }

    /// A stack whose UDP sends fail while `failing` is set.
    private record FailingStack(MemoryNetworkStack delegate, java.util.concurrent.atomic.AtomicBoolean failing)
            implements com.github.auties00.parley.net.NetworkStack {
        @Override
        public com.github.auties00.parley.net.DatagramEndpoint bindUdp(InetSocketAddress local) throws java.io.IOException {
            var endpoint = delegate.bindUdp(local);
            return new com.github.auties00.parley.net.DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return endpoint.localAddress();
                }

                @Override
                public void send(java.nio.ByteBuffer datagram, InetSocketAddress remote) throws java.io.IOException {
                    if (failing.get() && !StunMessage.isStun(datagram)) {
                        throw new java.io.IOException("no buffer space available");
                    }
                    endpoint.send(datagram, remote);
                }

                @Override
                public InetSocketAddress receive(java.nio.ByteBuffer destination) throws java.io.IOException {
                    return endpoint.receive(destination);
                }

                @Override
                public void close() {
                    endpoint.close();
                }
            };
        }

        @Override
        public com.github.auties00.parley.net.StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws java.io.IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public com.github.auties00.parley.net.StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws java.io.IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public com.github.auties00.parley.net.StreamListener listenTcp(InetSocketAddress local) throws java.io.IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            return delegate.interfaceAddresses();
        }

        @Override
        public java.util.concurrent.ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }
}
