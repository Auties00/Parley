package com.github.auties00.parley.ice;

import com.github.auties00.parley.mdns.MemoryMdnsLink;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.turn.TestCertificates;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;

import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs pairs of ICE agents against each other over real sockets on the loopback interface: full and lite agents,
/// role conflicts, ICE-TCP, TURN relays over UDP, TCP and TLS, mDNS candidates, candidate pools, ICE restarts,
/// failure and statistics.
@DisplayName("IceAgent over loopback")
@Timeout(60)
class IceAgentTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    private static void exchange(IceAgent from, IceAgent to) throws Exception {
        var inbox = new IceTestPeers.Inbox();
        to.setReceiver(inbox);
        var payload = ("hello " + System.nanoTime()).getBytes(StandardCharsets.UTF_8);
        byte[] received = null;
        for (var attempt = 0; attempt < 20 && received == null; attempt++) {
            from.send(ByteBuffer.wrap(payload));
            received = inbox.next(Duration.ofMillis(250));
        }
        assertArrayEquals(payload, received);
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        await(condition, () -> what);
    }

    private static void await(BooleanSupplier condition, java.util.function.Supplier<String> what) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what.get());
            }
            Thread.sleep(10);
        }
    }

    @Test
    @DisplayName("connects two full agents over UDP, exchanges data both ways and completes")
    void fullAgents() throws Exception {
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING), loopbackBuilder().role(IceRole.CONTROLLED),
                candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
            await(() -> peers.first.state() == IceTransportState.COMPLETED, "the controlling agent to complete");
            await(() -> peers.second.state() == IceTransportState.COMPLETED, "the controlled agent to complete");
            var firstPair = peers.first.selectedPair().orElseThrow();
            var secondPair = peers.second.selectedPair().orElseThrow();
            assertEquals(firstPair.local().port(), secondPair.remote().port());
            assertEquals(IceRole.CONTROLLING, peers.first.role());
            assertTrue(peers.firstEvents.stream().anyMatch(event -> event instanceof IceEvent.SelectedPairChanged));
            assertTrue(peers.secondEvents.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            var statistics = peers.first.statistics();
            assertTrue(statistics.packetsSent() >= 1);
            assertTrue(statistics.pairs().stream().anyMatch(pair -> pair.selected() && pair.nominated()
                    && pair.requestsSent() > 0 && pair.responsesReceived() > 0 && pair.currentRoundTripTime().isPresent()));
            assertTrue(peers.first.maxDatagramSize() > 1400);
            assertFalse(peers.first.localCandidates().isEmpty());
            assertTrue(peers.first.localCandidates().stream().allMatch(candidate ->
                    candidate.usernameFragment().equals(Optional.of(peers.first.localParameters().usernameFragment()))));
        }
    }

    @ParameterizedTest
    @EnumSource(IceRole.class)
    @DisplayName("resolves a role conflict when both agents claim the same role")
    void roleConflict(IceRole role) throws Exception {
        try (var peers = new IceTestPeers(loopbackBuilder().role(role), loopbackBuilder().role(role), candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            await(() -> peers.first.role() != peers.second.role(), "the roles to differ");
            exchange(peers.first, peers.second);
        }
    }

    @Test
    @DisplayName("connects a full agent to a lite agent, which never sends checks")
    void liteAgent() throws Exception {
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLED), loopbackBuilder().lite(true),
                candidate -> true, candidate -> true)) {
            assertTrue(peers.second.localParameters().lite());
            assertEquals(IceRole.CONTROLLED, peers.second.role());
            assertEquals(IceRole.CONTROLLING, peers.first.role());
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
            var liteStatistics = peers.second.statistics();
            assertTrue(liteStatistics.pairs().stream().allMatch(pair -> pair.requestsSent() == 0));
            assertTrue(liteStatistics.pairs().stream().anyMatch(pair -> pair.requestsReceived() > 0));
        }
    }

    @Test
    @DisplayName("connects two lite agents without checks: the offerer controls and both select the best pair")
    void liteToLite() throws Exception {
        try (var peers = new IceTestPeers(loopbackBuilder().lite(true), loopbackBuilder().lite(true),
                candidate -> candidate.protocol() == IceProtocol.UDP,
                candidate -> candidate.protocol() == IceProtocol.UDP)) {
            peers.first.setRole(IceRole.CONTROLLING);
            assertEquals(IceRole.CONTROLLING, peers.first.role());
            assertEquals(IceRole.CONTROLLED, peers.second.role());
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
            var firstPair = peers.first.selectedPair().orElseThrow();
            var secondPair = peers.second.selectedPair().orElseThrow();
            assertEquals(firstPair.local().port(), secondPair.remote().port());
            assertEquals(firstPair.remote().port(), secondPair.local().port());
            for (var agent : List.of(peers.first, peers.second)) {
                assertTrue(agent.statistics().pairs().stream().allMatch(pair -> pair.requestsSent() == 0));
            }
        }
    }

    @Test
    @DisplayName("keeps a lite agent controlled against a full peer even when asked to control")
    void liteStaysControlled() throws Exception {
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING), loopbackBuilder().lite(true),
                candidate -> true, candidate -> true)) {
            peers.second.setRole(IceRole.CONTROLLING);
            assertEquals(IceRole.CONTROLLED, peers.second.role());
        }
    }

    @Test
    @DisplayName("connects over ICE-TCP when only TCP candidates are signalled (RFC 6544 framing)")
    void iceTcp() throws Exception {
        var tcpOnly = (java.util.function.Predicate<IceCandidate>) candidate -> candidate.protocol() == IceProtocol.TCP;
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING), loopbackBuilder().role(IceRole.CONTROLLED),
                tcpOnly, tcpOnly)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            assertEquals(IceProtocol.TCP, peers.first.selectedPair().orElseThrow().local().protocol());
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
            var large = new byte[1300];
            // seed: the datagram's content is irrelevant, only its size
            new java.util.Random(1).nextBytes(large);
            var inbox = new IceTestPeers.Inbox();
            peers.second.setReceiver(inbox);
            peers.first.send(ByteBuffer.wrap(large));
            assertArrayEquals(large, inbox.next(Duration.ofSeconds(5)));
        }
    }

    @Test
    @DisplayName("writes the datagrams queued on an ICE-TCP pair before close() ends the connection")
    void iceTcpCloseDrains() throws Exception {
        var tcpOnly = (java.util.function.Predicate<IceCandidate>) candidate -> candidate.protocol() == IceProtocol.TCP;
        // 40 runs: without the drain the datagrams still queued at the close were lost within the first runs
        for (var run = 0; run < 40; run++) {
            try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING),
                    loopbackBuilder().role(IceRole.CONTROLLED), tcpOnly, tcpOnly)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                var inbox = new IceTestPeers.Inbox();
                peers.second.setReceiver(inbox);
                peers.first.send(ByteBuffer.wrap(new byte[]{0}));
                assertArrayEquals(new byte[]{0}, inbox.next(Duration.ofSeconds(5)), "run " + run + ": warm-up lost");
                for (var i = 1; i <= 16; i++) {
                    peers.first.send(ByteBuffer.wrap(new byte[]{(byte) i, (byte) i, (byte) i}));
                }
                peers.first.close();
                for (var i = 1; i <= 16; i++) {
                    assertArrayEquals(new byte[]{(byte) i, (byte) i, (byte) i}, inbox.next(Duration.ofSeconds(5)),
                            "run " + run + ": datagram " + i + " sent before close() was lost");
                }
            }
        }
    }

    @Test
    @DisplayName("writes the datagrams queued on an ICE-TCP pair before close() while both sides are still sending")
    void iceTcpCloseUnderPeerLoad() throws Exception {
        var tcpOnly = (java.util.function.Predicate<IceCandidate>) candidate -> candidate.protocol() == IceProtocol.TCP;
        // virtual threads, the default, so the platform writer threads that avoid a lost wakeup on Windows are exercised
        var stack = NetworkStack.system(Thread.ofVirtual().name("tcp-close-", 0).factory());
        // 20 runs: closing over the peer's unread datagrams reset the connection, and the peer discarded the
        // datagrams it had not read yet, the last ones sent before the close, within the first runs
        for (var run = 0; run < 20; run++) {
            try (var peers = new IceTestPeers(loopbackBuilder().networkStack(stack).role(IceRole.CONTROLLING),
                    loopbackBuilder().networkStack(stack).role(IceRole.CONTROLLED), tcpOnly, tcpOnly)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                // both sides read slowly, as a receiver that decrypts and parses each datagram does, so each side's
                // receive buffer holds datagrams not read yet when the first one closes
                var inbox = new IceTestPeers.Inbox();
                peers.second.setReceiver((packet, arrival) -> {
                    if (packet.remaining() == 3 || packet.remaining() == 1) {
                        inbox.receive(packet, arrival);
                    } else {
                        busy(150_000);
                    }
                });
                peers.first.setReceiver((_, _) -> busy(150_000));
                peers.first.send(ByteBuffer.wrap(new byte[]{0}));
                assertArrayEquals(new byte[]{0}, inbox.next(Duration.ofSeconds(5)), "run " + run + ": warm-up lost");
                var stop = new java.util.concurrent.atomic.AtomicBoolean();
                var load = Thread.ofVirtual().start(() -> {
                    var payload = new byte[1100];
                    while (!stop.get()) {
                        try {
                            peers.second.send(ByteBuffer.wrap(payload));
                        } catch (IOException | IllegalStateException _) {
                            // a full queue or a closed connection: the load keeps going until the test stops it
                            LockSupport.parkNanos(50_000);
                        }
                    }
                });
                try {
                    Thread.sleep(50);
                    // 200 datagrams of load fit the writer's queue, so none is refused
                    var payload = new byte[1100];
                    for (var i = 0; i < 200; i++) {
                        peers.first.send(ByteBuffer.wrap(payload));
                    }
                    for (var i = 1; i <= 16; i++) {
                        peers.first.send(ByteBuffer.wrap(new byte[]{(byte) i, (byte) i, (byte) i}));
                    }
                    peers.first.close();
                    for (var i = 1; i <= 16; i++) {
                        assertArrayEquals(new byte[]{(byte) i, (byte) i, (byte) i}, inbox.next(Duration.ofSeconds(5)),
                                "run " + run + ": datagram " + i + " sent before close() was lost");
                    }
                } finally {
                    stop.set(true);
                    load.join();
                }
            }
        }
    }

    /// Keeps the thread busy for `nanos`, which parking cannot do as finely on every platform.
    private static void busy(long nanos) {
        var end = System.nanoTime() + nanos;
        while (System.nanoTime() < end) {
            Thread.onSpinWait();
        }
    }

    @ParameterizedTest
    @EnumSource(TurnTransport.class)
    @DisplayName("relays through TURN under the relay-only policy")
    void relayOnly(TurnTransport transport) throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = NetworkStack.system(Thread.ofVirtual().name("relay-", 0).factory(), TestCertificates.clientContext());
            var turn = new IceServer(List.of(server.turnUri(transport)), Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD));
            var relayed = loopbackBuilder().networkStack(stack).iceServers(List.of(turn)).transportPolicy(IceTransportPolicy.RELAY)
                    .role(IceRole.CONTROLLING);
            try (var peers = new IceTestPeers(relayed, loopbackBuilder().role(IceRole.CONTROLLED), candidate -> true, candidate -> true)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                assertTrue(peers.firstEvents.stream().allMatch(event -> !(event instanceof IceEvent.CandidateGathered(var candidate, var source))
                        || candidate.type() == IceCandidateType.RELAY));
                assertEquals(IceCandidateType.RELAY, peers.first.selectedPair().orElseThrow().local().type());
                exchange(peers.first, peers.second);
                exchange(peers.second, peers.first);
                await(() -> server.channelBinds() >= 1, "the relayed pair to bind a channel");
                exchange(peers.first, peers.second);
                exchange(peers.second, peers.first);
                assertTrue(peers.first.maxDatagramSize() < 1500);
            }
            await(() -> server.deallocations() >= 1, "the allocation to be deleted on close");
        }
    }

    @Test
    @DisplayName("retries a refused TURN channel binding of the selected relayed pair until it succeeds")
    void channelBindRetry() throws Exception {
        try (var server = TestTurnServer.start()) {
            server.failChannelBinds(2);
            var stack = NetworkStack.system(Thread.ofVirtual().name("relay-", 0).factory(), TestCertificates.clientContext());
            var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)), Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD));
            var relayed = loopbackBuilder().networkStack(stack).iceServers(List.of(turn)).transportPolicy(IceTransportPolicy.RELAY)
                    .role(IceRole.CONTROLLING);
            try (var peers = new IceTestPeers(relayed, loopbackBuilder().role(IceRole.CONTROLLED), candidate -> true, candidate -> true)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                await(() -> server.channelBinds() >= 1, "the third ChannelBind, after two refusals, to bind the channel");
                assertEquals(0, server.channelBindsToFail());
                await(() -> peers.first.statistics().pairs().stream()
                        .mapToLong(IceCandidatePairStatistics::channelBindFailures).sum() == 2, "the failures to be counted");
                exchange(peers.first, peers.second);
                exchange(peers.second, peers.first);
            }
        }
    }

    @Test
    @DisplayName("hides host candidates behind mDNS names, resolves them, and sends srflx with raddr 0.0.0.0 rport 9")
    void mdnsCandidates() throws Exception {
        try (var server = TestTurnServer.start()) {
            var link = new MemoryMdnsLink();
            var stun = IceServer.of(server.stunUri().toString());
            var hidden = loopbackBuilder().hostCandidatePolicy(HostCandidatePolicy.MDNS).mdnsFactory(IceTestPeers.memoryMdns(link, "10.0.0.1"))
                    .iceServers(List.of(stun)).tcpCandidates(false).role(IceRole.CONTROLLING);
            var other = loopbackBuilder().mdnsFactory(IceTestPeers.memoryMdns(link, "10.0.0.2")).tcpCandidates(false).role(IceRole.CONTROLLED);
            try (var peers = new IceTestPeers(hidden, other, candidate -> candidate.type() == IceCandidateType.HOST, candidate -> true)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                // the pair can connect before the STUN server answers
                await(() -> peers.firstEvents.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering");
                var gathered = peers.firstEvents.stream()
                        .flatMap(event -> event instanceof IceEvent.CandidateGathered(var candidate, var source) ? java.util.stream.Stream.of(candidate) : java.util.stream.Stream.empty())
                        .toList();
                assertTrue(gathered.stream().filter(candidate -> candidate.type() == IceCandidateType.HOST).allMatch(IceCandidate::isMdns));
                var reflexive = gathered.stream().filter(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE).findFirst().orElseThrow();
                assertEquals(Optional.of(new InetSocketAddress(InetAddress.ofLiteral("0.0.0.0"), 9)), reflexive.relatedAddress());
                await(() -> peers.second.remoteCandidates().stream().anyMatch(IceCandidate::isMdns), "the .local name to resolve");
                exchange(peers.first, peers.second);
            }
        }
    }

    @Test
    @DisplayName("holds pooled candidates back until gather() and then reports them")
    void candidatePool() throws Exception {
        var events = new java.util.concurrent.CopyOnWriteArrayList<IceEvent>();
        try (var agent = loopbackBuilder().candidatePoolSize(1).eventListener(events::add).build()) {
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "the pool to fill");
            Thread.sleep(100);
            assertTrue(events.stream().noneMatch(event -> event instanceof IceEvent.CandidateGathered));
            assertTrue(agent.localCandidates().isEmpty());
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "the pooled events");
            assertTrue(events.stream().anyMatch(event -> event instanceof IceEvent.CandidateGathered));
            assertFalse(agent.localCandidates().isEmpty());
        }
    }

    @Test
    @DisplayName("keeps media flowing during an ICE restart and selects a pair of the new generation")
    void restart() throws Exception {
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING).tcpCandidates(false),
                loopbackBuilder().role(IceRole.CONTROLLED).tcpCandidates(false), candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            var changesBefore = peers.first.statistics().selectedCandidatePairChanges();
            var firstNew = IceParameters.generate();
            var secondNew = IceParameters.generate();
            peers.first.restart(firstNew);
            exchange(peers.first, peers.second);
            peers.second.restart(secondNew);
            peers.first.setRemoteParameters(secondNew);
            peers.second.setRemoteParameters(firstNew);
            // Signalling delivers the new descriptions before the candidates of the new generation.
            peers.first.localCandidates().forEach(peers.second::addRemoteCandidate);
            peers.second.localCandidates().forEach(peers.first::addRemoteCandidate);
            peers.first.endOfRemoteCandidates();
            peers.second.endOfRemoteCandidates();
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
            await(() -> peers.first.statistics().selectedCandidatePairChanges() > changesBefore, "a pair of the new generation");
            assertEquals(firstNew.usernameFragment(), peers.first.localParameters().usernameFragment());
            assertTrue(peers.first.localCandidates().stream().allMatch(candidate ->
                    candidate.usernameFragment().equals(Optional.of(firstNew.usernameFragment()))));
            exchange(peers.first, peers.second);
            assertThrows(IllegalArgumentException.class, () -> peers.first.restart(firstNew));
        }
    }

    @ParameterizedTest(name = "late listener: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("reports completed after an ICE restart only once a pair of the new generation is selected")
    void restartCompletesOnNewGeneration(boolean lateListener) throws Exception {
        // The listener runs on the dispatch thread after state() already reads the new state; holding the completed
        // event back makes that window wide enough for the slice to be taken inside it every time.
        var completed = new IceEvent.StateChanged(IceTransportState.COMPLETED);
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING).tcpCandidates(false),
                loopbackBuilder().role(IceRole.CONTROLLED).tcpCandidates(false), candidate -> true, candidate -> true,
                event -> {
                    if (lateListener && event.equals(completed)) {
                        LockSupport.parkNanos(Duration.ofMillis(300).toNanos());
                    }
                })) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            // The slice of the restart starts after the completed event the listener received, not after the state
            // the agent reports: the event of the old generation may still be queued for dispatch.
            await(() -> peers.firstEvents.contains(completed) && peers.secondEvents.contains(completed),
                    "both agents to report completed");
            var firstFrom = peers.firstEvents.size();
            var secondFrom = peers.secondEvents.size();
            var firstNew = IceParameters.generate();
            var secondNew = IceParameters.generate();
            peers.first.restart(firstNew);
            peers.second.restart(secondNew);
            peers.second.setRemoteParameters(firstNew);
            peers.first.setRemoteParameters(secondNew);
            await(() -> peers.first.gatheringState() == IceGatheringState.COMPLETE
                    && peers.second.gatheringState() == IceGatheringState.COMPLETE, "both agents to gather again");
            // The end of candidates arrives before the candidates, as with a description that carries none: the
            // checklist of the new generation is then empty while the retained pair still carries the data.
            peers.first.endOfRemoteCandidates();
            peers.second.endOfRemoteCandidates();
            peers.first.localCandidates().forEach(peers.second::addRemoteCandidate);
            peers.second.localCandidates().forEach(peers.first::addRemoteCandidate);
            await(() -> completedOnGeneration(since(peers.firstEvents, firstFrom), secondNew)
                    && completedOnGeneration(since(peers.secondEvents, secondFrom), firstNew),
                    () -> "both agents to complete on the new generation: "
                    + since(peers.firstEvents, firstFrom) + " / "
                    + since(peers.secondEvents, secondFrom));
            assertCompletesOnGeneration(since(peers.firstEvents, firstFrom), secondNew);
            assertCompletesOnGeneration(since(peers.secondEvents, secondFrom), firstNew);
        }
    }

    /// {@return a snapshot of the events recorded from index `from` on}
    ///
    /// A `subList` view of the live list fails with a `ConcurrentModificationException` once the agent records
    /// another event, so the slice is taken from a copy.
    private static List<IceEvent> since(List<IceEvent> events, int from) {
        var snapshot = List.copyOf(events);
        return snapshot.subList(from, snapshot.size());
    }

    /// {@return whether `events` report [IceTransportState#COMPLETED] after a pair whose remote candidate belongs to the
    /// generation of `remote` is selected}
    private static boolean completedOnGeneration(List<IceEvent> events, IceParameters remote) {
        var events0 = List.copyOf(events);
        var selected = selectedOnGeneration(events0, remote);
        return selected >= 0 && events0.lastIndexOf(new IceEvent.StateChanged(IceTransportState.COMPLETED)) > selected;
    }

    /// {@return the index of the first event of `events` that selects a pair whose remote candidate belongs to the
    /// generation of `remote`, or `-1` when none does}
    private static int selectedOnGeneration(List<IceEvent> events, IceParameters remote) {
        for (var i = 0; i < events.size(); i++) {
            if (events.get(i) instanceof IceEvent.SelectedPairChanged(var pair)
                    && pair.remote().usernameFragment().equals(Optional.of(remote.usernameFragment()))) {
                return i;
            }
        }
        return -1;
    }

    /// Asserts that `events`, raised from the start of a restart, reach [IceTransportState#COMPLETED] once, after a
    /// pair whose remote candidate belongs to the generation of `remote` is selected.
    private static void assertCompletesOnGeneration(List<IceEvent> events, IceParameters remote) {
        var events0 = List.copyOf(events);
        var selected = selectedOnGeneration(events0, remote);
        assertTrue(selected >= 0, "no pair of the new generation was selected: " + events0);
        var completed = events0.stream()
                .filter(event -> event.equals(new IceEvent.StateChanged(IceTransportState.COMPLETED)))
                .count();
        assertEquals(1, completed, "completed must be reported once: " + events0);
        assertTrue(events0.indexOf(new IceEvent.StateChanged(IceTransportState.COMPLETED)) > selected,
                "completed before a pair of the new generation was selected: " + events0);
    }

    @Test
    @DisplayName("fails when every pair fails after the end of candidates, and refuses to send")
    void failure() throws Exception {
        var timers = new IceTimers(Duration.ofMillis(20), new com.github.auties00.parley.stun.StunRetransmission(Duration.ofMillis(50), 3, 2, false),
                Duration.ofSeconds(1), Duration.ofMillis(100), Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofSeconds(30),
                Duration.ofSeconds(1), Duration.ofSeconds(1));
        try (var agent = loopbackBuilder().timers(timers).tcpCandidates(false).build()) {
            assertThrows(IceException.class, () -> agent.send(ByteBuffer.wrap(new byte[1])));
            agent.gather();
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 127.0.0.1 9999 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706431 dead.example 9 typ host"));
            agent.endOfRemoteCandidates();
            assertThrows(IceException.class, () -> agent.awaitConnected(TIMEOUT));
            assertEquals(IceTransportState.FAILED, agent.state());
            assertEquals(1, agent.remoteCandidates().size());
        }
    }

    @Test
    @DisplayName("ignores candidates of another generation or component and times out without a peer")
    void ignoredCandidates() throws Exception {
        try (var agent = loopbackBuilder().tcpCandidates(false).build()) {
            var remote = IceParameters.generate();
            agent.setRemoteParameters(remote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 1 127.0.0.1 9 typ host ufrag other"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 2 udp 1 127.0.0.1 9 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 tcp 1 127.0.0.1 9 typ host tcptype so"));
            assertTrue(agent.remoteCandidates().isEmpty());
            assertFalse(agent.awaitConnected(Duration.ofMillis(200)));
            agent.close();
            assertEquals(IceTransportState.CLOSED, agent.state());
            assertThrows(IllegalStateException.class, agent::gather);
            assertThrows(IceException.class, () -> agent.awaitConnected(Duration.ofMillis(10)));
        }
    }

    @Test
    @DisplayName("learns a peer-reflexive remote candidate from a check that arrives before signalling")
    void peerReflexive() throws Exception {
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING).tcpCandidates(false),
                loopbackBuilder().role(IceRole.CONTROLLED).tcpCandidates(false), candidate -> true, candidate -> false)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            assertTrue(peers.first.remoteCandidates().stream().anyMatch(candidate -> candidate.type() == IceCandidateType.PEER_REFLEXIVE));
            exchange(peers.first, peers.second);
            assertNotEquals(Optional.empty(), peers.first.selectedPair());
        }
    }

    @Test
    @DisplayName("reports a STUN server it cannot reach as a candidate error")
    void candidateError() throws Exception {
        var timers = new IceTimers(Duration.ofMillis(50), com.github.auties00.parley.stun.StunRetransmission.UDP, Duration.ofSeconds(1),
                Duration.ofMillis(500), Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofSeconds(30), Duration.ofMillis(600),
                Duration.ofSeconds(1));
        var events = new java.util.concurrent.CopyOnWriteArrayList<IceEvent>();
        try (var silent = java.nio.channels.DatagramChannel.open().bind(new InetSocketAddress(IceTestPeers.loopback(), 0))) {
            var url = URI.create("stun:127.0.0.1:" + ((InetSocketAddress) silent.getLocalAddress()).getPort());
            try (var agent = loopbackBuilder().timers(timers).tcpCandidates(false).eventListener(events::add)
                    .iceServers(List.of(new IceServer(List.of(url), Optional.empty(), Optional.empty()))).build()) {
                agent.gather();
                await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "gathering to end");
                await(() -> events.stream().anyMatch(event -> event instanceof IceEvent.CandidateError error
                        && error.server().equals(url) && error.errorCode() == IceEvent.CandidateError.UNREACHABLE
                        && error.localAddress().isPresent()), "the candidate error with its local address");
                assertTrue(events.contains(new IceEvent.CandidateError(url,
                        events.stream().filter(IceEvent.CandidateError.class::isInstance).map(IceEvent.CandidateError.class::cast)
                                .findFirst().orElseThrow().localAddress(), IceEvent.CandidateError.UNREACHABLE,
                        events.stream().filter(IceEvent.CandidateError.class::isInstance).map(IceEvent.CandidateError.class::cast)
                                .map(IceEvent.CandidateError::reason).findFirst().orElse(""))));
            }
        }
    }
}
