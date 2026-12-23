package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunRetransmission;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the topology hooks of an [IceAgent] against pools of [ScriptedIcePeer] servers on the loopback interface,
/// each with credentials of its own, under simulated time: per-candidate credentials, the [PairSelectionPolicy],
/// [IceAgent#renominate(IceCandidatePair)] and [IceAgent#measure(List, Duration)]. Round-trip times are injected by
/// holding a server's answers while simulated time advances and releasing them while it stands still, so each
/// measured time is exact.
@DisplayName("ICE topology: per-candidate credentials, selection policy, renomination and probes")
@Timeout(120)
class IceTopologyTest {
    /// A pool of servers, each a scripted peer with one socket and credentials of its own.
    private static final class Pool implements AutoCloseable {
        private final List<ScriptedIcePeer> servers = new ArrayList<>();
        private final List<IceCredentials> credentials = new ArrayList<>();

        Pool(int size) throws Exception {
            for (var index = 0; index < size; index++) {
                // padded base64 username fragments and raw keys, as a token-issuing server hands out
                var key = ("server-key-" + index).getBytes(StandardCharsets.UTF_8);
                var credential = IceCredentials.lenient("c2Vydm" + index + "==", key);
                credentials.add(credential);
                servers.add(new ScriptedIcePeer(1, credential));
            }
        }

        ScriptedIcePeer server(int index) {
            return servers.get(index);
        }

        IceCredentials credentials(int index) {
            return credentials.get(index);
        }

        /// {@return the candidate of server `index`, whose priority falls with the index; each server has a foundation
        /// of its own, so no server's check waits for another's}
        IceCandidate candidate(int index) {
            return new IceCandidate("s" + index, 1, IceProtocol.UDP, IceCandidate.computePriority(126,
                    65535 - index * 1000, 1), "127.0.0.1", servers.get(index).address(0).getPort(), IceCandidateType.HOST,
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        }

        /// Adds every server to `agent` with its own credentials.
        void addTo(IceAgent agent) {
            for (var index = 0; index < servers.size(); index++) {
                agent.addRemoteCandidate(candidate(index), credentials(index));
            }
        }

        @Override
        public void close() {
            servers.forEach(ScriptedIcePeer::close);
        }
    }

    /// {@return timers whose UDP checks give up after about half a second, so a pair that is never answered fails
    /// quickly in simulated time}
    private static IceTimers shortTimers() {
        var defaults = IceTimers.DEFAULT;
        return new IceTimers(defaults.pacing(), new StunRetransmission(Duration.ofMillis(100), 3, 2, false),
                defaults.reliableCheckTimeout(), defaults.nominationDelay(), defaults.consentInterval(),
                defaults.disconnectedAfter(), defaults.consentExpiry(), defaults.gatherTimeout(),
                defaults.resolveTimeout());
    }

    /// {@return a controlling agent on the IPv4 loopback interface driven by `time`}
    private static IceAgent.Builder agent(ManualTime time) {
        return IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).clock(time)
                .scheduler(time.scheduler());
    }

    /// Starts gathering and waits for it.
    private static void gather(IceAgent agent) throws InterruptedException {
        agent.gather();
        assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
    }

    /// {@return the statistics of the pair to `server`'s socket, or an empty optional}
    private static Optional<IceCandidatePairStatistics> pairTo(IceAgent agent, ScriptedIcePeer server) {
        var port = server.address(0).getPort();
        return agent.statistics().pairs().stream().filter(pair -> pair.pair().remote().port() == port).findFirst();
    }

    /// {@return whether the selected pair goes to `server`}
    private static boolean selects(IceAgent agent, ScriptedIcePeer server) {
        return agent.selectedPair().map(pair -> pair.remote().port() == server.address(0).getPort()).orElse(false);
    }

    /// {@return whether the pair to `server` is valid}
    private static boolean valid(IceAgent agent, ScriptedIcePeer server) {
        return pairTo(agent, server).map(pair -> pair.state() == IceCandidatePairState.SUCCEEDED).orElse(false);
    }

    /// Advances simulated time in small steps until `condition` holds, failing after `limit` of simulated time.
    private static void advanceUntil(ManualTime time, Duration limit, BooleanSupplier condition, String what)
            throws InterruptedException {
        var step = Duration.ofMillis(10);
        for (var elapsed = 0L; elapsed <= limit.toMillis(); elapsed += step.toMillis()) {
            if (condition.getAsBoolean()) {
                return;
            }
            time.advanceSlowly(step, step);
        }
        if (!condition.getAsBoolean()) {
            throw new AssertionError("timed out waiting for " + what);
        }
    }

    /// Waits in real time, simulated time standing still, until `condition` holds: for a datagram in flight.
    private static void settle(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(2);
        }
    }

    /// {@return the username of each request `server` received}
    private static List<String> usernames(ScriptedIcePeer server) {
        return server.received.stream().filter(entry -> entry.message().messageClass() == StunClass.REQUEST)
                .map(entry -> entry.message().attribute(StunAttribute.Username.class).orElseThrow().value())
                .toList();
    }

    @Nested
    @DisplayName("per-candidate credentials")
    class Credentials {
        @Test
        @DisplayName("checks each server of a two-server pool with its own username fragment and key, without peer parameters")
        void twoServerPool() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(2); var agent = agent(time).build()) {
                gather(agent);
                pool.addTo(agent);
                advanceUntil(time, Duration.ofSeconds(10), () -> valid(agent, pool.server(0)) && valid(agent, pool.server(1)),
                        "both servers to answer");
                assertTrue(agent.remoteParameters().isEmpty());
                assertTrue(agent.remoteCredentials().isEmpty());
                for (var index = 0; index < 2; index++) {
                    var own = pool.credentials(index);
                    var other = pool.credentials(1 - index).integrityKey();
                    for (var username : usernames(pool.server(index))) {
                        assertTrue(username.startsWith(own.usernameFragment() + ":"), username);
                    }
                    for (var entry : pool.server(index).received) {
                        if (entry.message().messageClass() == StunClass.REQUEST) {
                            assertTrue(entry.message().verifyIntegrity(own.integrityKey()));
                            assertFalse(entry.message().verifyIntegrity(other));
                        }
                    }
                }
                advanceUntil(time, Duration.ofSeconds(5), agent.selectedPair()::isPresent, "a selected pair");
                assertTrue(selects(agent, pool.server(0)), "the server of highest priority is selected");
            }
        }

        @Test
        @DisplayName("fails the pair of a server whose credentials the agent got wrong, and connects to the other")
        void wrongCredentials() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(2); var agent = agent(time).timers(shortTimers()).build()) {
                gather(agent);
                // server 0 is given server 1's credentials, so it verifies none of its checks
                agent.addRemoteCandidate(pool.candidate(0), pool.credentials(1));
                agent.addRemoteCandidate(pool.candidate(1), pool.credentials(1));
                advanceUntil(time, Duration.ofSeconds(5), () -> pairTo(agent, pool.server(0))
                        .map(pair -> pair.state() == IceCandidatePairState.FAILED).orElse(false), "the misconfigured pair to fail");
                assertTrue(selects(agent, pool.server(1)));
                assertEquals(IceTransportState.CONNECTED, agent.state());
            }
        }

        @Test
        @DisplayName("takes rotated credentials from the next check on")
        void rotation() throws Exception {
            var time = new ManualTime();
            var stale = IceCredentials.lenient("c3RhbGU=", "stale-key".getBytes(StandardCharsets.UTF_8));
            try (var pool = new Pool(2); var agent = agent(time).timers(shortTimers()).build()) {
                gather(agent);
                agent.addRemoteCandidate(pool.candidate(0), stale);
                agent.addRemoteCandidate(pool.candidate(1), pool.credentials(1));
                // the stale token's checks fail, so the rotation must revive the pair, while the other server keeps
                // the agent connected
                advanceUntil(time, Duration.ofSeconds(5), () -> pairTo(agent, pool.server(0))
                        .map(pair -> pair.state() == IceCandidatePairState.FAILED).orElse(false)
                        && selects(agent, pool.server(1)), "the stale token to fail");
                agent.addRemoteCandidate(pool.candidate(0), pool.credentials(0));
                advanceUntil(time, Duration.ofSeconds(5), () -> valid(agent, pool.server(0)), "the rotated token to work");
                var names = usernames(pool.server(0));
                assertTrue(names.getFirst().startsWith("c3RhbGU=:"));
                assertTrue(names.getLast().startsWith(pool.credentials(0).usernameFragment() + ":"));
                assertEquals(2, agent.remoteCandidates().size());
            }
        }

        @Test
        @DisplayName("gives a peer-reflexive candidate the credentials its check names")
        void peerReflexiveInherits() throws Exception {
            var time = new ManualTime();
            var credentials = IceCredentials.lenient("cG9vbA", "pool-key".getBytes(StandardCharsets.UTF_8));
            try (var server = new ScriptedIcePeer(2, credentials); var agent = agent(time).build()) {
                gather(agent);
                agent.addRemoteCandidate(server.hostCandidate(0, 65535), credentials);
                server.agentParameters(agent.localParameters());
                var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
                // the server's check arrives from its second socket, an address the agent was never told about
                server.sendRequest(1, target, IceCandidate.computePriority(110, 65535, 1), List.of());
                advanceUntil(time, Duration.ofSeconds(10), () -> server.requests(1) >= 1 && agent.statistics().pairs()
                        .stream().anyMatch(pair -> pair.pair().remote().port() == server.address(1).getPort()
                                && pair.state() == IceCandidatePairState.SUCCEEDED), "the triggered check to the new address");
                var remote = agent.remoteCandidates().stream()
                        .filter(candidate -> candidate.port() == server.address(1).getPort()).findFirst().orElseThrow();
                assertEquals(IceCandidateType.PEER_REFLEXIVE, remote.type());
                assertEquals(Optional.of("cG9vbA"), remote.usernameFragment());
                for (var entry : server.received) {
                    if (entry.socket() == 1 && entry.message().messageClass() == StunClass.REQUEST) {
                        assertTrue(entry.message().verifyIntegrity(credentials.integrityKey()));
                    }
                }
            }
        }

        @Test
        @DisplayName("refuses a candidate whose ufrag names other credentials, and null arguments")
        void mismatch() throws Exception {
            try (var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).build()) {
                var credentials = IceCredentials.lenient("abc", new byte[]{1});
                var candidate = new IceCandidate("1", 1, IceProtocol.UDP, 1, "192.0.2.1", 4000, IceCandidateType.HOST,
                        Optional.empty(), Optional.empty(), Optional.of("other"), Optional.empty());
                assertThrows(IllegalArgumentException.class, () -> agent.addRemoteCandidate(candidate, credentials));
                assertThrows(NullPointerException.class, () -> agent.addRemoteCandidate(candidate, null));
                assertTrue(agent.remoteCandidates().isEmpty());
                agent.addRemoteCandidate(new IceCandidate("1", 1, IceProtocol.UDP, 1, "192.0.2.1", 4000,
                        IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.of("abc"), Optional.empty()),
                        credentials);
                assertEquals(1, agent.remoteCandidates().size());
            }
        }
    }

    /// Prefers the valid pair with the lowest round-trip time, moving only for a gain of 10 ms or more, and lets a
    /// pair be nominated only once it has a round-trip time.
    private static final class LowestRoundTripTime implements CustomPairSelectionPolicy {
        private final AtomicInteger preferredCalls = new AtomicInteger();

        @Override
        public boolean mayNominate(IceCandidatePair pair, IceCandidatePairStatistics statistics) {
            return statistics.currentRoundTripTime().isPresent();
        }

        @Override
        public Optional<IceCandidatePair> preferred(List<IceCandidatePairStatistics> validPairs) {
            preferredCalls.incrementAndGet();
            IceCandidatePairStatistics best = null;
            IceCandidatePairStatistics current = null;
            for (var pair : validPairs) {
                if (pair.selected()) {
                    current = pair;
                }
                if (pair.currentRoundTripTime().isPresent() && (best == null
                        || pair.currentRoundTripTime().get().compareTo(best.currentRoundTripTime().get()) < 0)) {
                    best = pair;
                }
            }
            if (best == null || current != null && current.currentRoundTripTime().isPresent()
                    && current.currentRoundTripTime().get().minus(best.currentRoundTripTime().get()).toMillis() < 10) {
                return Optional.empty();
            }
            return Optional.of(best.pair());
        }
    }

    @Nested
    @DisplayName("selection policy")
    class Policy {
        @Test
        @DisplayName("nominates the lowest-round-trip server over one of higher priority, then moves when it slows down")
        void lowestRoundTripTime() throws Exception {
            var time = new ManualTime();
            var policy = new LowestRoundTripTime();
            var selections = new CopyOnWriteArrayList<IceCandidatePair>();
            try (var pool = new Pool(2); var agent = agent(time).pairSelectionPolicy(policy).eventListener(event -> {
                if (event instanceof IceEvent.SelectedPairChanged(var pair)) {
                    selections.add(pair);
                }
            }).build()) {
                gather(agent);
                var near = pool.server(1);
                var far = pool.server(0);
                far.hold(0);
                near.hold(0);
                pool.addTo(agent);
                advanceUntil(time, Duration.ofSeconds(1), () -> far.heldRequests(0) >= 1 && near.heldRequests(0) >= 1,
                        "a check on each server");
                // the lower-priority server answers at once and is nominated while the other still says nothing
                near.release(0);
                settle(() -> valid(agent, near), "the near server to answer");
                advanceUntil(time, Duration.ofSeconds(5), () -> selects(agent, near)
                        && pairTo(agent, near).orElseThrow().nominated(), "the near server to be nominated");
                // the other answers 300 ms of simulated time later, and the policy keeps the near one
                time.advanceSlowly(Duration.ofMillis(300), Duration.ofMillis(10));
                far.release(0);
                settle(() -> valid(agent, far), "the far server to answer");
                time.advanceSlowly(Duration.ofMillis(200), Duration.ofMillis(10));
                assertTrue(selects(agent, near));
                assertEquals(0, far.nominations(0), "the far server is never nominated");
                assertTrue(near.nominations(0) >= 1);
                assertTrue(policy.preferredCalls.get() > 0);

                // the near server slows down: its next consent check is answered 300 ms late
                near.hold(0);
                var heldBefore = near.requests(0);
                advanceUntil(time, Duration.ofSeconds(8), () -> near.requests(0) > heldBefore, "a consent check on the near server");
                time.advanceSlowly(Duration.ofMillis(300), Duration.ofMillis(10));
                near.release(0);
                advanceUntil(time, Duration.ofSeconds(5), () -> selects(agent, far), "the move to the far server");
                assertTrue(far.nominations(0) >= 1, "the far server got a nominating check");
                var farPair = pairTo(agent, far).orElseThrow();
                var nearPair = pairTo(agent, near).orElseThrow();
                assertTrue(farPair.nominated());
                assertFalse(nearPair.nominated(), "the pair left behind is no longer the nomination");
                assertEquals(IceCandidatePairState.SUCCEEDED, nearPair.state(), "the pair left behind stays valid");
                assertEquals(2, selections.size(), selections::toString);
                assertEquals(near.address(0).getPort(), selections.get(0).remote().port());
                assertEquals(far.address(0).getPort(), selections.get(1).remote().port());
            }
        }

        @Test
        @DisplayName("sends no USE-CANDIDATE while the policy refuses, and nominates once it allows")
        void refusal() throws Exception {
            var time = new ManualTime();
            var allowed = new AtomicBoolean();
            var policy = new CustomPairSelectionPolicy() {
                @Override
                public boolean mayNominate(IceCandidatePair pair, IceCandidatePairStatistics statistics) {
                    return allowed.get();
                }

                @Override
                public Optional<IceCandidatePair> preferred(List<IceCandidatePairStatistics> validPairs) {
                    return Optional.empty();
                }
            };
            try (var pool = new Pool(1); var agent = agent(time).pairSelectionPolicy(policy).build()) {
                gather(agent);
                pool.addTo(agent);
                advanceUntil(time, Duration.ofSeconds(5), () -> valid(agent, pool.server(0)), "the server to answer");
                time.advanceSlowly(Duration.ofSeconds(2), Duration.ofMillis(50));
                assertEquals(0, pool.server(0).nominations(0));
                // the controlling agent already sends on the valid pair, unnominated
                assertTrue(agent.selectedPair().isPresent());
                allowed.set(true);
                advanceUntil(time, Duration.ofSeconds(5), () -> pairTo(agent, pool.server(0)).orElseThrow().nominated(),
                        "the nomination once allowed");
                assertTrue(pool.server(0).nominations(0) >= 1);
            }
        }

        @Test
        @DisplayName("falls back to the agent's own choice when the policy throws or names a pair it does not hold")
        void hostilePolicy() throws Exception {
            for (var throwing : new boolean[]{true, false}) {
                var time = new ManualTime();
                var foreign = new IceCandidatePair(
                        new IceCandidate("9", 1, IceProtocol.UDP, 1, "192.0.2.9", 9, IceCandidateType.HOST,
                                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty()),
                        new IceCandidate("8", 1, IceProtocol.UDP, 1, "192.0.2.8", 8, IceCandidateType.HOST,
                                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty()));
                var policy = new CustomPairSelectionPolicy() {
                    @Override
                    public boolean mayNominate(IceCandidatePair pair, IceCandidatePairStatistics statistics) {
                        if (throwing) {
                            throw new IllegalStateException("policy bug");
                        }
                        return true;
                    }

                    @Override
                    public Optional<IceCandidatePair> preferred(List<IceCandidatePairStatistics> validPairs) {
                        if (throwing) {
                            throw new IllegalStateException("policy bug");
                        }
                        return Optional.of(foreign);
                    }
                };
                try (var pool = new Pool(2); var agent = agent(time).pairSelectionPolicy(policy).build()) {
                    gather(agent);
                    pool.addTo(agent);
                    advanceUntil(time, Duration.ofSeconds(10), () -> agent.selectedPair().isPresent()
                            && agent.statistics().pairs().stream().anyMatch(pair -> pair.selected() && pair.nominated()),
                            "a nominated pair");
                    assertTrue(selects(agent, pool.server(0)), "the pair of highest priority, as without a policy");
                }
            }
        }
    }

    @Nested
    @DisplayName("renominate")
    class Renominate {
        @Test
        @DisplayName("moves the nomination make-before-break and leaves the old pair as a valid standby")
        void moves() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(2); var agent = agent(time).build()) {
                gather(agent);
                pool.addTo(agent);
                var first = pool.server(0);
                var second = pool.server(1);
                advanceUntil(time, Duration.ofSeconds(10), () -> selects(agent, first) && valid(agent, second),
                        "the first server selected and the second valid");
                second.hold(0);
                agent.renominate(pairTo(agent, second).orElseThrow().pair());
                advanceUntil(time, Duration.ofSeconds(1), () -> second.heldRequests(0) >= 1, "the nominating check");
                time.advanceSlowly(Duration.ofMillis(300), Duration.ofMillis(10));
                assertTrue(selects(agent, first), "the old pair carries the data until the new one is confirmed");
                second.release(0);
                advanceUntil(time, Duration.ofSeconds(2), () -> selects(agent, second), "the move");
                assertTrue(second.nominations(0) >= 1);
                assertFalse(pairTo(agent, first).orElseThrow().nominated());
                assertEquals(IceCandidatePairState.SUCCEEDED, pairTo(agent, first).orElseThrow().state());
                // renominating the nominated, selected pair does nothing
                var nominations = second.nominations(0);
                agent.renominate(pairTo(agent, second).orElseThrow().pair());
                time.advanceSlowly(Duration.ofMillis(200), Duration.ofMillis(50));
                assertEquals(nominations, second.nominations(0));
            }
        }

        @Test
        @DisplayName("keeps the selection when the nominating check fails")
        void failedMove() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(2); var agent = agent(time).timers(shortTimers()).build()) {
                gather(agent);
                pool.addTo(agent);
                var first = pool.server(0);
                var second = pool.server(1);
                advanceUntil(time, Duration.ofSeconds(10), () -> selects(agent, first) && valid(agent, second),
                        "the first server selected and the second valid");
                second.answerWhen((_, _) -> false);
                agent.renominate(pairTo(agent, second).orElseThrow().pair());
                time.advanceSlowly(Duration.ofSeconds(2), Duration.ofMillis(20));
                assertTrue(selects(agent, first));
                assertTrue(pairTo(agent, first).orElseThrow().nominated());
                assertTrue(second.nominations(0) >= 1, "the nominating check went out");
            }
        }

        @Test
        @DisplayName("ends with exactly one nominated, selected pair after renominations from several threads")
        void concurrent() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(2); var agent = agent(time).build()) {
                gather(agent);
                pool.addTo(agent);
                advanceUntil(time, Duration.ofSeconds(10), () -> agent.selectedPair().isPresent()
                        && valid(agent, pool.server(0)) && valid(agent, pool.server(1)), "both servers valid");
                var pairs = List.of(pairTo(agent, pool.server(0)).orElseThrow().pair(),
                        pairTo(agent, pool.server(1)).orElseThrow().pair());
                var stop = new AtomicBoolean();
                var failure = new AtomicReference<Throwable>();
                var threads = new ArrayList<Thread>();
                for (var index = 0; index < 4; index++) {
                    var target = pairs.get(index % 2);
                    threads.add(Thread.ofVirtual().start(() -> {
                        while (!stop.get()) {
                            try {
                                agent.renominate(target);
                            } catch (Throwable throwable) {
                                failure.compareAndSet(null, throwable);
                                return;
                            }
                        }
                    }));
                }
                time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(10));
                stop.set(true);
                for (var thread : threads) {
                    thread.join(Duration.ofSeconds(10));
                }
                assertTrue(failure.get() == null, () -> "a renomination failed: " + failure.get());
                time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(10));
                var nominated = agent.statistics().pairs().stream().filter(IceCandidatePairStatistics::nominated).toList();
                assertEquals(1, nominated.size(), nominated::toString);
                assertTrue(nominated.getFirst().selected());
            }
        }

        @Test
        @DisplayName("refuses a pair that is not valid, a controlled agent and a closed one")
        void refusals() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(2); var agent = agent(time).build()) {
                gather(agent);
                pool.server(1).answerWhen((_, _) -> false);
                pool.addTo(agent);
                advanceUntil(time, Duration.ofSeconds(10), () -> selects(agent, pool.server(0))
                        && pairTo(agent, pool.server(1)).isPresent(), "a selection");
                var unanswered = pairTo(agent, pool.server(1)).orElseThrow().pair();
                assertThrows(IllegalArgumentException.class, () -> agent.renominate(unanswered));
                assertThrows(IllegalArgumentException.class, () -> agent.renominate(new IceCandidatePair(
                        unanswered.remote(), unanswered.local())));
                agent.setRole(IceRole.CONTROLLED);
                var selected = agent.selectedPair().orElseThrow();
                assertThrows(IllegalStateException.class, () -> agent.renominate(selected));
                agent.close();
                assertThrows(IllegalStateException.class, () -> agent.renominate(selected));
            }
        }
    }

    @Nested
    @DisplayName("measure")
    class Measure {
        @Test
        @DisplayName("returns the injected round-trip time of each of three servers, nominating nothing")
        void threeServers() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(3); var agent = agent(time).build()) {
                gather(agent);
                pool.addTo(agent);
                advanceUntil(time, Duration.ofSeconds(10), () -> valid(agent, pool.server(0)) && valid(agent, pool.server(1))
                        && valid(agent, pool.server(2)) && agent.selectedPair().isPresent(), "every server valid");
                var nominationsBefore = new long[3];
                var statesBefore = new ArrayList<IceCandidatePairStatistics>();
                for (var index = 0; index < 3; index++) {
                    pool.server(index).hold(0);
                    nominationsBefore[index] = pool.server(index).nominations(0);
                    statesBefore.add(pairTo(agent, pool.server(index)).orElseThrow());
                }
                var selectedBefore = agent.selectedPair().orElseThrow();
                var result = new AtomicReference<Map<IceCandidate, Duration>>();
                var failure = new AtomicReference<Throwable>();
                var candidates = List.of(pool.candidate(0), pool.candidate(1), pool.candidate(2));
                var caller = Thread.ofVirtual().start(() -> {
                    try {
                        result.set(agent.measure(candidates, Duration.ofSeconds(1)));
                    } catch (Throwable throwable) {
                        failure.set(throwable);
                    }
                });
                settle(() -> pool.server(0).heldRequests(0) >= 1 && pool.server(1).heldRequests(0) >= 1
                        && pool.server(2).heldRequests(0) >= 1, "a probe on each server");
                var injected = new long[]{10, 30, 30};
                for (var index = 0; index < 3; index++) {
                    time.advance(Duration.ofMillis(injected[index]));
                    var server = pool.server(index);
                    var answered = pairTo(agent, server).orElseThrow().responsesReceived();
                    server.release(0);
                    settle(() -> pairTo(agent, server).orElseThrow().responsesReceived() > answered,
                            "the probe answer of server " + index);
                }
                caller.join(Duration.ofSeconds(10));
                assertFalse(caller.isAlive());
                if (failure.get() != null) {
                    throw new AssertionError(failure.get());
                }
                var rtts = result.get();
                assertEquals(List.copyOf(candidates), List.copyOf(rtts.keySet()), "in the order asked");
                assertEquals(Duration.ofMillis(10), rtts.get(pool.candidate(0)));
                assertEquals(Duration.ofMillis(40), rtts.get(pool.candidate(1)));
                assertEquals(Duration.ofMillis(70), rtts.get(pool.candidate(2)));
                assertThrows(UnsupportedOperationException.class, () -> rtts.put(pool.candidate(0), Duration.ZERO));
                for (var index = 0; index < 3; index++) {
                    var after = pairTo(agent, pool.server(index)).orElseThrow();
                    assertEquals(nominationsBefore[index], pool.server(index).nominations(0), "no probe nominates");
                    assertEquals(statesBefore.get(index).state(), after.state());
                    assertEquals(statesBefore.get(index).nominated(), after.nominated());
                }
                assertEquals(Duration.ofMillis(70), pairTo(agent, pool.server(2)).orElseThrow().currentRoundTripTime()
                        .orElseThrow(), "the probe's time is in the pair's statistics");
                assertEquals(selectedBefore, agent.selectedPair().orElseThrow());
            }
        }

        @Test
        @DisplayName("nominates nothing under aggressive nomination either, for a candidate added after the "
                + "checklist concluded")
        void aggressiveLateCandidate() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(2); var agent = agent(time).nomination(Nomination.AGGRESSIVE).build()) {
                gather(agent);
                // the server of lower priority alone first, so the checklist concludes on it
                agent.addRemoteCandidate(pool.candidate(1), pool.credentials(1));
                advanceUntil(time, Duration.ofSeconds(10), () -> selects(agent, pool.server(1))
                        && pairTo(agent, pool.server(1)).orElseThrow().nominated(), "the first server nominated");
                agent.addRemoteCandidate(pool.candidate(0), pool.credentials(0));
                var result = new AtomicReference<Map<IceCandidate, Duration>>();
                var caller = Thread.ofVirtual().start(() -> {
                    try {
                        result.set(agent.measure(List.of(pool.candidate(0)), Duration.ofSeconds(1)));
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                });
                advanceUntil(time, Duration.ofSeconds(2), () -> !caller.isAlive(), "the measurement");
                assertTrue(result.get().containsKey(pool.candidate(0)), "the late candidate was not measured");
                time.advanceSlowly(Duration.ofSeconds(5), Duration.ofMillis(20));
                assertEquals(0, pool.server(0).nominations(0), "a check of the measured pair nominated it");
                assertTrue(selects(agent, pool.server(1)), "measuring a candidate moved the selection");
                assertFalse(pairTo(agent, pool.server(0)).orElseThrow().nominated());
            }
        }

        @Test
        @DisplayName("leaves a candidate that never answers out once the timeout runs out on the agent's clock")
        void timeout() throws Exception {
            var time = new ManualTime();
            try (var pool = new Pool(2); var agent = agent(time).build()) {
                gather(agent);
                pool.addTo(agent);
                advanceUntil(time, Duration.ofSeconds(10), () -> valid(agent, pool.server(0)) && valid(agent, pool.server(1)),
                        "both servers valid");
                pool.server(1).answerWhen((_, _) -> false);
                var result = new AtomicReference<Map<IceCandidate, Duration>>();
                var caller = Thread.ofVirtual().start(() -> {
                    try {
                        result.set(agent.measure(List.of(pool.candidate(0), pool.candidate(1)), Duration.ofMillis(800)));
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                });
                settle(() -> pairTo(agent, pool.server(1)).orElseThrow().requestsSent() > 0 && caller.isAlive(),
                        "the measurement to start");
                Thread.sleep(50);
                assertTrue(caller.isAlive(), "the measurement waits on simulated time");
                time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(50));
                caller.join(Duration.ofSeconds(10));
                assertFalse(caller.isAlive());
                assertEquals(List.of(pool.candidate(0)), List.copyOf(result.get().keySet()));
            }
        }

        @Test
        @DisplayName("returns what it measured when the agent closes, and refuses bad arguments")
        void closeAndArguments() throws Exception {
            var time = new ManualTime();
            var pool = new Pool(1);
            var agent = agent(time).build();
            try (pool) {
                gather(agent);
                pool.addTo(agent);
                assertThrows(IllegalArgumentException.class, () -> agent.measure(List.of(pool.candidate(0)), Duration.ZERO));
                assertThrows(IllegalArgumentException.class, () -> agent.measure(List.of(new IceCandidate("7", 1,
                        IceProtocol.UDP, 1, "192.0.2.7", 7000, IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.empty())), Duration.ofSeconds(1)));
                assertTrue(agent.measure(List.of(), Duration.ofSeconds(1)).isEmpty());
                pool.server(0).answerWhen((_, _) -> false);
                var callers = new ArrayList<Thread>();
                var results = new CopyOnWriteArrayList<Map<IceCandidate, Duration>>();
                for (var index = 0; index < 4; index++) {
                    callers.add(Thread.ofVirtual().start(() -> {
                        try {
                            results.add(agent.measure(List.of(pool.candidate(0)), Duration.ofHours(1)));
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                    }));
                }
                Thread.sleep(100);
                agent.close();
                for (var caller : callers) {
                    caller.join(Duration.ofSeconds(10));
                    assertFalse(caller.isAlive(), "a close wakes every measurement");
                }
                assertEquals(4, results.size());
                results.forEach(map -> assertTrue(map.isEmpty()));
                assertThrows(IllegalStateException.class, () -> agent.measure(List.of(), Duration.ofSeconds(1)));
            } finally {
                agent.close();
            }
        }

        @Test
        @DisplayName("is refused by a lite agent")
        void lite() throws Exception {
            try (var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).lite(true).build()) {
                assertThrows(IllegalStateException.class, () -> agent.measure(List.of(), Duration.ofSeconds(1)));
            }
        }
    }

    @Nested
    @DisplayName("event listeners")
    class Listeners {
        @Test
        @DisplayName("delivers events to added listeners after the builder's, and stops after removal")
        void addAndRemove() throws Exception {
            var time = new ManualTime();
            var order = new CopyOnWriteArrayList<String>();
            try (var pool = new Pool(1); var agent = agent(time).eventListener(event -> {
                if (event instanceof IceEvent.StateChanged) {
                    order.add("builder");
                }
            }).build()) {
                java.util.function.Consumer<IceEvent> added = event -> {
                    if (event instanceof IceEvent.StateChanged) {
                        order.add("added");
                    }
                };
                agent.addEventListener(added);
                gather(agent);
                pool.addTo(agent);
                advanceUntil(time, Duration.ofSeconds(5), () -> order.size() >= 4, "two state changes");
                assertEquals(List.of("builder", "added", "builder", "added"), order.subList(0, 4));
                agent.removeEventListener(added);
                agent.removeEventListener(added);
                var seen = order.size();
                agent.close();
                Thread.sleep(100);
                assertTrue(order.subList(seen, order.size()).stream().allMatch("builder"::equals));
                assertThrows(IllegalStateException.class, () -> agent.addEventListener(added));
            }
        }
    }
}
