package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the staging of candidate pairs: [IceAgent.Builder#pairStartDelay(Predicate, Duration)] and
/// [IceAgent#setPairFilter(Predicate)], between two agents on the loopback interface with UDP and ICE-TCP under
/// simulated time. The controlling agent sends UDP through a stack that can drop it, which stands for a network that
/// blocks UDP; its TCP candidates are not signalled, so the only TCP path is the one it opens itself.
@DisplayName("ICE pair staging: start delays and the pair filter")
@Timeout(120)
class IceStagingTest {
    /// Pairs whose local candidate is TCP.
    private static final Predicate<IceCandidatePair> TCP = pair -> pair.local().protocol() == IceProtocol.TCP;

    /// Pairs whose local candidate is UDP.
    private static final Predicate<IceCandidatePair> UDP = pair -> pair.local().protocol() == IceProtocol.UDP;

    /// A system stack whose UDP datagrams are dropped on send while [#udpBlocked] is set.
    private static final class BlockableStack implements NetworkStack {
        private final NetworkStack delegate = NetworkStack.system(Thread.ofVirtual().name("staging-", 0).factory());
        private final AtomicBoolean udpBlocked = new AtomicBoolean();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = delegate.bindUdp(local);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return endpoint.localAddress();
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                    if (udpBlocked.get()) {
                        datagram.position(datagram.limit());
                        return;
                    }
                    endpoint.send(datagram, remote);
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    return endpoint.receive(destination);
                }

                @Override
                public void close() {
                    endpoint.close();
                }
            };
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout, InetSocketAddress local)
                throws IOException {
            return delegate.connectTcp(remote, timeout, local);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
            return delegate.listenTcp(local, shared);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return delegate.interfaceAddresses();
        }

        @Override
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }

    /// {@return two agents wired to each other, the first controlling through `stack`, the second controlled; the
    /// first one's TCP candidates are not signalled}
    private static IceTestPeers peers(ManualTime time, BlockableStack stack, IceAgent.Builder first) {
        return new IceTestPeers(first.role(IceRole.CONTROLLING).clock(time).scheduler(time.scheduler())
                .networkStack(stack),
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLED).clock(time).scheduler(time.scheduler()),
                candidate -> candidate.protocol() == IceProtocol.UDP, _ -> true);
    }

    /// Gathers on both agents and waits for it.
    private static void gather(IceTestPeers peers) throws InterruptedException {
        peers.gather();
        assertTrue(peers.first.awaitGatheringComplete(Duration.ofSeconds(10)));
        assertTrue(peers.second.awaitGatheringComplete(Duration.ofSeconds(10)));
    }

    /// {@return the checks the agent sent on the pairs `which` accepts}
    private static long requestsOn(IceAgent agent, Predicate<IceCandidatePair> which) {
        return agent.statistics().pairs().stream().filter(pair -> which.test(pair.pair()))
                .mapToLong(IceCandidatePairStatistics::requestsSent).sum();
    }

    /// {@return the pairs `which` accepts}
    private static long pairsOf(IceAgent agent, Predicate<IceCandidatePair> which) {
        return agent.statistics().pairs().stream().filter(pair -> which.test(pair.pair())).count();
    }

    /// {@return whether the agent's selected pair is one `which` accepts}
    private static boolean selects(IceAgent agent, Predicate<IceCandidatePair> which) {
        return agent.selectedPair().map(which::test).orElse(false);
    }

    /// Advances simulated time in steps that leave the readers and TCP connects time to run, until `condition` holds.
    private static void advanceUntil(ManualTime time, Duration limit, BooleanSupplier condition, String what)
            throws InterruptedException {
        var step = Duration.ofMillis(20);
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

    @Nested
    @DisplayName("start delays")
    class StartDelays {
        @Test
        @DisplayName("checks UDP first, TCP only after its delay, and returns to UDP once it recovers")
        void udpThenTcp() throws Exception {
            var time = new ManualTime();
            var stack = new BlockableStack();
            try (var peers = peers(time, stack, IceTestPeers.loopbackBuilder()
                    .pairStartDelay(TCP, Duration.ofSeconds(3)))) {
                var agent = peers.first;
                stack.udpBlocked.set(true);
                gather(peers);
                time.advanceSlowly(Duration.ofMillis(2_900), Duration.ofMillis(20));
                assertTrue(pairsOf(agent, TCP) > 0, "the agent has TCP pairs");
                assertEquals(0, requestsOn(agent, TCP), "no TCP check before the delay");
                assertTrue(requestsOn(agent, UDP) > 0, "UDP is checked from the start");
                assertTrue(agent.selectedPair().isEmpty());

                advanceUntil(time, Duration.ofSeconds(10), () -> selects(agent, TCP)
                        && peers.second.selectedPair().isPresent(), "the TCP fallback to connect");

                // the network lets UDP through again: the application asks for UDP alone and the agent moves back
                stack.udpBlocked.set(false);
                agent.setPairFilter(UDP);
                advanceUntil(time, Duration.ofSeconds(15), () -> selects(agent, UDP)
                        && peers.second.selectedPair().map(pair -> pair.local().protocol() == IceProtocol.UDP)
                        .orElse(false), "both agents back on UDP");
                assertTrue(agent.statistics().pairs().stream().filter(pair -> TCP.test(pair.pair()))
                        .noneMatch(IceCandidatePairStatistics::selected));
            }
        }

        @Test
        @DisplayName("waits for the longest delay that applies, and takes a delay predicate that throws as not applying")
        void longestAndHostile() throws Exception {
            var time = new ManualTime();
            var credentials = IceCredentials.lenient("c3RhZ2U", "stage-key".getBytes(StandardCharsets.UTF_8));
            try (var server = new ScriptedIcePeer(2, credentials);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).clock(time)
                         .scheduler(time.scheduler())
                         .pairStartDelay(pair -> pair.remote().port() == server.address(1).getPort(), Duration.ofSeconds(1))
                         .pairStartDelay(pair -> pair.remote().port() == server.address(1).getPort(), Duration.ofSeconds(2))
                         .pairStartDelay(pair -> {
                             throw new IllegalStateException("predicate bug");
                         }, Duration.ofSeconds(30))
                         .build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
                agent.addRemoteCandidate(new IceCandidate("a", 1, IceProtocol.UDP, IceCandidate.computePriority(126, 100, 1),
                        "127.0.0.1", server.address(0).getPort(), IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.empty()), credentials);
                agent.addRemoteCandidate(new IceCandidate("b", 1, IceProtocol.UDP, IceCandidate.computePriority(126, 200, 1),
                        "127.0.0.1", server.address(1).getPort(), IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.empty()), credentials);
                time.advanceSlowly(Duration.ofMillis(1_900), Duration.ofMillis(20));
                assertTrue(server.requests(0) > 0, "the undelayed pair is checked at once");
                assertEquals(0, server.requests(1), "the delayed pair waits for the longer of its two delays");
                advanceUntil(time, Duration.ofSeconds(2), () -> server.requests(1) > 0, "the delayed pair's check");
            }
        }

        @Test
        @DisplayName("refuses a negative delay")
        void arguments() {
            var builder = IceAgent.builder();
            assertThrows(IllegalArgumentException.class, () -> builder.pairStartDelay(TCP, Duration.ofMillis(-1)));
            assertThrows(NullPointerException.class, () -> builder.pairStartDelay(null, Duration.ZERO));
            assertThrows(NullPointerException.class, () -> builder.pairStartDelay(TCP, null));
            builder.pairStartDelay(TCP, Duration.ZERO);
        }
    }

    @Nested
    @DisplayName("pair filter")
    class Filter {
        @Test
        @DisplayName("moves between UDP alone, TCP alone and UDP again, never checking a disabled pair")
        void exclusiveFallback() throws Exception {
            var time = new ManualTime();
            var stack = new BlockableStack();
            try (var peers = peers(time, stack, IceTestPeers.loopbackBuilder())) {
                var agent = peers.first;
                agent.setPairFilter(UDP);
                stack.udpBlocked.set(true);
                gather(peers);
                time.advanceSlowly(Duration.ofSeconds(3), Duration.ofMillis(20));
                assertTrue(pairsOf(agent, TCP) > 0);
                assertEquals(0, requestsOn(agent, TCP), "TCP stays disabled");
                assertTrue(agent.selectedPair().isEmpty());
                assertEquals(IceTransportState.CHECKING, agent.state());

                agent.setPairFilter(TCP);
                advanceUntil(time, Duration.ofSeconds(10), () -> selects(agent, TCP), "the TCP window to connect");
                // the peer keeps checking UDP, which would trigger checks on an enabled pair
                var udpRequests = requestsOn(agent, UDP);
                time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(20));
                assertEquals(udpRequests, requestsOn(agent, UDP), "no check on a disabled UDP pair");

                stack.udpBlocked.set(false);
                agent.setPairFilter(UDP);
                advanceUntil(time, Duration.ofSeconds(15), () -> selects(agent, UDP), "the move back to UDP");
                assertFalse(selects(agent, TCP));
            }
        }

        @Test
        @DisplayName("gives up a selected pair it disables and takes it back when enabled, without failing meanwhile")
        void disableSelected() throws Exception {
            var time = new ManualTime();
            var credentials = IceCredentials.lenient("ZmlsdGVy", "filter-key".getBytes(StandardCharsets.UTF_8));
            try (var server = new ScriptedIcePeer(1, credentials);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).clock(time)
                         .scheduler(time.scheduler()).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
                agent.addRemoteCandidate(server.hostCandidate(0, 65535), credentials);
                advanceUntil(time, Duration.ofSeconds(5), () -> agent.selectedPair().isPresent()
                        && agent.statistics().pairs().getFirst().nominated(), "a nominated pair");
                agent.setPairFilter(_ -> false);
                assertTrue(agent.selectedPair().isEmpty());
                var requests = server.requests(0);
                time.advanceSlowly(Duration.ofSeconds(45), Duration.ofMillis(100));
                assertEquals(requests, server.requests(0), "no check, consent check or nomination on a disabled pair");
                assertTrue(agent.state() != IceTransportState.FAILED, "a disabled pair keeps the agent from failing");
                agent.setPairFilter(_ -> true);
                advanceUntil(time, Duration.ofSeconds(5), () -> agent.selectedPair().isPresent()
                        && agent.statistics().pairs().getFirst().nominated(), "the pair back");
                assertEquals(IceTransportState.CONNECTED, agent.state());
            }
        }

        @Test
        @DisplayName("carries data on a pair it enables again only after a fresh check, never on its old consent")
        void reenabledPairChecksFirst() throws Exception {
            var time = new ManualTime();
            var credentials = IceCredentials.lenient("cmVlbmFibGU", "reenable-key".getBytes(StandardCharsets.UTF_8));
            try (var server = new ScriptedIcePeer(2, credentials);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).clock(time)
                         .scheduler(time.scheduler()).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
                agent.addRemoteCandidate(server.hostCandidate(0, 65535), credentials);
                agent.addRemoteCandidate(server.hostCandidate(1, 1000), credentials);
                var first = server.address(0).getPort();
                var second = server.address(1).getPort();
                Predicate<IceCandidatePair> onFirst = pair -> pair.remote().port() == first;
                Predicate<IceCandidatePair> onSecond = pair -> pair.remote().port() == second;
                advanceUntil(time, Duration.ofSeconds(10), () -> selects(agent, onFirst)
                        && agent.statistics().pairs().stream().filter(pair -> onSecond.test(pair.pair()))
                        .allMatch(pair -> pair.state() == IceCandidatePairState.SUCCEEDED), "both pool servers valid");
                agent.setPairFilter(onFirst::test);
                time.advanceSlowly(Duration.ofSeconds(2), Duration.ofMillis(20));
                assertTrue(selects(agent, onFirst));

                // the second server stops answering, then the filter swaps the servers well within the consent expiry
                server.answerWhen((socket, _) -> socket != 1);
                var requests = server.requests(1);
                agent.setPairFilter(onSecond::test);
                assertTrue(agent.selectedPair().isEmpty(), "the pair enabled again carried data on its old consent");
                time.advanceSlowly(Duration.ofSeconds(2), Duration.ofMillis(20));
                assertTrue(server.requests(1) > requests, "the pair enabled again was not checked");
                assertTrue(agent.selectedPair().isEmpty(), "a pair whose check is unanswered was selected");

                server.answerWhen((_, _) -> true);
                advanceUntil(time, Duration.ofSeconds(15), () -> selects(agent, onSecond),
                        "the second server selected");
            }
        }

        @Test
        @DisplayName("takes a filter that throws as enabling, and survives filters changed from many threads")
        void hostileAndConcurrent() throws Exception {
            var time = new ManualTime();
            var credentials = IceCredentials.lenient("Y29uYw", "concurrent-key".getBytes(StandardCharsets.UTF_8));
            try (var server = new ScriptedIcePeer(3, credentials);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).clock(time)
                         .scheduler(time.scheduler()).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
                agent.setPairFilter(_ -> {
                    throw new IllegalStateException("filter bug");
                });
                for (var index = 0; index < 3; index++) {
                    agent.addRemoteCandidate(new IceCandidate("f" + index, 1, IceProtocol.UDP,
                            IceCandidate.computePriority(126, 1000 + index, 1), "127.0.0.1",
                            server.address(index).getPort(), IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                            Optional.empty(), Optional.empty()), credentials);
                }
                var failure = new AtomicReference<Throwable>();
                var stop = new AtomicBoolean();
                var togglers = new ArrayList<Thread>();
                for (var thread = 0; thread < 4; thread++) {
                    var port = server.address(thread % 3).getPort();
                    togglers.add(Thread.ofVirtual().start(() -> {
                        var flip = false;
                        while (!stop.get()) {
                            try {
                                flip = !flip;
                                var excluded = flip;
                                agent.setPairFilter(pair -> !excluded || pair.remote().port() != port);
                            } catch (Throwable throwable) {
                                failure.compareAndSet(null, throwable);
                                return;
                            }
                        }
                    }));
                }
                time.advanceSlowly(Duration.ofSeconds(2), Duration.ofMillis(10));
                stop.set(true);
                for (var toggler : togglers) {
                    toggler.join(Duration.ofSeconds(10));
                }
                assertNull(failure.get());
                agent.setPairFilter(_ -> true);
                advanceUntil(time, Duration.ofSeconds(10), () -> agent.statistics().pairs().stream()
                        .filter(pair -> pair.state() == IceCandidatePairState.SUCCEEDED).count() == 3
                        && agent.selectedPair().isPresent(), "every pair valid once the filter settles");
                agent.close();
                assertThrows(IllegalStateException.class, () -> agent.setPairFilter(_ -> true));
            }
        }
    }
}
