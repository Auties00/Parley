package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/// The topology extensions of an [IceAgent] at the rate they run, on a checklist of 10 local by 10 remote host
/// candidates, each remote a server with credentials of its own.
///
/// `scheduling` is the check scheduling of one `Ta` tick with every extension of the scheduler in use: half the
/// servers wait for a start delay, the pairs of one local candidate are disabled by the pair filter, and a check is in
/// flight on every pair that may be checked, so the scheduler examines all 100 pairs and finds none due. It must
/// allocate nothing: the extensions are fields read per pair, and the set of busy foundations is filled only when a
/// frozen pair could be checked.
///
/// `preferred` is the question the agent asks a [PairSelectionPolicy] at each answered check, with every pair valid:
/// `standard` is the default policy, which the agent recognizes and skips, and `custom` a [CustomPairSelectionPolicy]
/// that prefers the lowest round-trip time, which pays for the snapshot of the valid pairs it is given. Neither runs
/// per datagram.
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class PairSelectionBenchmark {
    private static final int CANDIDATES = 10;

    /// {@return an agent with 10 local candidates and 10 servers, each with its own credentials}
    private static IceAgent agent(IceAgent.Builder builder) throws Exception {
        var agent = builder.networkStack(new SinkStack()).scheduler(new IdleScheduler()).build();
        agent.gather();
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (agent.gatheringState() != IceGatheringState.COMPLETE) {
            if (System.nanoTime() > deadline) {
                throw new IllegalStateException("gathering did not complete");
            }
            Thread.sleep(1);
        }
        for (var index = 1; index <= CANDIDATES; index++) {
            var credentials = IceCredentials.lenient("c2VydmVy" + index + "==",
                    ("server-key-" + index).getBytes(StandardCharsets.UTF_8));
            agent.addRemoteCandidate(new IceCandidate("s" + index, 1, IceProtocol.UDP, 2_130_706_431L - index,
                    "192.0.2." + index, 4000, IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty()), credentials);
        }
        // port 4000 is not on the Fetch bad port list, so every server is paired with every local candidate
        if (agent.statistics().pairs().size() != CANDIDATES * CANDIDATES) {
            throw new IllegalStateException("the checklist holds " + agent.statistics().pairs().size() + " pairs");
        }
        return agent;
    }

    /// An agent whose scheduler examines every pair and finds none due.
    @State(Scope.Thread)
    public static class Scheduling {
        private IceAgent agent;

        @Setup
        public void setup() throws Exception {
            agent = agent(IceAgent.builder()
                    .pairStartDelay(pair -> Integer.parseInt(pair.remote().foundation().substring(1)) > CANDIDATES / 2,
                            Duration.ofHours(1)));
            agent.setPairFilter(pair -> !pair.local().address().equals("10.0.0.10"));
            // one tick per pair that may be checked; the idle scheduler never times a check out
            for (var tick = 0; tick < CANDIDATES * CANDIDATES && agent.pairDueForBenchmark(); tick++) {
                agent.tickForBenchmark();
            }
            if (agent.pairDueForBenchmark()) {
                throw new IllegalStateException("a pair is still due, the checklist is not in the measured state");
            }
        }

        @TearDown
        public void tearDown() {
            agent.close();
        }
    }

    /// An agent whose pairs are all valid, asked by a policy which one it prefers.
    @State(Scope.Thread)
    public static class Selection {
        @Param({"standard", "custom"})
        public String policy;

        private IceAgent agent;

        @Setup
        public void setup() throws Exception {
            agent = agent(IceAgent.builder().pairSelectionPolicy(switch (policy) {
                case "standard" -> PairSelectionPolicy.standard();
                case "custom" -> new LowestRoundTripTime();
                default -> throw new IllegalArgumentException(policy);
            }));
            agent.validateForBenchmark();
            var preferred = agent.preferredForBenchmark();
            if ((preferred == null) != policy.equals("standard")) {
                throw new IllegalStateException("the policy answered " + preferred);
            }
        }

        @TearDown
        public void tearDown() {
            agent.close();
        }
    }

    /// Picks the pair the next tick checks: none, after examining every pair.
    @Benchmark
    public boolean scheduling(Scheduling state) {
        return state.agent.pairDueForBenchmark();
    }

    /// Asks the policy which valid pair the agent should use.
    @Benchmark
    public IceCandidatePair preferred(Selection state) {
        return state.agent.preferredForBenchmark();
    }

    /// Prefers the valid pair with the lowest round-trip time.
    private static final class LowestRoundTripTime implements CustomPairSelectionPolicy {
        @Override
        public boolean mayNominate(IceCandidatePair pair, IceCandidatePairStatistics statistics) {
            return true;
        }

        @Override
        public Optional<IceCandidatePair> preferred(List<IceCandidatePairStatistics> validPairs) {
            IceCandidatePairStatistics best = null;
            long bestNanos = Long.MAX_VALUE;
            for (var index = 0; index < validPairs.size(); index++) {
                var pair = validPairs.get(index);
                var rtt = pair.currentRoundTripTime();
                if (rtt.isPresent() && rtt.get().toNanos() < bestNanos) {
                    best = pair;
                    bestNanos = rtt.get().toNanos();
                }
            }
            return best == null ? Optional.empty() : Optional.of(best.pair());
        }
    }

    /// A scheduler that runs nothing, so no timer of the agent interferes with the measured state.
    private static final class IdleScheduler implements IceScheduler {
        @Override
        public Scheduler.Scheduled schedule(long delayNanos, Runnable task) {
            return () -> false;
        }

        @Override
        public Scheduler.Scheduled scheduleAt(long dueNanos, Runnable task) {
            return () -> false;
        }

        @Override
        public void close() {
        }
    }

    /// A stack with ten private IPv4 interfaces whose sockets drop what is sent and never receive.
    private static final class SinkStack implements NetworkStack {
        private final ThreadFactory threads = Thread.ofVirtual().name("bench-ice-selection-", 0).factory();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) {
            var closed = new CountDownLatch(1);
            var bound = new InetSocketAddress(local.getAddress(), 50_000);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return bound;
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) {
                    datagram.position(datagram.limit());
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    try {
                        closed.await();
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                    throw new ClosedChannelException();
                }

                @Override
                public void close() {
                    closed.countDown();
                }
            };
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            throw new IOException("no TCP");
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            throw new IOException("no TLS");
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            throw new IOException("no TCP");
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            var addresses = new ArrayList<NetworkInterfaceAddress>();
            for (var index = 1; index <= CANDIDATES; index++) {
                addresses.add(new NetworkInterfaceAddress("eth" + index, InetAddress.ofLiteral("10.0.0." + index), 24,
                        false, false, false));
            }
            return addresses;
        }

        @Override
        public ThreadFactory threadFactory() {
            return threads;
        }
    }
}
