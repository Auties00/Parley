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
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/// Runs the check scheduling of one `Ta` tick on a checklist of 10 local by 10 remote host candidates whose remote
/// candidates share one foundation, after a check is in flight on each of the 10 pair foundations: the 90 frozen
/// pairs all wait for a busy foundation, the case where the scheduler examines every frozen pair. Run with
/// `-prof gc` to see the allocation per tick.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class CheckSchedulingBenchmark {
    private static final int CANDIDATES = 10;

    private IceAgent agent;

    @Setup
    public void setup() throws Exception {
        agent = IceAgent.builder()
                .networkStack(new SinkStack())
                .scheduler(new IdleScheduler())
                .build();
        agent.gather();
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (agent.gatheringState() != IceGatheringState.COMPLETE) {
            if (System.nanoTime() > deadline) {
                throw new IllegalStateException("gathering did not complete");
            }
            Thread.sleep(1);
        }
        agent.setRemoteParameters(IceParameters.generate(false));
        for (var index = 1; index <= CANDIDATES; index++) {
            agent.addRemoteCandidate(new IceCandidate("1", 1, IceProtocol.UDP, 2_130_706_431L - index, "192.0.2." + index,
                    9, IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty()));
        }
        // one check in flight per foundation; the idle scheduler never times them out
        for (var tick = 0; tick < CANDIDATES; tick++) {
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

    /// Picks the pair the next tick checks: none, after examining every frozen pair.
    @Benchmark
    public boolean frozenScan() {
        return agent.pairDueForBenchmark();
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
        private final ThreadFactory threads = Thread.ofVirtual().name("bench-ice-", 0).factory();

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
