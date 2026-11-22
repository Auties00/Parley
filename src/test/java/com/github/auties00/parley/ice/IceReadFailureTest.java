package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the reader of a host UDP candidate when its socket fails a receive while it is still open, as the system
/// endpoint does when it cannot rebind after an interrupt closed its channel: a transient failure must not stop the
/// candidate from receiving, and a socket that never reads again must be given up rather than kept for checks that
/// can never be answered.
@DisplayName("ICE host socket read failures")
class IceReadFailureTest {
    /// The system stack, with endpoints whose first receives fail while they stay open.
    private static final class FailingReceiveStack implements NetworkStack {
        private final NetworkStack system = NetworkStack.system(Thread.ofVirtual().name("ice-read-failure-", 0).factory());
        private final int failures;
        final List<CountDownLatch> closed = new CopyOnWriteArrayList<>();

        FailingReceiveStack(int failures) {
            this.failures = failures;
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = system.bindUdp(local);
            var left = new AtomicInteger(failures);
            var latch = new CountDownLatch(1);
            closed.add(latch);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return endpoint.localAddress();
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                    endpoint.send(datagram, remote);
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    if (latch.getCount() == 0) {
                        throw new IOException("closed");
                    }
                    if (left.getAndUpdate(count -> Math.max(0, count - 1)) > 0) {
                        throw new IOException("cannot rebind");
                    }
                    return endpoint.receive(destination);
                }

                @Override
                public void close() {
                    latch.countDown();
                    endpoint.close();
                }
            };
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return system.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout, InetSocketAddress local)
                throws IOException {
            return system.connectTcp(remote, timeout, local);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return system.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return system.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return system.interfaceAddresses();
        }

        @Override
        public ThreadFactory threadFactory() {
            return system.threadFactory();
        }
    }

    @Test
    @DisplayName("connects through a host socket whose first receive failed")
    void transientFailure() throws Exception {
        var stack = new FailingReceiveStack(1);
        // UDP only: an ICE-TCP pair would connect around the failed socket and hide it
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING).tcpCandidates(false)
                .networkStack(stack), IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLED).tcpCandidates(false),
                candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(10));
        }
    }

    @Test
    @DisplayName("gives up and closes a host socket that never reads again while the agent stays open")
    void permanentFailure() throws Exception {
        var stack = new FailingReceiveStack(Integer.MAX_VALUE);
        try (var agent = IceTestPeers.loopbackBuilder().networkStack(stack).build()) {
            agent.gather();
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (stack.closed.isEmpty()) {
                assertTrue(System.nanoTime() < deadline, "no socket was bound");
                Thread.sleep(10);
            }
            var remaining = Math.max(0, deadline - System.nanoTime());
            assertTrue(stack.closed.getFirst().await(remaining, TimeUnit.NANOSECONDS),
                    "the agent kept a host socket that cannot be read");
        }
    }
}
