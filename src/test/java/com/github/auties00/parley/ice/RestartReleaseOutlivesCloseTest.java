package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// `IceAgent.close()` promises that TURN allocations are deleted, waiting at most a second each, and that every
/// socket, connection and thread ends. An ICE restart hands the TURN clients of the previous gathering to a releaser
/// thread of its own and takes them out of the agent's resources first, so a close that follows the restart while
/// that release still waits for the server's answer to the deleting Refresh neither waits for it nor closes the
/// client: close returns with the client's socket still open and the releaser thread and the client's reader still
/// running, for up to the client's close timeout.
@DisplayName("closing an ICE agent right after a restart")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RestartReleaseOutlivesCloseTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    /// The JDK stack on the loopback interface, recording the threads of its factory and the UDP sockets it opens
    /// that are not closed yet.
    private static final class TrackingStack implements NetworkStack {
        final Map<Thread, Boolean> threads = new ConcurrentHashMap<>();
        final Map<DatagramEndpoint, String> open = new ConcurrentHashMap<>();
        private final ThreadFactory factory;
        private final NetworkStack delegate;

        TrackingStack() {
            var base = Thread.ofVirtual().name("tracked-", 0).factory();
            this.factory = runnable -> {
                var thread = base.newThread(runnable);
                threads.put(thread, true);
                return thread;
            };
            this.delegate = NetworkStack.system(factory);
        }

        List<String> alive() {
            var result = new ArrayList<String>();
            threads.keySet().forEach(thread -> {
                if (thread.isAlive()) {
                    result.add(thread.getName() + " " + List.of(thread.getStackTrace()).stream().limit(6).toList());
                }
            });
            return result;
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = delegate.bindUdp(local);
            var tracked = new DatagramEndpoint() {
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
                    return endpoint.receive(destination);
                }

                @Override
                public void close() {
                    open.remove(this);
                    endpoint.close();
                }
            };
            open.put(tracked, "udp " + endpoint.localAddress());
            return tracked;
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return delegate.connectTcp(remote, timeout);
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
        public DatagramEndpoint bindMulticast(InetSocketAddress group) throws IOException {
            throw new IOException("no multicast in this test");
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return delegate.interfaceAddresses().stream()
                    .filter(address -> address.address().equals(InetAddress.getLoopbackAddress()))
                    .toList();
        }

        @Override
        public ThreadFactory threadFactory() {
            return factory;
        }

        @Override
        public List<InetAddress> resolve(String hostName) throws IOException {
            return delegate.resolve(hostName);
        }
    }

    @Test
    @DisplayName("deletes the previous gathering's allocations and ends their sockets and threads before it returns")
    void closeRightAfterRestart() throws Exception {
        try (var server = TestTurnServer.start()) {
            var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)), Optional.of(TestTurnServer.USERNAME),
                    Optional.of(TestTurnServer.PASSWORD));
            var stack = new TrackingStack();
            var agent = IceAgent.builder()
                    .networkStack(stack)
                    .loopbackCandidates(true)
                    .tcpCandidates(false)
                    .iceServers(List.of(turn))
                    .build();
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(TIMEOUT), "gathering did not complete");
            assertTrue(agent.localCandidates().stream().anyMatch(c -> c.type() == IceCandidateType.RELAY),
                    "no relayed candidate: " + agent.localCandidates());
            assertEquals(1, server.activeAllocations());

            // the server stops answering, as one that went away does, so deleting the allocation takes the client's
            // whole close timeout; the restart gathers from no server, so only the release of the old client waits
            server.silent(true);
            agent.setServers(List.of(), IceTransportPolicy.ALL, HostCandidatePolicy.EXPOSE);
            agent.restart(IceParameters.generate(false));
            Thread.sleep(50);

            var started = System.nanoTime();
            agent.close();
            var closeMillis = (System.nanoTime() - started) / 1_000_000;

            var sockets = List.copyOf(stack.open.values());
            var threads = stack.alive();
            assertTrue(sockets.isEmpty() && threads.isEmpty(), "close returned after " + closeMillis
                    + " ms with sockets still open " + sockets + " and threads still running " + threads);
        }
    }
}
