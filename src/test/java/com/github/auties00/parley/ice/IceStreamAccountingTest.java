package com.github.auties00.parley.ice;

import com.github.auties00.parley.framing.FrameWriter;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.turn.TestCertificates;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.function.Predicate;

import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the send statistics of pairs whose datagrams are queued to a stream connection (ICE-TCP, TURN over TCP or
/// TLS): a datagram counts as sent once written, and as discarded on send when the queue behind a stalled connection
/// drops it. The connections of the sending agent's stack stop absorbing writes on demand, as a TCP connection does
/// once the peer stops reading.
@DisplayName("IceAgent send statistics over stream connections")
@Timeout(60)
class IceStreamAccountingTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    /// The datagrams sent after the stall.
    private static final int SENDS = 2000;

    /// The size of each of them.
    private static final int SIZE = 1200;

    @Test
    @DisplayName("counts the datagrams a stalled ICE-TCP queue drops as discarded on send, not as sent")
    void iceTcp() throws Exception {
        var stack = new StallingStack(NetworkStack.system(Thread.ofVirtual().name("stall-", 0).factory()));
        Predicate<IceCandidate> tcpOnly = candidate -> candidate.protocol() == IceProtocol.TCP;
        try (var peers = new IceTestPeers(loopbackBuilder().networkStack(stack).role(IceRole.CONTROLLING),
                loopbackBuilder().role(IceRole.CONTROLLED), tcpOnly, tcpOnly)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            assertEquals(IceProtocol.TCP, peers.first.selectedPair().orElseThrow().local().protocol());
            overfill(peers, stack);
        }
    }

    @ParameterizedTest
    @EnumSource(value = TurnTransport.class, names = {"TCP", "TLS"})
    @DisplayName("counts the datagrams a stalled TURN connection's queue drops as discarded on send, not as sent")
    void turnStream(TurnTransport transport) throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = new StallingStack(NetworkStack.system(Thread.ofVirtual().name("stall-", 0).factory(),
                    TestCertificates.clientContext()));
            var turn = new IceServer(List.of(server.turnUri(transport)), Optional.of(TestTurnServer.USERNAME),
                    Optional.of(TestTurnServer.PASSWORD));
            var relayed = loopbackBuilder().networkStack(stack).iceServers(List.of(turn))
                    .transportPolicy(IceTransportPolicy.RELAY).role(IceRole.CONTROLLING);
            try (var peers = new IceTestPeers(relayed, loopbackBuilder().role(IceRole.CONTROLLED),
                    candidate -> true, candidate -> true)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                assertEquals(IceCandidateType.RELAY, peers.first.selectedPair().orElseThrow().local().type());
                overfill(peers, stack);
            }
        }
    }

    /// Sends one datagram the peer receives, stalls the sender's connections, sends [#SENDS] more, and checks the
    /// selected pair's counters.
    private static void overfill(IceTestPeers peers, StallingStack stack) throws Exception {
        var inbox = new IceTestPeers.Inbox();
        peers.second.setReceiver(inbox);
        peers.first.send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
        assertArrayEquals(new byte[]{1, 2, 3}, inbox.next(Duration.ofSeconds(5)), "the warm-up datagram was lost");
        var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (selected(peers.first).packetsSent() < 1 && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        stack.stall();
        for (var i = 0; i < SENDS; i++) {
            peers.first.send(ByteBuffer.allocate(SIZE));
        }
        var pair = selected(peers.first);
        assertEquals(1, pair.packetsSent(), "datagrams still queued or dropped were counted as sent: " + pair);
        assertEquals(3, pair.bytesSent());
        // the queue holds at most DEFAULT_MAX_QUEUED_BYTES of frames (each a datagram plus its framing), plus the
        // frame whose write is blocked
        var queuedAtMost = FrameWriter.DEFAULT_MAX_QUEUED_BYTES / SIZE + 1;
        assertTrue(pair.packetsDiscardedOnSend() >= SENDS - queuedAtMost,
                "the dropped datagrams were not counted as discarded on send: " + pair);
        assertTrue(pair.packetsDiscardedOnSend() <= SENDS);
        assertEquals((long) SIZE * pair.packetsDiscardedOnSend(), pair.bytesDiscardedOnSend());
    }

    /// {@return the statistics of the agent's selected pair}
    private static IceCandidatePairStatistics selected(IceAgent agent) {
        return agent.statistics().pairs().stream().filter(IceCandidatePairStatistics::selected).findFirst()
                .orElseThrow();
    }

    /// The system stack whose stream connections block every write from [#stall()] on, until they are closed.
    private static final class StallingStack implements NetworkStack {
        private final NetworkStack delegate;
        private volatile boolean stalled;

        StallingStack(NetworkStack delegate) {
            this.delegate = delegate;
        }

        void stall() {
            stalled = true;
        }

        private StreamConnection wrap(StreamConnection connection) {
            var closed = new CountDownLatch(1);
            return new StreamConnection() {
                @Override
                public InetSocketAddress localAddress() {
                    return connection.localAddress();
                }

                @Override
                public InetSocketAddress remoteAddress() {
                    return connection.remoteAddress();
                }

                @Override
                public int read(ByteBuffer destination) throws IOException {
                    return connection.read(destination);
                }

                @Override
                public int write(ByteBuffer source) throws IOException {
                    if (stalled) {
                        try {
                            closed.await();
                        } catch (InterruptedException exception) {
                            throw new IOException(exception);
                        }
                        throw new IOException("closed while stalled");
                    }
                    return connection.write(source);
                }

                @Override
                public void shutdownOutput() throws IOException {
                    connection.shutdownOutput();
                }

                @Override
                public boolean isOpen() {
                    return connection.isOpen();
                }

                @Override
                public void close() throws IOException {
                    closed.countDown();
                    connection.close();
                }
            };
        }

        private StreamListener wrap(StreamListener listener) {
            return new StreamListener() {
                @Override
                public InetSocketAddress localAddress() {
                    return listener.localAddress();
                }

                @Override
                public StreamConnection accept() throws IOException {
                    return wrap(listener.accept());
                }

                @Override
                public void close() {
                    listener.close();
                }
            };
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return delegate.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return wrap(delegate.connectTcp(remote, timeout));
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout, InetSocketAddress local)
                throws IOException {
            return wrap(delegate.connectTcp(remote, timeout, local));
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return wrap(delegate.connectTls(remote, serverName, timeout));
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout,
                                           InetSocketAddress local) throws IOException {
            return wrap(delegate.connectTls(remote, serverName, timeout, local));
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return wrap(delegate.listenTcp(local));
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
            return wrap(delegate.listenTcp(local, shared));
        }

        @Override
        public DatagramEndpoint bindMulticast(InetSocketAddress group) throws IOException {
            return delegate.bindMulticast(group);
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
}
