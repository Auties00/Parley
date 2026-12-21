package com.github.auties00.parley.ice;

import com.github.auties00.parley.mdns.MdnsResolver;
import com.github.auties00.parley.mdns.MdnsResponder;
import com.github.auties00.parley.mdns.MemoryMdnsLink;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks what an ICE agent releases and keeps under churn and abuse: mDNS responders after close, ICE-TCP
/// connections across restarts, the passive listener after a failed accept, the slots of unclaimed connections, and
/// candidates waiting for `.local` resolution.
@DisplayName("IceAgent lifecycle")
@Timeout(60)
class IceLifecycleTest {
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

    /// A stack that delegates to another and lets a test intercept UDP marking and TCP accepts.
    private static class DelegatingStack implements NetworkStack {
        final NetworkStack delegate;

        DelegatingStack(NetworkStack delegate) {
            this.delegate = delegate;
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return delegate.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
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

    @Test
    @DisplayName("opens no mDNS responder for a host candidate named after close()")
    void noResponderAfterClose() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var memory = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false)));
        var marking = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        // the DSCP mark runs between binding the host socket and naming its candidate, which lets the test close
        // the agent there
        var stack = new DelegatingStack(memory) {
            @Override
            public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
                var inner = delegate.bindUdp(local);
                return new DatagramEndpoint() {
                    @Override
                    public InetSocketAddress localAddress() {
                        return inner.localAddress();
                    }

                    @Override
                    public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                        inner.send(datagram, remote);
                    }

                    @Override
                    public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                        return inner.receive(destination);
                    }

                    @Override
                    public boolean setTrafficClass(int dscp) {
                        marking.countDown();
                        try {
                            release.await();
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                        return inner.setTrafficClass(dscp);
                    }

                    @Override
                    public void close() {
                        inner.close();
                    }
                };
            }
        };
        var opened = new AtomicInteger();
        var memoryMdns = IceTestPeers.memoryMdns(new MemoryMdnsLink(), "10.0.0.1");
        var factory = new IceAgent.MdnsFactory() {
            @Override
            public MdnsResponder openResponder() throws IOException {
                opened.incrementAndGet();
                return memoryMdns.openResponder();
            }

            @Override
            public MdnsResolver openResolver() throws IOException {
                return memoryMdns.openResolver();
            }
        };
        var agent = IceAgent.builder().networkStack(stack).tcpCandidates(false)
                .hostCandidatePolicy(HostCandidatePolicy.MDNS).mdnsFactory(factory).build();
        agent.setTrafficClass(46);
        agent.gather();
        assertTrue(marking.await(5, TimeUnit.SECONDS));
        agent.close();
        release.countDown();
        Thread.sleep(300);
        assertEquals(0, opened.get(), "a responder opened after close() is closed by nobody and keeps answering");
    }

    @Test
    @DisplayName("closes the ICE-TCP connections of every generation an ICE restart drops")
    void restartReleasesTcpLinks() throws Exception {
        var tcpOnly = (java.util.function.Predicate<IceCandidate>) candidate -> candidate.protocol() == IceProtocol.TCP;
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING), loopbackBuilder().role(IceRole.CONTROLLED),
                tcpOnly, tcpOnly)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            await(() -> peers.first.gatheringState() == IceGatheringState.COMPLETE
                    && peers.second.gatheringState() == IceGatheringState.COMPLETE, "gathering");
            var before = peers.first.tcpLinkCount() + peers.second.tcpLinkCount();
            for (var round = 0; round < 3; round++) {
                var changes = peers.first.statistics().selectedCandidatePairChanges();
                var firstNew = IceParameters.generate();
                var secondNew = IceParameters.generate();
                peers.first.restart(firstNew);
                peers.second.restart(secondNew);
                peers.first.setRemoteParameters(secondNew);
                peers.second.setRemoteParameters(firstNew);
                peers.first.localCandidates().stream().filter(tcpOnly).forEach(peers.second::addRemoteCandidate);
                peers.second.localCandidates().stream().filter(tcpOnly).forEach(peers.first::addRemoteCandidate);
                await(() -> peers.first.statistics().selectedCandidatePairChanges() > changes, "a pair of the new generation");
                await(() -> peers.first.state() == IceTransportState.CONNECTED || peers.first.state() == IceTransportState.COMPLETED,
                        "connected");
            }
            Thread.sleep(500);
            var after = peers.first.tcpLinkCount() + peers.second.tcpLinkCount();
            assertTrue(after <= before + 2, "ICE-TCP connections went from " + before + " to " + after + " over three restarts");
        }
    }

    @Test
    @DisplayName("ends a pending ICE-TCP connect when it closes instead of leaving its thread and socket to the connect timeout")
    void closeAbandonsTcpConnect() throws Exception {
        var connecting = new CountDownLatch(1);
        var connectors = new java.util.concurrent.CopyOnWriteArrayList<Thread>();
        var stack = new DelegatingStack(NetworkStack.system(Thread.ofVirtual().factory())) {
            @Override
            public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
                connectors.add(Thread.currentThread());
                connecting.countDown();
                try {
                    // an unreachable peer: the connect waits out its whole timeout unless interrupted
                    Thread.sleep(Duration.ofSeconds(30));
                } catch (InterruptedException exception) {
                    throw new java.nio.channels.ClosedByInterruptException();
                }
                throw new java.net.SocketTimeoutException("connect timed out");
            }
        };
        var agent = loopbackBuilder().networkStack(stack).role(IceRole.CONTROLLING).build();
        try {
            agent.gather();
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "gathering");
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 tcp 1518280447 127.0.0.1 9000 typ host tcptype passive"));
            assertTrue(connecting.await(10, TimeUnit.SECONDS), "the active pair starts connecting");
        } finally {
            agent.close();
        }
        for (var connector : connectors) {
            connector.join(Duration.ofSeconds(2));
            assertFalse(connector.isAlive(), "the connector still waits after close()");
        }
    }

    @Test
    @DisplayName("keeps accepting on a passive TCP candidate after an accept fails")
    void acceptSurvivesFailure() throws Exception {
        var failOnce = new AtomicBoolean(true);
        var stack = new DelegatingStack(NetworkStack.system(Thread.ofVirtual().factory())) {
            @Override
            public StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
                var inner = delegate.listenTcp(local, shared);
                return new StreamListener() {
                    @Override
                    public InetSocketAddress localAddress() {
                        return inner.localAddress();
                    }

                    @Override
                    public StreamConnection accept() throws IOException {
                        if (failOnce.compareAndSet(true, false)) {
                            throw new IOException("Too many open files");
                        }
                        return inner.accept();
                    }

                    @Override
                    public void close() {
                        inner.close();
                    }
                };
            }
        };
        try (var agent = loopbackBuilder().networkStack(stack).build()) {
            agent.gather();
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "gathering");
            var passive = passiveAddress(agent);
            await(() -> !failOnce.get(), "the failed accept");
            try (var socket = new Socket()) {
                socket.connect(passive, 2_000);
                await(() -> agent.unclaimedTcpCount() == 1, "the connection to be accepted");
            }
        }
    }

    @Test
    @DisplayName("lets the peer's connection in while silent connections hold every unclaimed slot")
    void unclaimedSlotsCannotLockOut() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(IceTestPeers.loopbackAliases(), "127.0.0.0/8 is not all loopback here");
        assertPeerLetIn(loopbackBuilder());
    }

    @Test
    @DisplayName("finds the answer to the peer's check when the agent's own triggered check reaches the peer first")
    void unclaimedSlotsAnswerAfterOwnCheck() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(IceTestPeers.loopbackAliases(), "127.0.0.0/8 is not all loopback here");
        var checkFirst = new AtomicInteger();
        var unpaced = new AtomicInteger();
        // the answer and the agent's triggered check leave on two threads and RFC 8445 and RFC 6544 order neither,
        // so the stack forces the order a single-frame read failed on
        var stack = new DelegatingStack(NetworkStack.system(Thread.ofVirtual().factory())) {
            @Override
            public StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
                var inner = delegate.listenTcp(local, shared);
                return new StreamListener() {
                    @Override
                    public InetSocketAddress localAddress() {
                        return inner.localAddress();
                    }

                    @Override
                    public StreamConnection accept() throws IOException {
                        return new RequestFirstConnection(inner.accept(), checkFirst, unpaced, RequestFirstConnection.HOLD_GUARD);
                    }

                    @Override
                    public void close() {
                        inner.close();
                    }
                };
            }
        };
        assertPeerLetIn(loopbackBuilder().networkStack(stack));
        assertEquals(0, unpaced.get(), "the agent sent no check within " + RequestFirstConnection.HOLD_GUARD + " of its answer");
        assertEquals(1, checkFirst.get(), "the peer did not read the agent's check before its answer");
    }

    @Test
    @DisplayName("counts the agent's check as first both when the stack holds the answer and when the check is written first")
    void requestFirstConnectionCountsBothOrders() throws Exception {
        var check = StunMessage.request(StunMethod.BINDING, List.of());
        var answer = StunMessage.request(StunMethod.BINDING, List.of()).successResponse(List.of());

        var held = new CapturingConnection();
        var heldFirst = new AtomicInteger();
        var heldUnpaced = new AtomicInteger();
        try (var connection = new RequestFirstConnection(held, heldFirst, heldUnpaced, Duration.ofSeconds(30))) {
            connection.write(framed(answer));
            assertEquals(List.of(), held.classes(), "an answer written before any check is held");
            connection.write(framed(check));
            assertEquals(List.of(StunClass.REQUEST, StunClass.SUCCESS_RESPONSE), held.classes());
        }
        assertEquals(1, heldFirst.get());
        assertEquals(0, heldUnpaced.get());

        // the order a preempted reader thread leaves: the scheduler writes the check before the queued answer
        var overtaken = new CapturingConnection();
        var overtakenFirst = new AtomicInteger();
        var overtakenUnpaced = new AtomicInteger();
        try (var connection = new RequestFirstConnection(overtaken, overtakenFirst, overtakenUnpaced, Duration.ofSeconds(30))) {
            connection.write(framed(check));
            connection.write(framed(answer));
            assertEquals(List.of(StunClass.REQUEST, StunClass.SUCCESS_RESPONSE), overtaken.classes());
        }
        assertEquals(1, overtakenFirst.get(), "a check written before the answer reached the peer first");
        assertEquals(0, overtakenUnpaced.get());
    }

    @Test
    @DisplayName("records the hold guard firing instead of passing the held answer off as an ordered exchange")
    void requestFirstConnectionRecordsGuard() throws Exception {
        var answer = StunMessage.request(StunMethod.BINDING, List.of()).successResponse(List.of());
        var inner = new CapturingConnection();
        var checkFirst = new AtomicInteger();
        var unpaced = new AtomicInteger();
        try (var connection = new RequestFirstConnection(inner, checkFirst, unpaced, Duration.ofMillis(50))) {
            connection.write(framed(answer));
            await(() -> unpaced.get() == 1, "the guard to fire");
            assertEquals(List.of(StunClass.SUCCESS_RESPONSE), inner.classes(), "the guard still writes the answer");
        }
        assertEquals(0, checkFirst.get());
    }

    private static ByteBuffer framed(StunMessage message) {
        var encoded = message.encode(false);
        return ByteBuffer.allocate(2 + encoded.remaining()).putShort((short) encoded.remaining()).put(encoded).flip();
    }

    /// A connection that keeps the class of every framed STUN message written to it, one message per write.
    private static final class CapturingConnection implements StreamConnection {
        private final List<StunClass> classes = new java.util.concurrent.CopyOnWriteArrayList<>();
        private volatile boolean open = true;

        List<StunClass> classes() {
            return List.copyOf(classes);
        }

        @Override
        public InetSocketAddress localAddress() {
            return new InetSocketAddress(InetAddress.getLoopbackAddress(), 1);
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return new InetSocketAddress(InetAddress.getLoopbackAddress(), 2);
        }

        @Override
        public int read(ByteBuffer destination) {
            return -1;
        }

        @Override
        public int write(ByteBuffer source) throws IOException {
            var count = source.remaining();
            var length = source.getShort() & 0xFFFF;
            classes.add(StunMessage.decode(source.slice(source.position(), length)).messageClass());
            source.position(source.limit());
            return count;
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
        }
    }

    /// Fills every unclaimed ICE-TCP slot of a controlled agent built from `builder` with silent connections, then
    /// checks that a peer connecting from another address still gets its Binding request answered.
    private static void assertPeerLetIn(IceAgent.Builder builder) throws Exception {
        var local = IceParameters.generate();
        var remote = IceParameters.generate();
        try (var agent = builder.localParameters(local).role(IceRole.CONTROLLED).build()) {
            agent.gather();
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "gathering");
            agent.setRemoteParameters(remote);
            var passive = passiveAddress(agent);
            var silent = new ArrayList<Socket>();
            try {
                for (var index = 0; index < IceAgent.MAX_UNCLAIMED_TCP; index++) {
                    var socket = new Socket();
                    socket.bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0." + (10 + index)), 0));
                    socket.connect(passive, 2_000);
                    silent.add(socket);
                }
                await(() -> agent.unclaimedTcpCount() == IceAgent.MAX_UNCLAIMED_TCP, "the slots to fill");
                try (var peer = new Socket()) {
                    peer.bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.200"), 0));
                    peer.connect(passive, 2_000);
                    peer.setSoTimeout(5_000);
                    var check = StunMessage.request(StunMethod.BINDING, List.of(
                            new StunAttribute.Username(local.usernameFragment() + ":" + remote.usernameFragment()),
                            new StunAttribute.Priority(1L), new StunAttribute.IceControlling(1L)));
                    var encoded = check.encode(local.key(), StunIntegrity.HMAC_SHA1, true);
                    var frame = ByteBuffer.allocate(2 + encoded.remaining()).putShort((short) encoded.remaining()).put(encoded);
                    peer.getOutputStream().write(frame.array());
                    var response = readAnswer(new DataInputStream(peer.getInputStream()), check);
                    assertEquals(StunClass.SUCCESS_RESPONSE, response.messageClass());
                }
                assertTrue(agent.unclaimedTcpCount() <= IceAgent.MAX_UNCLAIMED_TCP);
            } finally {
                for (var socket : silent) {
                    socket.close();
                }
            }
        }
    }

    @Test
    @DisplayName("keeps at most four unclaimed connections from one address, closing its oldest")
    void unclaimedPerAddress() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(IceTestPeers.loopbackAliases(), "127.0.0.0/8 is not all loopback here");
        try (var agent = loopbackBuilder().build()) {
            agent.gather();
            await(() -> agent.gatheringState() == IceGatheringState.COMPLETE, "gathering");
            var passive = passiveAddress(agent);
            var sockets = new ArrayList<Socket>();
            try {
                for (var index = 0; index <= IceAgent.MAX_UNCLAIMED_TCP_PER_ADDRESS; index++) {
                    var socket = new Socket();
                    socket.bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.7"), 0));
                    socket.connect(passive, 2_000);
                    socket.setSoTimeout(5_000);
                    sockets.add(socket);
                    var count = index + 1;
                    await(() -> agent.unclaimedTcpCount() == Math.min(count, IceAgent.MAX_UNCLAIMED_TCP_PER_ADDRESS),
                            "the connection to be accepted");
                }
                assertEquals(-1, sockets.getFirst().getInputStream().read(), "the oldest was closed");
                assertEquals(IceAgent.MAX_UNCLAIMED_TCP_PER_ADDRESS, agent.unclaimedTcpCount());
            } finally {
                for (var socket : sockets) {
                    socket.close();
                }
            }
        }
    }

    @Test
    @DisplayName("counts candidates waiting for a .local name toward the generation's limit, in linear time")
    void pendingResolutionsBounded() throws Exception {
        try (var agent = IceAgent.builder().networkStack(new MemoryNetworkStack(new MemoryNetworkStack.Network(),
                        List.of(new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false))))
                .mdnsFactory(IceTestPeers.memoryMdns(new MemoryMdnsLink(), "10.0.0.1")).tcpCandidates(false).build()) {
            agent.setRemoteParameters(IceParameters.generate());
            var name = java.util.UUID.randomUUID() + ".local";
            var start = System.nanoTime();
            for (var port = 1; port <= 100_000; port++) {
                agent.addRemoteCandidate(IceCandidate.parse("candidate:" + port + " 1 udp 2130706431 " + name + " " + (1 + port % 60_000) + " typ host"));
            }
            assertTrue(System.nanoTime() - start < Duration.ofSeconds(5).toNanos(), "queueing took too long");
            assertEquals(IceAgent.MAX_REMOTE_CANDIDATES, agent.pendingResolutionCandidateCount());
            assertEquals(100_000 - IceAgent.MAX_REMOTE_CANDIDATES, agent.statistics().remoteCandidatesDropped());
        }
    }

    private static InetSocketAddress passiveAddress(IceAgent agent) {
        return agent.localCandidates().stream()
                .filter(candidate -> candidate.tcpType().equals(Optional.of(IceTcpType.PASSIVE)))
                .findFirst().orElseThrow().socketAddress().orElseThrow();
    }

    @Test
    @DisplayName("drops the keyed HMAC state of the ICE passwords it signed and verified with when it closes")
    void closeForgetsKeys() throws Exception {
        var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING), loopbackBuilder().role(IceRole.CONTROLLED),
                candidate -> true, candidate -> true);
        List<com.github.auties00.parley.stun.StunKey> keys;
        try {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(10));
            keys = new java.util.ArrayList<>(com.github.auties00.parley.stun.StunKeyProbe.keysOf(peers.first));
            keys.addAll(com.github.auties00.parley.stun.StunKeyProbe.keysOf(peers.second));
            assertTrue(keys.stream().anyMatch(com.github.auties00.parley.stun.StunKeyProbe::holdsMacState));
        } finally {
            peers.close();
        }
        assertTrue(keys.stream().noneMatch(com.github.auties00.parley.stun.StunKeyProbe::holdsMacState),
                "a closed agent left the HMAC state of an ICE password");
        assertTrue(com.github.auties00.parley.stun.StunKeyProbe.keysOf(peers.first).isEmpty()
                && com.github.auties00.parley.stun.StunKeyProbe.keysOf(peers.second).isEmpty(),
                "a closed agent kept an ICE password's key");
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "closing thread interrupted: {0}")
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    @DisplayName("deletes, with a zero-lifetime Refresh, a TURN allocation the server grants while close() runs, even on an interrupted thread")
    void closeDuringAllocate(boolean interrupted) throws Exception {
        try (var server = new java.net.ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            var allocateReceived = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var afterGrant = new java.util.concurrent.CompletableFuture<StunMessage>();
            Thread.ofVirtual().start(() -> {
                try (var socket = server.accept()) {
                    StunMessage request;
                    do {
                        request = readStun(socket);
                    } while (!StunMethod.ALLOCATE.equals(request.method()));
                    allocateReceived.countDown();
                    release.await();
                    var grant = request.successResponse(List.of(
                            new StunAttribute.XorRelayedAddress(new InetSocketAddress(InetAddress.getLoopbackAddress(), 50000)),
                            new StunAttribute.Lifetime(Duration.ofMinutes(10)))).encode(true);
                    var bytes = new byte[grant.remaining()];
                    grant.get(bytes);
                    socket.getOutputStream().write(bytes);
                    socket.getOutputStream().flush();
                    afterGrant.complete(readStun(socket));
                } catch (Exception exception) {
                    afterGrant.completeExceptionally(exception);
                }
            });
            var turn = new IceServer(List.of(java.net.URI.create("turn:127.0.0.1:" + server.getLocalPort() + "?transport=tcp")),
                    Optional.of("u"), Optional.of("p"));
            var agent = loopbackBuilder().iceServers(List.of(turn)).tcpCandidates(false).build();
            agent.gather();
            assertTrue(allocateReceived.await(10, TimeUnit.SECONDS), "the agent sent no Allocate");
            var stillInterrupted = new java.util.concurrent.atomic.AtomicBoolean();
            var closer = Thread.ofVirtual().start(() -> {
                if (interrupted) {
                    // an executor's shutdownNow, or a cancelled task closing in finally
                    Thread.currentThread().interrupt();
                }
                agent.close();
                stillInterrupted.set(Thread.currentThread().isInterrupted());
            });
            Thread.sleep(100);
            // the grant arrives while close() runs
            release.countDown();
            closer.join(Duration.ofSeconds(10));
            assertFalse(closer.isAlive(), "close() did not return");
            assertEquals(interrupted, stillInterrupted.get(), "close() changed the caller's interrupt status");
            var next = afterGrant.get(10, TimeUnit.SECONDS);
            assertEquals(StunMethod.REFRESH, next.method(), "the granted allocation was not deleted");
            assertEquals(Duration.ZERO, next.attribute(StunAttribute.Lifetime.class).orElseThrow().lifetime());
        }
    }

    /// {@return the first RFC 4571 frame read from `in` that answers `check`}
    ///
    /// The agent's own triggered check on the same connection may arrive before or after the answer, so frames that
    /// answer no request of the peer's, or another one, are skipped; the socket timeout bounds the wait.
    private static StunMessage readAnswer(DataInputStream in, StunMessage check) throws IOException {
        while (true) {
            var bytes = new byte[in.readUnsignedShort()];
            in.readFully(bytes);
            var message = StunMessage.decode(ByteBuffer.wrap(bytes));
            if (message.messageClass().isResponse() && message.transactionId().equals(check.transactionId())) {
                return message;
            }
        }
    }

    /// A connection that holds back an outgoing STUN success response written before any request until the next
    /// request is written, so the peer reads the agent's own check before the answer to its check.
    ///
    /// Each connection whose peer reads a request before its first success response counts once in `checkFirst`,
    /// whether the hold forced that order or the agent wrote its check first itself. When no request follows a held
    /// response within the guard, the response is written anyway, so the peer's read does not hang, and the
    /// connection counts in `unpaced` instead.
    private static final class RequestFirstConnection implements StreamConnection {
        /// Longer than the agent's triggered-check pacing on a loaded host, shorter than the peer's 5 s read timeout.
        static final Duration HOLD_GUARD = Duration.ofSeconds(4);

        private final StreamConnection inner;
        private final AtomicInteger checkFirst;
        private final AtomicInteger unpaced;
        private final Duration guard;
        private final Object lock = new Object();
        private final java.io.ByteArrayOutputStream partial = new java.io.ByteArrayOutputStream();
        private byte[] held;
        private boolean requestSeen;
        private boolean responseSeen;

        RequestFirstConnection(StreamConnection inner, AtomicInteger checkFirst, AtomicInteger unpaced, Duration guard) {
            this.inner = inner;
            this.checkFirst = checkFirst;
            this.unpaced = unpaced;
            this.guard = guard;
        }

        @Override
        public InetSocketAddress localAddress() {
            return inner.localAddress();
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return inner.remoteAddress();
        }

        @Override
        public int read(ByteBuffer destination) throws IOException {
            return inner.read(destination);
        }

        @Override
        public int write(ByteBuffer source) throws IOException {
            var count = source.remaining();
            synchronized (lock) {
                var bytes = new byte[count];
                source.get(bytes);
                partial.writeBytes(bytes);
                var pending = partial.toByteArray();
                var offset = 0;
                while (pending.length - offset >= 2) {
                    var length = ((pending[offset] & 0xFF) << 8) | (pending[offset + 1] & 0xFF);
                    if (pending.length - offset - 2 < length) {
                        break;
                    }
                    var frame = java.util.Arrays.copyOfRange(pending, offset, offset + 2 + length);
                    offset += 2 + length;
                    var messageClass = StunMessage.decode(ByteBuffer.wrap(frame, 2, length).slice()).messageClass();
                    if (messageClass == StunClass.SUCCESS_RESPONSE && !responseSeen) {
                        responseSeen = true;
                        if (!requestSeen) {
                            held = frame;
                            Thread.ofVirtual().start(this::releaseLater);
                            continue;
                        }
                        // the agent's own check went out first, the order under test, without the hold
                        checkFirst.incrementAndGet();
                    }
                    writeFully(frame);
                    if (messageClass == StunClass.REQUEST) {
                        requestSeen = true;
                        if (held != null) {
                            // counted before the write: the test reads the counter once the peer has the answer
                            checkFirst.incrementAndGet();
                            writeFully(held);
                            held = null;
                        }
                    }
                }
                partial.reset();
                partial.write(pending, offset, pending.length - offset);
            }
            return count;
        }

        private void writeFully(byte[] frame) throws IOException {
            var buffer = ByteBuffer.wrap(frame);
            while (buffer.hasRemaining()) {
                inner.write(buffer);
            }
        }

        /// Writes a held response once the guard elapses with no request written, and records that it had to.
        private void releaseLater() {
            try {
                Thread.sleep(guard);
                synchronized (lock) {
                    if (held != null) {
                        writeFully(held);
                        held = null;
                        unpaced.incrementAndGet();
                    }
                }
            } catch (InterruptedException | IOException _) {
                // The connection closed first.
            }
        }

        @Override
        public boolean isOpen() {
            return inner.isOpen();
        }

        @Override
        public void shutdownOutput() throws IOException {
            inner.shutdownOutput();
        }

        @Override
        public void close() throws IOException {
            inner.close();
        }
    }

    private static StunMessage readStun(Socket socket) throws Exception {
        var in = new DataInputStream(socket.getInputStream());
        var header = new byte[20];
        in.readFully(header);
        var length = ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
        var body = new byte[length];
        in.readFully(body);
        return StunMessage.decode(ByteBuffer.allocate(20 + length).put(header).put(body).flip());
    }
}
