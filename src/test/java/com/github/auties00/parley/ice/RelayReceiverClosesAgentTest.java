package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A packet receiver runs on the reading thread of the socket the datagram came from, for a relayed pair the reader of
/// a TURN client, and holds the agent's receive lock. A TURN client's close waits for its reader, so a close made by
/// such a receiver that also waited for the TURN clients would wait for its own thread, and for the reader of every
/// other TURN client waiting for the receive lock behind it.
@DisplayName("closing an ICE agent from a receiver call of a relayed datagram")
@Timeout(60)
class RelayReceiverClosesAgentTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    @Test
    @DisplayName("returns, and the TURN allocation is deleted afterwards")
    void closeFromRelayReader() throws Exception {
        try (var server = TestTurnServer.start()) {
            var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)), Optional.of(TestTurnServer.USERNAME),
                    Optional.of(TestTurnServer.PASSWORD));
            var agent = new AtomicReference<IceAgent>();
            var closed = new CountDownLatch(1);
            var relayed = IceTestPeers.loopbackBuilder()
                    .networkStack(NetworkStack.system(Thread.ofVirtual().name("relay-", 0).factory()))
                    .iceServers(List.of(turn))
                    .transportPolicy(IceTransportPolicy.RELAY)
                    .tcpCandidates(false)
                    .role(IceRole.CONTROLLING)
                    .receiver((packet, arrival) -> {
                        agent.get().close();
                        closed.countDown();
                    });
            try (var peers = new IceTestPeers(relayed, IceTestPeers.loopbackBuilder().tcpCandidates(false)
                    .role(IceRole.CONTROLLED), _ -> true, _ -> true)) {
                agent.set(peers.first);
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                assertEquals(IceCandidateType.RELAY, peers.first.selectedPair().orElseThrow().local().type());
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (closed.getCount() > 0 && System.nanoTime() < deadline) {
                    peers.second.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 0x60, 0, 1}));
                    closed.await(50, TimeUnit.MILLISECONDS);
                }
                assertEquals(0, closed.getCount(), "the receiver's close did not return");
                var deleted = System.nanoTime() + TIMEOUT.toNanos();
                while (server.activeAllocations() > 0 && System.nanoTime() < deleted) {
                    Thread.sleep(20);
                }
                assertEquals(0, server.activeAllocations(), "the allocation was not deleted after the close");
            }
        }
    }

    @Test
    @DisplayName("returns when the factory refuses the closing threads and another relay reader waits for the lock")
    void closeFromRelayReaderWithRefusedClosers() throws Exception {
        try (var server1 = TestTurnServer.start(); var server2 = TestTurnServer.start()) {
            var turns = List.of(server1, server2).stream()
                    .map(server -> new IceServer(List.of(server.turnUri(TurnTransport.UDP)),
                            Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD)))
                    .toList();
            var refuse = new AtomicBoolean();
            var readers = new CopyOnWriteArrayList<Thread>();
            var shortLived = Thread.ofVirtual().name("short-", 0).factory();
            // platform readers, so one waiting for the receive lock is told apart from one blocked in a receive
            var runtime = ParleyRuntime.builder()
                    .threads(ParleyThreadRole.SHORT_LIVED, task -> refuse.get() ? null : shortLived.newThread(task))
                    .threads(ParleyThreadRole.READER, task -> {
                        var thread = Thread.ofPlatform().daemon().name("relay-reader").unstarted(task);
                        readers.add(thread);
                        return thread;
                    })
                    .build();
            var agent = new AtomicReference<IceAgent>();
            var receiving = new AtomicReference<Thread>();
            var inReceiver = new CountDownLatch(1);
            var proceed = new CountDownLatch(1);
            var closed = new CountDownLatch(1);
            var relayed = IceTestPeers.loopbackBuilder()
                    .runtime(runtime)
                    .iceServers(turns)
                    .transportPolicy(IceTransportPolicy.RELAY)
                    .tcpCandidates(false)
                    .role(IceRole.CONTROLLING)
                    .receiver((packet, arrival) -> {
                        if (!receiving.compareAndSet(null, Thread.currentThread())) {
                            return;
                        }
                        inReceiver.countDown();
                        try {
                            proceed.await(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                        refuse.set(true);
                        agent.get().close();
                        closed.countDown();
                    });
            var peerStack = new RecordingStack();
            try (var peers = new IceTestPeers(relayed, IceTestPeers.loopbackBuilder().tcpCandidates(false)
                    .networkStack(peerStack).role(IceRole.CONTROLLED), _ -> true, _ -> true)) {
                agent.set(peers.first);
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                var selected = peers.first.selectedPair().orElseThrow().local();
                assertEquals(IceCandidateType.RELAY, selected.type());
                var other = peers.first.localCandidates().stream()
                        .filter(candidate -> candidate.type() == IceCandidateType.RELAY)
                        .filter(candidate -> !candidate.socketAddress().equals(selected.socketAddress()))
                        .findFirst()
                        .orElseThrow()
                        .socketAddress()
                        .orElseThrow();
                // the other relay forwards the peer's datagrams once the agent checked a pair through it
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while ((server1.permissionRequests() == 0 || server2.permissionRequests() == 0)
                        && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                while (inReceiver.getCount() > 0 && System.nanoTime() < deadline) {
                    peers.second.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 0x60, 0, 1}));
                    inReceiver.await(50, TimeUnit.MILLISECONDS);
                }
                assertEquals(0, inReceiver.getCount(), "no datagram reached the receiver");
                // the other relay's reader takes a datagram from the peer's host socket and waits for the receive lock
                // the receiver holds
                var waiting = false;
                while (!waiting && System.nanoTime() < deadline) {
                    for (var endpoint : peerStack.endpoints) {
                        try {
                            endpoint.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 0x60, 0, 2}), other);
                        } catch (IOException exception) {
                            // An endpoint of another family cannot reach the relay.
                        }
                    }
                    Thread.sleep(50);
                    waiting = waitingForLock(readers, receiving.get()) && waitingForLock(readers, receiving.get());
                }
                assertTrue(waiting, "no other relay reader waited for the receive lock");
                proceed.countDown();
                assertTrue(closed.await(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS),
                        "the receiver's close, closing the TURN clients itself, did not return");
            } finally {
                proceed.countDown();
            }
        }
    }

    /// {@return whether a reader other than `receiving` is waiting for a lock, which a platform reader blocked in a
    /// receive never is}
    private static boolean waitingForLock(List<Thread> readers, Thread receiving) {
        return readers.stream().filter(thread -> thread != receiving).map(Thread::getState)
                .anyMatch(state -> state == Thread.State.BLOCKED || state == Thread.State.WAITING
                        || state == Thread.State.TIMED_WAITING);
    }

    /// The system stack, recording the UDP endpoints it binds so the test can send from the peer's host socket.
    private static final class RecordingStack implements NetworkStack {
        private final NetworkStack system = NetworkStack.system(Thread.ofVirtual().name("peer-", 0).factory());
        final List<DatagramEndpoint> endpoints = new CopyOnWriteArrayList<>();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = system.bindUdp(local);
            endpoints.add(endpoint);
            return endpoint;
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return system.connectTcp(remote, timeout);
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
}
