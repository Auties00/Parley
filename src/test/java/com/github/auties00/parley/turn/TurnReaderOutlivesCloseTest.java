package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [TurnClient#close()] closes the connection, which ends the reading thread; but a socket closed while its reader is
/// blocked on it is released by that reader once it wakes (the JDK's datagram channel does so for a virtual thread),
/// so a close that does not wait for the reader returns with the socket and the thread still alive. The stack here
/// makes the reader take a while to leave a receive the close ended, so such a close is caught every time.
@DisplayName("TurnClient.close() and its reading thread")
@Timeout(30)
class TurnReaderOutlivesCloseTest {
    /// How long a reader takes to leave a receive that a close ended.
    private static final Duration SLOW_RELEASE = Duration.ofMillis(300);

    /// The JDK stack, recording the threads of its factory, whose datagram readers leave a receive that a close
    /// ended only after [#SLOW_RELEASE].
    private static final class SlowReleaseStack implements NetworkStack {
        final List<Thread> threads = new CopyOnWriteArrayList<>();
        private final ThreadFactory factory;
        private final NetworkStack delegate;

        SlowReleaseStack() {
            var base = Thread.ofVirtual().name("turn-tracked-", 0).factory();
            this.factory = runnable -> {
                var thread = base.newThread(runnable);
                threads.add(thread);
                return thread;
            };
            this.delegate = NetworkStack.system(factory);
        }

        List<Thread> alive() {
            return threads.stream().filter(Thread::isAlive).toList();
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = delegate.bindUdp(local);
            return new DatagramEndpoint() {
                private volatile boolean closed;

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
                    try {
                        return endpoint.receive(destination);
                    } catch (IOException exception) {
                        if (closed) {
                            try {
                                Thread.sleep(SLOW_RELEASE);
                            } catch (InterruptedException interrupted) {
                                Thread.currentThread().interrupt();
                            }
                        }
                        throw exception;
                    }
                }

                @Override
                public void close() {
                    closed = true;
                    endpoint.close();
                }
            };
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
            return delegate.interfaceAddresses();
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
    @DisplayName("returns only once the reading and refresh threads ended")
    void closeAwaitsThreads() throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = new SlowReleaseStack();
            var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5));
            client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
            assertTrue(stack.threads.size() >= 2, "no reading and refresh threads: " + stack.threads);
            client.close();
            var alive = stack.alive();
            assertTrue(alive.isEmpty(), "close returned with threads still running: " + alive);
        }
    }

    @Test
    @DisplayName("returns only once the writer thread of a TCP connection ended")
    void closeAwaitsStreamWriter() throws Exception {
        try (var server = TestTurnServer.start()) {
            var writers = new CopyOnWriteArrayList<Thread>();
            // a platform thread, which the writer uses as it is, staying alive a while after the writer's body returned
            var runtime = ParleyRuntime.builder()
                    .threads(ParleyThreadRole.WRITER, task -> {
                        var thread = Thread.ofPlatform().daemon().unstarted(() -> {
                            try {
                                task.run();
                            } finally {
                                try {
                                    Thread.sleep(SLOW_RELEASE);
                                } catch (InterruptedException exception) {
                                    Thread.currentThread().interrupt();
                                }
                            }
                        });
                        writers.add(thread);
                        return thread;
                    })
                    .build();
            var client = TurnClient.connect(server.turnServer(TurnTransport.TCP), server.credentials(), runtime,
                    Duration.ofSeconds(5));
            client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
            assertTrue(!writers.isEmpty(), "no writer thread");
            client.close();
            assertTrue(writers.stream().noneMatch(Thread::isAlive), "close returned with the writer still running");
        }
    }

    @Test
    @DisplayName("returns when a call of the data receiver closes the client")
    void closeFromReader() throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = new SlowReleaseStack();
            var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5));
            var closed = new CountDownLatch(1);
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((peer, data, arrival) -> {
                client.close();
                closed.countDown();
            }), Duration.ofSeconds(5));
            try (var peer = DatagramChannel.open()) {
                peer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                var peerAddress = (InetSocketAddress) peer.getLocalAddress();
                allocation.createPermission(peerAddress.getAddress(), Duration.ofSeconds(5));
                var relayed = allocation.relayedAddress();
                var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
                while (closed.getCount() > 0 && System.nanoTime() < deadline) {
                    peer.send(ByteBuffer.wrap(new byte[]{1, 2, 3}), relayed);
                    closed.await(50, TimeUnit.MILLISECONDS);
                }
            }
            assertEquals(0, closed.getCount(), "the receiver's close did not return");
        }
    }
}
