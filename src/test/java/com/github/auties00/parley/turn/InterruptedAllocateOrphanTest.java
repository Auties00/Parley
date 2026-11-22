package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/// Checks that [TurnClient#close()] deletes, with a zero-lifetime Refresh, the allocation the server granted to an
/// Allocate that an interrupt abandoned before its (lost) success response arrived, so that it does not outlive the
/// client on the server.
@DisplayName("an Allocate abandoned by an interrupt")
@Timeout(60)
class InterruptedAllocateOrphanTest {
    /// The STUN message type of an Allocate success response.
    private static final int ALLOCATE_SUCCESS = 0x0103;

    /// A system stack whose UDP endpoints never deliver an Allocate success response, as on a lossy path.
    private static final class LossyStack implements NetworkStack {
        private final NetworkStack delegate = NetworkStack.system(Thread.ofVirtual().name("orphan-", 0).factory());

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
                    endpoint.send(datagram, remote);
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    while (true) {
                        var start = destination.position();
                        var source = endpoint.receive(destination);
                        if (destination.position() - start >= 2
                                && (destination.getShort(start) & 0xFFFF) == ALLOCATE_SUCCESS) {
                            destination.position(start);
                            continue;
                        }
                        return source;
                    }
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
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return delegate.interfaceAddresses();
        }

        @Override
        public List<InetAddress> resolve(String hostName) throws IOException {
            return delegate.resolve(hostName);
        }

        @Override
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }

    @Test
    @DisplayName("is deleted on the server once the client closes")
    void deletedOnClose() throws Exception {
        try (var server = TestTurnServer.start()) {
            var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), new LossyStack(),
                    MonotonicClock.system(), Duration.ofSeconds(5));
            var outcome = new AtomicReference<Object>();
            var allocating = Thread.ofVirtual().start(() -> {
                try {
                    outcome.set(client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(20)));
                } catch (Throwable failure) {
                    outcome.set(failure);
                }
            });
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (server.activeAllocations() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(1, server.activeAllocations(), "the server never granted the allocation");
            allocating.interrupt();
            allocating.join();
            assertInstanceOf(InterruptedException.class, outcome.get());
            client.close();
            deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            while (server.activeAllocations() != 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(0, server.activeAllocations(),
                    "the allocation the server granted on the closed client's 5-tuple was never deleted");
        }
    }
}
