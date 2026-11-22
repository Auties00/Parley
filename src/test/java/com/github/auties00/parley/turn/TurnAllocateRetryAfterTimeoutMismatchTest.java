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
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// An Allocate whose success response is lost leaves an allocation on the server for the client's 5-tuple, which
/// answers any new Allocate there 437 Allocation Mismatch (RFC 8656 section 7.2, step 2); a retried
/// [TurnClient#allocate(TurnAllocationOptions,Duration)] deletes that orphan first and succeeds.
@DisplayName("TURN Allocate retried after a timed-out Allocate")
@Timeout(60)
class TurnAllocateRetryAfterTimeoutMismatchTest {
    /// The STUN message type of an Allocate success response.
    private static final int ALLOCATE_SUCCESS = 0x0103;

    /// A system stack whose UDP endpoints drop Allocate success responses while [#lossy] is set.
    private static final class LossyStack implements NetworkStack {
        private final NetworkStack delegate = NetworkStack.system(Thread.ofVirtual().factory());
        private final AtomicBoolean lossy = new AtomicBoolean(true);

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
                        if (lossy.get() && destination.position() - start >= 2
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
    @DisplayName("a second allocate on the client succeeds once the network recovers")
    void retrySucceeds() throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = new LossyStack();
            try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                assertThrows(IOException.class, () -> client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(2)));
                assertEquals(1, server.activeAllocations(), "the server never granted the first Allocate");
                stack.lossy.set(false);
                var allocation = assertDoesNotThrow(() -> client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5)),
                        "the retried Allocate failed although the network recovered");
                assertEquals(1, server.activeAllocations());
                allocation.close();
            }
        }
    }
}
