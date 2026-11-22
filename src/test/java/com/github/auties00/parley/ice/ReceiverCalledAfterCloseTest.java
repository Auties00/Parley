package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the promise of [com.github.auties00.parley.net.DatagramTransport#close()] that no receiver call starts
/// after it returns, for an ICE agent's UDP reader that already holds a datagram when the agent closes.
@DisplayName("IceAgent receiver after close")
@Timeout(60)
class ReceiverCalledAfterCloseTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    /// A stack whose UDP readers stall, once armed, right after receiving an application datagram, as a reader
    /// thread descheduled between its receive and its delivery would.
    private static final class StallingStack implements NetworkStack {
        private final MemoryNetworkStack delegate;
        final AtomicBoolean armed = new AtomicBoolean();
        final CountDownLatch stalled = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);

        StallingStack(MemoryNetworkStack delegate) {
            this.delegate = delegate;
        }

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
                    var start = destination.position();
                    var source = endpoint.receive(destination);
                    var view = destination.duplicate().flip().position(start);
                    if (!StunMessage.isStun(view) && armed.compareAndSet(true, false)) {
                        stalled.countDown();
                        try {
                            release.await(10, TimeUnit.SECONDS);
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    return source;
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
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            return delegate.interfaceAddresses();
        }

        @Override
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }

    @Test
    @DisplayName("starts no receiver call after close() returned")
    void noReceiverCallAfterClose() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var stalling = new StallingStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))));
        var closeReturned = new AtomicBoolean();
        var callsAfterClose = new AtomicInteger();
        var calls = new AtomicInteger();
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(stalling).tcpCandidates(false).role(IceRole.CONTROLLED)
                .receiver((packet, arrival) -> {
                    calls.incrementAndGet();
                    if (closeReturned.get()) {
                        callsAfterClose.incrementAndGet();
                    }
                });
        try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(10));
            stalling.armed.set(true);
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (stalling.stalled.getCount() > 0 && System.nanoTime() < deadline) {
                peers.first.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 0x60, 0, 1}));
                stalling.stalled.await(50, TimeUnit.MILLISECONDS);
            }
            assertEquals(0, stalling.stalled.getCount(), "the reader never received an application datagram");
            peers.second.close();
            closeReturned.set(true);
            stalling.release.countDown();
            Thread.sleep(500);
            assertEquals(0, callsAfterClose.get(), "the receiver was called after close() returned");
        }
    }
}
