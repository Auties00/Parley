package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelEvent;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A UDP socket that fails one send of the data channel path, as a socket short of buffer space or a route that
/// changed under it does, over two loopback peer connections: SCTP retransmits the packet and the channel stays open.
@DisplayName("transient send failures")
@Timeout(60)
class TransientSendFailureTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// Fails the next sends of a DTLS record (first byte 20 to 63, RFC 7983) while [#failures] is positive.
    private static final class FailingStack implements NetworkStack {
        private final NetworkStack system = LoopbackOnlyStack.create();
        private final AtomicInteger failures = new AtomicInteger();
        private final AtomicInteger failed = new AtomicInteger();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = system.bindUdp(local);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return endpoint.localAddress();
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                    var first = datagram.get(datagram.position()) & 0xff;
                    if (first >= 20 && first <= 63 && failures.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
                        failed.incrementAndGet();
                        throw new IOException("No buffer space available (simulated)");
                    }
                    endpoint.send(datagram, remote);
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    return endpoint.receive(destination);
                }

                @Override
                public boolean setTrafficClass(int dscp) {
                    return endpoint.setTrafficClass(dscp);
                }

                @Override
                public void close() {
                    endpoint.close();
                }
            };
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

        @Override
        public List<InetAddress> resolve(String host) throws IOException {
            return system.resolve(host);
        }
    }

    @Test
    @DisplayName("keeps a data channel open and delivers every message when one UDP send fails")
    void oneFailedSend() throws Exception {
        var stack = new FailingStack();
        try (var a = peer(builder -> builder.networkStack(stack)); var b = peer()) {
            var channel = a.pc.createDataChannel("resilient");
            var events = new CopyOnWriteArrayList<DataChannelEvent>();
            channel.addListener(events::add);
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, _ -> true).channel();
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (channel.readyState() != DataChannelState.OPEN && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            channel.send("before");
            assertEquals(new DataChannelMessage.Text("before"), remote.receive(TIMEOUT).orElseThrow());
            stack.failures.set(1);
            channel.send("during");
            assertEquals(new DataChannelMessage.Text("during"), remote.receive(TIMEOUT).orElseThrow(),
                    "the packet the socket failed is retransmitted");
            assertEquals(1, stack.failed.get());
            channel.send("after");
            assertEquals(new DataChannelMessage.Text("after"), remote.receive(TIMEOUT).orElseThrow());
            assertEquals(DataChannelState.OPEN, channel.readyState());
            assertEquals(DataChannelState.OPEN, remote.readyState());
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
            assertTrue(events.stream().noneMatch(DataChannelEvent.Failed.class::isInstance), events::toString);
        }
    }
}
