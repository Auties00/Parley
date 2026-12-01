package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the transports a rolled-back local offer started: RFC 9429 section 4.1.10.2 has a rollback discard what the
/// abandoned description allocated, so they close, leave the statistics and the aggregate gathering state, which
/// webrtc-pc reports `new` when no transport is left. The real-stack case counts the UDP sockets the agents bind on a
/// loopback stack that records each endpoint's close.
@DisplayName("transports of a rolled-back offer")
class RollbackTransportsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @DisplayName("closes the transport a first offer started and reports the gathering state new")
    void firstOffer() throws Exception {
        var stack = new RecordingStack();
        try (var pc = PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(stack)
                .build())) {
            pc.addTrack(LocalTrack.audio("mic"), List.of("s"));
            pc.setLocalDescription(pc.createOffer());
            assertTrue(pc.awaitIceGatheringComplete(TIMEOUT));
            assertEquals(1, pc.getStats().all(TransportStats.class).size());
            assertFalse(stack.endpoints.isEmpty(), "the offer's agent bound sockets");
            pc.setLocalDescription(JsepDescription.rollback());
            assertEquals(IceGatheringState.NEW, pc.iceGatheringState());
            assertFalse(pc.awaitIceGatheringComplete(Duration.ZERO));
            assertEquals(List.of(), pc.getStats().all(TransportStats.class));
            assertEquals(List.of(), pc.getStats().all(IceCandidateStats.class));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (stack.endpoints.stream().anyMatch(endpoint -> !endpoint.closed) && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(stack.endpoints.stream().allMatch(endpoint -> endpoint.closed), "every socket is closed");
            var bound = stack.endpoints.size();
            pc.setLocalDescription(pc.createOffer());
            assertTrue(pc.awaitIceGatheringComplete(TIMEOUT));
            assertEquals(1, pc.getStats().all(TransportStats.class).size(), "the next offer runs one transport");
            assertTrue(stack.endpoints.size() > bound, "the next offer gathers on new sockets");
        }
    }

    @Test
    @DisplayName("asks the backend to discard only the transports the rolled-back offer added")
    void onlyNewTransports() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        Peers.negotiate(a, b);
        var negotiated = a.backend().last().transports().stream().map(Negotiated.Transport::id).toList();
        a.pc().addTrack(LocalTrack.video("cam"), List.of());
        a.pc().setLocalDescription(a.pc().createOffer());
        a.pc().setLocalDescription(JsepDescription.rollback());
        assertTrue(a.backend().discardedTransports.stream().noneMatch(negotiated::contains),
                a.backend().discardedTransports.toString());
        var c = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        c.pc().addTrack(LocalTrack.audio("mic"), List.of());
        c.pc().setLocalDescription(c.pc().createOffer());
        c.pc().setLocalDescription(JsepDescription.rollback());
        assertEquals(1, c.backend().discardedTransports.size(), c.backend().discardedTransports.toString());
        c.backend().listener.onGatheringState(c.backend().discardedTransports.getFirst(), IceGatheringState.COMPLETE);
        assertEquals(IceGatheringState.NEW, c.pc().iceGatheringState(), "a late event of the dropped transport");
    }

    /// A loopback stack that records every UDP endpoint it binds and whether it was closed.
    private static final class RecordingStack extends ForwardingStack {
        final List<RecordingEndpoint> endpoints = new CopyOnWriteArrayList<>();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = new RecordingEndpoint(super.bindUdp(local));
            endpoints.add(endpoint);
            return endpoint;
        }
    }

    /// The loopback stack, open for a subclass to override one method.
    private static class ForwardingStack implements com.github.auties00.parley.net.NetworkStack {
        private final LoopbackStack delegate = new LoopbackStack();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return delegate.bindUdp(local);
        }

        @Override
        public com.github.auties00.parley.net.StreamConnection connectTcp(InetSocketAddress remote, Duration timeout)
                throws IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public com.github.auties00.parley.net.StreamConnection connectTls(InetSocketAddress remote, String serverName,
                                                                          Duration timeout) throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public com.github.auties00.parley.net.StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public List<com.github.auties00.parley.net.NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return delegate.interfaceAddresses();
        }

        @Override
        public List<java.net.InetAddress> resolve(String hostName) throws IOException {
            return delegate.resolve(hostName);
        }

        @Override
        public java.util.concurrent.ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }

    /// A UDP endpoint that records its close.
    private static final class RecordingEndpoint implements DatagramEndpoint {
        private final DatagramEndpoint delegate;
        volatile boolean closed;

        RecordingEndpoint(DatagramEndpoint delegate) {
            this.delegate = delegate;
        }

        @Override
        public InetSocketAddress localAddress() {
            return delegate.localAddress();
        }

        @Override
        public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
            delegate.send(datagram, remote);
        }

        @Override
        public InetSocketAddress receive(ByteBuffer destination) throws IOException {
            return delegate.receive(destination);
        }

        @Override
        public boolean setTrafficClass(int dscp) {
            return delegate.setTrafficClass(dscp);
        }

        @Override
        public void close() {
            closed = true;
            delegate.close();
        }
    }
}
