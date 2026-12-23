package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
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
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [UdpPath] used on its own: opened through a stack or a runtime, connected to a fixed peer, strict without latching,
/// following confirmed sources with it, and reporting the failure of its socket.
@DisplayName("UdpPath used on its own")
@Timeout(30)
class UdpPathPublicTest {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    private static void await(java.util.function.BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out");
            }
            Thread.sleep(5);
        }
    }

    @Test
    @DisplayName("delivers only the named peer's datagrams without latching, and sends nothing before a peer is named")
    void strict() throws Exception {
        var stack = NetworkStack.system(Thread.ofVirtual().factory());
        try (var path = UdpPath.open(stack, new InetSocketAddress(LOOPBACK, 0), false);
             var peer = UdpPath.open(stack, new InetSocketAddress(LOOPBACK, 0), false);
             var stranger = UdpPath.open(stack, new InetSocketAddress(LOOPBACK, 0), false)) {
            assertTrue(path.remoteAddress().isEmpty());
            assertThrows(IllegalStateException.class, () -> path.send(ByteBuffer.allocate(1)));
            assertThrows(IllegalArgumentException.class,
                    () -> path.connect(InetSocketAddress.createUnresolved("example.invalid", 9)));
            var received = new CopyOnWriteArrayList<Byte>();
            path.setReceiver((packet, _) -> received.add(packet.get(packet.position())));
            path.connect(peer.localAddress());
            peer.connect(path.localAddress());
            stranger.connect(path.localAddress());
            stranger.send(ByteBuffer.wrap(new byte[]{2}));
            peer.send(ByteBuffer.wrap(new byte[]{1}));
            await(() -> !received.isEmpty());
            Thread.sleep(100);
            assertEquals(List.of((byte) 1), received);
            assertEquals(peer.localAddress(), path.remoteAddress().orElseThrow());
        }
    }

    @Test
    @DisplayName("moves the remote address only to a source a receiver confirms, under latching")
    void latching() throws Exception {
        var runtime = ParleyRuntime.builder().networkStack(NetworkStack.system(Thread.ofVirtual().factory())).build();
        try (var path = UdpPath.open(runtime, new InetSocketAddress(LOOPBACK, 0), true);
             var genuine = UdpPath.open(runtime, new InetSocketAddress(LOOPBACK, 0), false);
             var spoofer = UdpPath.open(runtime, new InetSocketAddress(LOOPBACK, 0), false)) {
            var signalled = new InetSocketAddress(LOOPBACK, 9);
            path.connect(signalled);
            var seen = new CopyOnWriteArrayList<Byte>();
            path.setReceiver((packet, _) -> {
                var marker = packet.get(packet.position());
                seen.add(marker);
                // only the genuine peer's datagrams authenticate
                if (marker == 1) {
                    path.confirmSource();
                }
            });
            spoofer.connect(path.localAddress());
            spoofer.send(ByteBuffer.wrap(new byte[]{9}));
            await(() -> seen.contains((byte) 9));
            assertEquals(signalled, path.remoteAddress().orElseThrow(), "an unconfirmed source moved the path");
            genuine.connect(path.localAddress());
            genuine.send(ByteBuffer.wrap(new byte[]{1}));
            await(() -> seen.contains((byte) 1));
            assertEquals(genuine.localAddress(), path.remoteAddress().orElseThrow());
            // a confirmation outside a delivery moves nothing
            path.confirmSource();
            assertEquals(genuine.localAddress(), path.remoteAddress().orElseThrow());
        }
    }

    @Test
    @DisplayName("tells each failure listener once when the socket fails, one added after the failure at once")
    void failure() throws Exception {
        var failing = new FailingStack();
        try (var path = UdpPath.open(failing, new InetSocketAddress(LOOPBACK, 0), false)) {
            var told = new CopyOnWriteArrayList<IOException>();
            var first = new CountDownLatch(1);
            path.addFailureListener(exception -> {
                told.add(exception);
                first.countDown();
            });
            var removed = new AtomicReference<IOException>();
            java.util.function.Consumer<IOException> unwanted = removed::set;
            path.addFailureListener(unwanted);
            assertTrue(path.removeFailureListener(unwanted));
            path.addFailureListener(_ -> {
                throw new IllegalStateException("a listener that fails stops no other");
            });
            failing.fail();
            assertTrue(first.await(5, TimeUnit.SECONDS));
            await(path::isClosed);
            assertSame(told.getFirst(), path.failure().orElseThrow());
            var late = new AtomicReference<IOException>();
            path.addFailureListener(late::set);
            assertSame(told.getFirst(), late.get(), "a listener added after the failure was not told");
            assertEquals(1, told.size(), "the first listener was told twice");
            assertEquals(null, removed.get(), "a removed listener was told");
            assertFalse(path.removeFailureListener(late::set));
        }
    }

    @Test
    @DisplayName("tells every failure listener, so an assembly and a media transport over the path both follow it")
    void failureReachesEveryLayer() throws Exception {
        var failing = new FailingStack();
        var runtime = ParleyRuntime.builder().networkStack(failing).build();
        try (var assembly = TransportAssembly.create(runtime)) {
            var path = assembly.udp(new InetSocketAddress(LOOPBACK, 0), false);
            var events = new CopyOnWriteArrayList<MediaTransportEvent>();
            assembly.add("media", MediaTransport.builder().eventListener(events::add).buildOver(path));
            assertEquals(TransportAssembly.State.CONNECTED, assembly.state());
            failing.fail();
            await(() -> assembly.state() == TransportAssembly.State.FAILED);
            await(() -> events.stream().anyMatch(event -> event instanceof MediaTransportEvent.Failed(
                    MediaTransportFailure.PathFailed _)));
        }
    }

    /// A stack whose one endpoint fails its blocked receive on demand.
    private static final class FailingStack implements NetworkStack {
        private final CountDownLatch failed = new CountDownLatch(1);

        void fail() {
            failed.countDown();
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) {
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return new InetSocketAddress(LOOPBACK, 4000);
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) {
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    try {
                        failed.await();
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                    throw new IOException("the network went away");
                }

                @Override
                public void close() {
                    failed.countDown();
                }
            };
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) {
            throw new UnsupportedOperationException();
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) {
            throw new UnsupportedOperationException();
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            return List.of();
        }

        @Override
        public java.util.concurrent.ThreadFactory threadFactory() {
            return Thread.ofVirtual().factory();
        }
    }
}
