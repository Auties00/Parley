package com.github.auties00.parley.net;

import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.github.auties00.parley.turn.TestCertificates;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLServerSocket;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.ThreadFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Exercises the JDK network stack over the loopback interface: UDP, TCP, TLS with a self-signed certificate, and
/// interface enumeration.
@DisplayName("NetworkStack.system")
class SystemNetworkStackTest {
    private static final ThreadFactory THREADS = Thread.ofVirtual().name("net-test-", 0).factory();
    private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");

    @Test
    @DisplayName("takes an interface prefix the JDK reports unknown (-1) as the address alone, never as /0")
    void unknownPrefix() {
        assertEquals(32, SystemNetworkStack.prefixLength(-1, 32));
        assertEquals(128, SystemNetworkStack.prefixLength(-1, 128));
        assertEquals(24, SystemNetworkStack.prefixLength(24, 32));
        assertEquals(64, SystemNetworkStack.prefixLength(64, 128));
        assertEquals(32, SystemNetworkStack.prefixLength(128, 32));
    }

    @Test
    @DisplayName("sends and receives datagrams between two UDP endpoints")
    void udp() throws IOException {
        var stack = NetworkStack.system(THREADS);
        try (var first = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0)); var second = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0))) {
            first.send(ByteBuffer.wrap("hello".getBytes(StandardCharsets.UTF_8)), second.localAddress());
            var buffer = ByteBuffer.allocate(100);
            var source = second.receive(buffer);
            assertEquals(first.localAddress(), source);
            assertEquals("hello", new String(buffer.array(), 0, buffer.position(), StandardCharsets.UTF_8));
        }
    }

    @Test
    @DisplayName("unblocks a receive when the endpoint closes")
    void udpCloseUnblocks() throws Exception {
        var stack = NetworkStack.system(THREADS);
        var endpoint = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0));
        var failed = new boolean[1];
        var reader = Thread.ofVirtual().start(() -> {
            try {
                endpoint.receive(ByteBuffer.allocate(10));
            } catch (IOException exception) {
                failed[0] = true;
            }
        });
        Thread.sleep(50);
        endpoint.close();
        reader.join(Duration.ofSeconds(5));
        assertTrue(failed[0]);
    }

    @Test
    @DisplayName("keeps a UDP endpoint open when a thread with its interrupt status set sends through it")
    void udpInterruptedSender() throws Exception {
        var stack = NetworkStack.system(THREADS);
        try (var first = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0)); var second = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0))) {
            var failure = new Throwable[1];
            // what Future.cancel(true), ExecutorService.shutdownNow or a structured task scope does to a sender
            var sender = Thread.ofVirtual().unstarted(() -> {
                Thread.currentThread().interrupt();
                try {
                    first.send(ByteBuffer.wrap(new byte[]{1}), second.localAddress());
                } catch (IOException exception) {
                    failure[0] = exception;
                }
                if (!Thread.currentThread().isInterrupted()) {
                    failure[0] = new AssertionError("the interrupt status was cleared");
                }
            });
            sender.start();
            sender.join(Duration.ofSeconds(5));
            assertEquals(null, failure[0]);
            first.send(ByteBuffer.wrap(new byte[]{2}), second.localAddress());
            var buffer = ByteBuffer.allocate(10);
            assertEquals(first.localAddress(), second.receive(buffer));
            assertEquals(1, buffer.get(0));
            buffer.clear();
            second.receive(buffer);
            assertEquals(2, buffer.get(0));
        }
    }

    @Test
    @DisplayName("keeps a UDP endpoint open when its reading thread is interrupted")
    void udpInterruptedReader() throws Exception {
        var stack = NetworkStack.system(THREADS);
        try (var first = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0)); var second = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0))) {
            var failure = new IOException[1];
            var reader = Thread.ofVirtual().start(() -> {
                try {
                    second.receive(ByteBuffer.allocate(10));
                } catch (IOException exception) {
                    failure[0] = exception;
                }
            });
            Thread.sleep(50);
            reader.interrupt();
            reader.join(Duration.ofSeconds(5));
            assertTrue(failure[0] instanceof java.io.InterruptedIOException, String.valueOf(failure[0]));
            first.send(ByteBuffer.wrap(new byte[]{3}), second.localAddress());
            var buffer = ByteBuffer.allocate(10);
            assertEquals(first.localAddress(), second.receive(buffer));
            assertEquals(3, buffer.get(0));
        }
    }

    @Test
    @DisplayName("parks virtual readers of many UDP endpoints without holding a carrier thread each")
    @org.junit.jupiter.api.Timeout(value = 30, threadMode = org.junit.jupiter.api.Timeout.ThreadMode.SEPARATE_THREAD)
    void manyVirtualReaders() throws Exception {
        var stack = NetworkStack.system(THREADS);
        var endpoints = new java.util.ArrayList<DatagramEndpoint>();
        try {
            // more readers than the virtual-thread scheduler compensates blocked carriers for (256 by default)
            for (var index = 0; index < 400; index++) {
                var endpoint = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0));
                endpoints.add(endpoint);
                Thread.ofVirtual().start(() -> {
                    try {
                        endpoint.receive(ByteBuffer.allocate(10));
                    } catch (IOException exception) {
                        // closed at the end of the test
                    }
                });
            }
            Thread.sleep(200);
            var ran = new java.util.concurrent.CountDownLatch(64);
            for (var index = 0; index < 64; index++) {
                Thread.ofVirtual().start(ran::countDown);
            }
            assertTrue(ran.await(5, java.util.concurrent.TimeUnit.SECONDS), "other virtual threads still run");
        } finally {
            endpoints.forEach(DatagramEndpoint::close);
        }
    }

    @Test
    @DisplayName("connects, accepts and exchanges bytes over TCP")
    void tcp() throws Exception {
        var stack = NetworkStack.system(THREADS);
        try (var listener = stack.listenTcp(new InetSocketAddress(LOOPBACK, 0))) {
            var accepted = new StreamConnection[1];
            var acceptor = Thread.ofVirtual().start(() -> {
                try {
                    accepted[0] = listener.accept();
                } catch (IOException exception) {
                    throw new AssertionError(exception);
                }
            });
            try (var client = stack.connectTcp(InetSocketAddress.createUnresolved("127.0.0.1", listener.localAddress().getPort()), Duration.ofSeconds(5))) {
                acceptor.join(Duration.ofSeconds(5));
                client.write(ByteBuffer.wrap(new byte[]{1, 2, 3}));
                var buffer = ByteBuffer.allocate(3);
                while (buffer.hasRemaining()) {
                    accepted[0].read(buffer);
                }
                assertEquals(ByteBuffer.wrap(new byte[]{1, 2, 3}), buffer.flip());
                assertEquals(listener.localAddress().getPort(), client.remoteAddress().getPort());
                accepted[0].close();
            }
        }
    }

    @Test
    @DisplayName("ends the output of a TCP connection while it keeps reading what the peer still sends")
    void tcpHalfClose() throws Exception {
        var stack = NetworkStack.system(THREADS);
        try (var listener = stack.listenTcp(new InetSocketAddress(LOOPBACK, 0))) {
            var accepted = new StreamConnection[1];
            var acceptor = Thread.ofVirtual().start(() -> {
                try {
                    accepted[0] = listener.accept();
                } catch (IOException exception) {
                    throw new AssertionError(exception);
                }
            });
            try (var client = stack.connectTcp(InetSocketAddress.createUnresolved("127.0.0.1", listener.localAddress().getPort()), Duration.ofSeconds(5))) {
                acceptor.join(Duration.ofSeconds(5));
                try (var server = accepted[0]) {
                    client.write(ByteBuffer.wrap(new byte[]{1, 2, 3}));
                    client.shutdownOutput();
                    assertThrows(IOException.class, () -> client.write(ByteBuffer.wrap(new byte[]{4})));
                    var buffer = ByteBuffer.allocate(4);
                    var read = 0;
                    while (read >= 0) {
                        read = server.read(buffer);
                    }
                    assertEquals(ByteBuffer.wrap(new byte[]{1, 2, 3}), buffer.flip(), "the bytes before the end of the stream");
                    server.write(ByteBuffer.wrap(new byte[]{5, 6}));
                    server.close();
                    var reply = ByteBuffer.allocate(3);
                    read = 0;
                    while (read >= 0) {
                        read = client.read(reply);
                    }
                    assertEquals(ByteBuffer.wrap(new byte[]{5, 6}), reply.flip(), "the peer's bytes after the half-close");
                }
            }
        }
    }

    @Test
    @DisplayName("sends close_notify and ends the output of a TLS connection while it keeps reading")
    void tlsHalfClose() throws Exception {
        var stack = NetworkStack.system(THREADS, TestCertificates.clientContext());
        try (var server = (SSLServerSocket) TestCertificates.serverContext().getServerSocketFactory().createServerSocket(0, 10, LOOPBACK)) {
            var serverRead = new byte[1][];
            var peer = Thread.ofVirtual().start(() -> {
                try (var socket = server.accept()) {
                    serverRead[0] = socket.getInputStream().readAllBytes();
                    socket.getOutputStream().write("bye".getBytes(StandardCharsets.US_ASCII));
                    socket.getOutputStream().flush();
                } catch (IOException exception) {
                    throw new java.io.UncheckedIOException(exception);
                }
            });
            try (var connection = stack.connectTls(InetSocketAddress.createUnresolved("localhost", server.getLocalPort()), "localhost", Duration.ofSeconds(10))) {
                connection.write(ByteBuffer.wrap("hello".getBytes(StandardCharsets.UTF_8)));
                connection.shutdownOutput();
                var reply = ByteBuffer.allocate(16);
                var read = 0;
                while (read >= 0) {
                    read = connection.read(reply);
                }
                assertEquals("bye", new String(reply.array(), 0, reply.position(), StandardCharsets.US_ASCII));
            }
            peer.join(Duration.ofSeconds(5));
            assertEquals("hello", new String(serverRead[0], StandardCharsets.UTF_8));
        }
    }

    @Test
    @DisplayName("runs a TLS handshake over SSLEngine and exchanges data both ways")
    void tls() throws Exception {
        var stack = NetworkStack.system(THREADS, TestCertificates.clientContext());
        try (var server = (SSLServerSocket) TestCertificates.serverContext().getServerSocketFactory().createServerSocket(0, 10, LOOPBACK)) {
            var echo = Thread.ofVirtual().start(() -> {
                try (var socket = server.accept()) {
                    var input = socket.getInputStream();
                    var output = socket.getOutputStream();
                    var bytes = input.readNBytes(5);
                    output.write(bytes);
                    output.write("!".repeat(20_000).getBytes(StandardCharsets.US_ASCII));
                    output.flush();
                    input.read();
                } catch (IOException exception) {
                    // The client closed the connection.
                }
            });
            try (var connection = stack.connectTls(InetSocketAddress.createUnresolved("localhost", server.getLocalPort()), "localhost", Duration.ofSeconds(10))) {
                connection.write(ByteBuffer.wrap("hello".getBytes(StandardCharsets.UTF_8)));
                var buffer = ByteBuffer.allocate(5 + 20_000);
                while (buffer.hasRemaining()) {
                    assertTrue(connection.read(buffer) >= 0);
                }
                assertEquals("hello", new String(buffer.array(), 0, 5, StandardCharsets.UTF_8));
                assertTrue(connection.isOpen());
            }
            echo.join(Duration.ofSeconds(5));
        }
    }

    @Test
    @DisplayName("refuses a TLS server whose certificate does not match the name")
    void tlsWrongName() throws Exception {
        var stack = NetworkStack.system(THREADS, TestCertificates.clientContext());
        try (var server = (SSLServerSocket) TestCertificates.serverContext().getServerSocketFactory().createServerSocket(0, 10, LOOPBACK)) {
            Thread.ofVirtual().start(() -> {
                try (var socket = server.accept()) {
                    socket.getInputStream().read();
                } catch (IOException exception) {
                    // The handshake fails.
                }
            });
            assertThrows(IOException.class, () -> stack.connectTls(new InetSocketAddress(LOOPBACK, server.getLocalPort()), "wrong.example", Duration.ofSeconds(10)));
        }
    }

    @Test
    @DisplayName("times out a TLS handshake the server never answers")
    void tlsTimeout() throws Exception {
        var stack = NetworkStack.system(THREADS, TestCertificates.clientContext());
        try (var listener = stack.listenTcp(new InetSocketAddress(LOOPBACK, 0))) {
            Thread.ofVirtual().start(() -> {
                try {
                    var connection = listener.accept();
                    Thread.sleep(5_000);
                    connection.close();
                } catch (IOException | InterruptedException exception) {
                    // The test is over.
                }
            });
            var start = System.nanoTime();
            assertThrows(SocketTimeoutException.class, () -> stack.connectTls(listener.localAddress(), "localhost", Duration.ofMillis(300)));
            assertTrue(System.nanoTime() - start < Duration.ofSeconds(4).toNanos());
        }
    }

    @Test
    @DisplayName("lists at least the loopback interface and validates prefixes")
    void interfaces() throws IOException {
        var addresses = NetworkStack.system(THREADS).interfaceAddresses();
        assertTrue(addresses.stream().anyMatch(NetworkInterfaceAddress::loopback));
        assertThrows(IllegalArgumentException.class, () -> new NetworkInterfaceAddress("x", LOOPBACK, 33, true, false, false));
        assertFalse(NetworkStack.system(THREADS).resolve("127.0.0.1").isEmpty());
    }

    @Test
    @DisplayName("reads the system clock monotonically")
    void clock() {
        var clock = MonotonicClock.system();
        var first = clock.nanos();
        assertTrue(clock.nanos() - first >= 0);
    }

    @Test
    @DisplayName("connects from the port of a shared listener, which keeps accepting, when the platform allows it")
    void sharedListenerPort() throws Exception {
        assumeTrue(PortSharing.supported(), "this JVM binds ports exclusively");
        var stack = NetworkStack.system(THREADS);
        try (var target = stack.listenTcp(new InetSocketAddress(LOOPBACK, 0));
             var listener = stack.listenTcp(new InetSocketAddress(LOOPBACK, 0), true);
             var outgoing = stack.connectTcp(target.localAddress(), Duration.ofSeconds(5), listener.localAddress());
             var accepted = target.accept();
             var incoming = stack.connectTcp(listener.localAddress(), Duration.ofSeconds(5));
             var acceptedIncoming = listener.accept()) {
            assertEquals(listener.localAddress(), outgoing.localAddress());
            assertEquals(listener.localAddress(), accepted.remoteAddress());
            assertEquals(incoming.localAddress(), acceptedIncoming.remoteAddress());
        }
    }

    @Test
    @DisplayName("runs a TLS handshake from a chosen local address")
    void boundTls() throws Exception {
        var context = TestCertificates.serverContext();
        try (var server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 5, LOOPBACK)) {
            var accepting = Thread.ofVirtual().start(() -> {
                try (var socket = server.accept()) {
                    socket.getOutputStream().write(42);
                    socket.getOutputStream().flush();
                    socket.getInputStream().read();
                } catch (IOException _) {
                    // The client went away.
                }
            });
            var stack = NetworkStack.system(THREADS, TestCertificates.clientContext());
            var local = new InetSocketAddress(LOOPBACK, 0);
            try (var connection = stack.connectTls(new InetSocketAddress(LOOPBACK, server.getLocalPort()), "localhost",
                    Duration.ofSeconds(5), local)) {
                var buffer = ByteBuffer.allocate(1);
                connection.read(buffer);
                assertEquals(42, buffer.get(0));
                assertEquals(LOOPBACK, connection.localAddress().getAddress());
            }
            accepting.join(Duration.ofSeconds(5));
        }
    }

    @Test
    @DisplayName("lets a stack that cannot bind its connections refuse them, and listens through listenTcp(local)")
    void defaultMethods() throws Exception {
        var calls = new java.util.concurrent.atomic.AtomicInteger();
        var system = NetworkStack.system(THREADS);
        NetworkStack minimal = new NetworkStack() {
            @Override
            public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
                return system.bindUdp(local);
            }

            @Override
            public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
                return system.connectTcp(remote, timeout);
            }

            @Override
            public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
                return system.connectTls(remote, serverName, timeout);
            }

            @Override
            public StreamListener listenTcp(InetSocketAddress local) throws IOException {
                calls.incrementAndGet();
                return system.listenTcp(local);
            }

            @Override
            public java.util.List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
                return system.interfaceAddresses();
            }

            @Override
            public ThreadFactory threadFactory() {
                return THREADS;
            }
        };
        var anywhere = new InetSocketAddress(LOOPBACK, 0);
        assertThrows(UnsupportedOperationException.class, () -> minimal.connectTcp(anywhere, Duration.ofSeconds(1), anywhere));
        assertThrows(UnsupportedOperationException.class, () -> minimal.connectTls(anywhere, "localhost", Duration.ofSeconds(1), anywhere));
        assertThrows(NullPointerException.class, () -> minimal.connectTcp(anywhere, Duration.ofSeconds(1), null));
        try (var listener = minimal.listenTcp(anywhere, true)) {
            assertEquals(1, calls.get());
            assertTrue(listener.localAddress().getPort() > 0);
        }
        assertThrows(IllegalArgumentException.class, () -> minimal.bindMulticast(new InetSocketAddress(LOOPBACK, 5353)));
        assertThrows(IllegalArgumentException.class, () -> system.bindMulticast(new InetSocketAddress(LOOPBACK, 5353)));
    }

    @Test
    @DisplayName("joins a multicast group and receives its own datagram to the group")
    void multicastGroup() throws Exception {
        var stack = NetworkStack.system(THREADS);
        var group = new InetSocketAddress(InetAddress.ofLiteral("239.255.77.77"), 0);
        DatagramEndpoint member;
        try {
            member = stack.bindMulticast(group);
        } catch (IOException exception) {
            assumeTrue(false, "no interface can join a multicast group: " + exception);
            return;
        }
        try (member) {
            var port = member.localAddress().getPort();
            assertTrue(port > 0);
            try {
                member.send(ByteBuffer.wrap(new byte[]{1, 2, 3}), new InetSocketAddress(group.getAddress(), port));
            } catch (java.net.NoRouteToHostException exception) {
                // the macOS runners join the group but have no route to send to it
                assumeTrue(false, "no route to the multicast group: " + exception);
            }
            var received = new java.util.concurrent.LinkedBlockingQueue<Integer>();
            var reader = Thread.ofVirtual().start(() -> {
                try {
                    var buffer = ByteBuffer.allocate(16);
                    member.receive(buffer);
                    received.add(buffer.position());
                } catch (IOException _) {
                    // Closed before a datagram arrived.
                }
            });
            var length = received.poll(3, java.util.concurrent.TimeUnit.SECONDS);
            if (length == null) {
                // whether the host loops multicast back is asked of the JDK's sockets, never read from the product's
                // own result: a product that turns loopback off must fail here, not skip
                assumeTrue(jdkMulticastLoops(group.getAddress()), "multicast loopback is filtered on this host (a JDK "
                        + "multicast socket did not receive its own datagram either)");
            }
            assertEquals(3, length, "a datagram sent to the joined group did not loop back, although a JDK multicast "
                    + "socket on this host receives its own");
            reader.join(Duration.ofSeconds(1));
        }
    }

    /// {@return whether a JDK multicast socket that joins `group` on its default interface receives a datagram it
    /// sends to the group, with loopback left on}
    private static boolean jdkMulticastLoops(InetAddress group) {
        try (var socket = new java.net.MulticastSocket(0)) {
            socket.setOption(java.net.StandardSocketOptions.IP_MULTICAST_LOOP, true);
            socket.joinGroup(new InetSocketAddress(group, 0), null);
            socket.setSoTimeout(2000);
            var probe = new byte[]{7, 7, 7};
            socket.send(new java.net.DatagramPacket(probe, probe.length, group, socket.getLocalPort()));
            var packet = new java.net.DatagramPacket(new byte[16], 16);
            socket.receive(packet);
            return packet.getLength() == 3;
        } catch (IOException exception) {
            return false;
        }
    }
}
