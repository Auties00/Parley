package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import javax.net.ssl.SSLServerSocket;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Drives the TURN client over TCP and TLS against scripted servers that misbehave the way real relays and load
/// balancers do: one that stops reading, one that redirects and hangs up, one that answers an Allocate while the
/// client closes.
@DisplayName("TurnClient over streams")
@Timeout(60)
class TurnStreamTest {
    private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");

    private static StunMessage readStun(Socket socket) throws Exception {
        var in = new DataInputStream(socket.getInputStream());
        var header = new byte[20];
        in.readFully(header);
        var length = ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
        var body = new byte[length];
        in.readFully(body);
        return StunMessage.decode(ByteBuffer.allocate(20 + length).put(header).put(body).flip());
    }

    private static void write(Socket socket, ByteBuffer message) throws IOException {
        var bytes = new byte[message.remaining()];
        message.get(bytes);
        socket.getOutputStream().write(bytes);
        socket.getOutputStream().flush();
    }

    private static ByteBuffer allocated(StunMessage request) {
        return request.successResponse(List.of(
                new StunAttribute.XorRelayedAddress(new InetSocketAddress(LOOPBACK, 50000)),
                new StunAttribute.Lifetime(Duration.ofMinutes(10)))).encode(true);
    }

    private static TurnClient connect(int port) throws IOException {
        return TurnClient.connect(new TurnServer("127.0.0.1", port, TurnTransport.TCP), new TurnCredentials("u", "p"),
                NetworkStack.system(Thread.ofVirtual().factory()), MonotonicClock.system(), Duration.ofSeconds(3));
    }

    @Test
    @DisplayName("returns from close() and frees a blocked sender when the server stopped reading")
    void closeWithStalledServer() throws Exception {
        try (var server = new ServerSocket(0, 50, LOOPBACK)) {
            var accepted = new CompletableFuture<Socket>();
            Thread.ofVirtual().start(() -> {
                try {
                    var socket = server.accept();
                    socket.setReceiveBufferSize(4096);
                    write(socket, allocated(readStun(socket)));
                    // the relay stalls: it never reads again
                    accepted.complete(socket);
                } catch (Exception exception) {
                    accepted.completeExceptionally(exception);
                }
            });
            var client = connect(server.getLocalPort());
            var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(3));
            var peer = new InetSocketAddress(InetAddress.ofLiteral("10.0.0.1"), 4000);
            var senderEnded = new CountDownLatch(1);
            var sender = Thread.ofVirtual().start(() -> {
                try {
                    var datagram = ByteBuffer.allocate(1200);
                    while (true) {
                        try {
                            allocation.send(datagram.clear(), peer);
                        } catch (IOException exception) {
                            if (!allocation.isActive()) {
                                return;
                            }
                        }
                    }
                } finally {
                    senderEnded.countDown();
                }
            });
            Thread.sleep(1500);
            var start = System.nanoTime();
            var closer = Thread.ofVirtual().start(client::close);
            closer.join(Duration.ofSeconds(10));
            assertFalse(closer.isAlive(), "close() returned");
            assertTrue(System.nanoTime() - start < Duration.ofSeconds(5).toNanos());
            assertTrue(senderEnded.await(5, TimeUnit.SECONDS), "the sender ended");
            assertFalse(sender.isAlive());
            accepted.get(5, TimeUnit.SECONDS).close();
        }
    }

    @Test
    @DisplayName("follows a 300 Try Alternate from a server that closes its connection right after answering")
    void redirectThenHangUp() throws Exception {
        try (var first = new ServerSocket(0, 50, LOOPBACK); var second = new ServerSocket(0, 50, LOOPBACK)) {
            var alternate = new InetSocketAddress(LOOPBACK, second.getLocalPort());
            Thread.ofVirtual().start(() -> {
                try (var socket = first.accept()) {
                    write(socket, readStun(socket).errorResponse(300, "Try Alternate",
                            List.of(new StunAttribute.AlternateServer(alternate))).encode(true));
                } catch (Exception exception) {
                    // the client went away
                }
            });
            var received = new AtomicReference<StunMethod>();
            Thread.ofVirtual().start(() -> {
                try (var socket = second.accept()) {
                    var request = readStun(socket);
                    received.set(request.method());
                    write(socket, allocated(request));
                    Thread.sleep(5000);
                } catch (Exception exception) {
                    // the client closed
                }
            });
            try (var client = connect(first.getLocalPort())) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                assertEquals(new InetSocketAddress(LOOPBACK, 50000), allocation.relayedAddress());
                assertEquals(StunMethod.ALLOCATE, received.get());
                assertEquals(alternate, client.serverAddress());
            }
        }
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "closing thread interrupted: {0}")
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    @DisplayName("deletes an allocation the server grants while close() runs, even on an interrupted thread")
    void closeDuringAllocate(boolean interrupted) throws Exception {
        try (var server = new ServerSocket(0, 50, LOOPBACK)) {
            var allocateReceived = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var afterGrant = new CompletableFuture<StunMessage>();
            Thread.ofVirtual().start(() -> {
                try (var socket = server.accept()) {
                    var request = readStun(socket);
                    allocateReceived.countDown();
                    release.await();
                    write(socket, allocated(request));
                    afterGrant.complete(readStun(socket));
                } catch (Exception exception) {
                    afterGrant.completeExceptionally(exception);
                }
            });
            var client = connect(server.getLocalPort());
            var outcome = new CompletableFuture<TurnAllocation>();
            Thread.ofVirtual().start(() -> {
                try {
                    outcome.complete(client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5)));
                } catch (Exception exception) {
                    outcome.completeExceptionally(exception);
                }
            });
            assertTrue(allocateReceived.await(5, TimeUnit.SECONDS));
            var stillInterrupted = new java.util.concurrent.atomic.AtomicBoolean();
            var closer = Thread.ofVirtual().start(() -> {
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
                client.close();
                stillInterrupted.set(Thread.currentThread().isInterrupted());
            });
            Thread.sleep(100);
            // the grant arrives while close() runs
            release.countDown();
            closer.join(Duration.ofSeconds(5));
            assertFalse(closer.isAlive());
            assertEquals(interrupted, stillInterrupted.get(), "close() changed the caller's interrupt status");
            var next = afterGrant.get(5, TimeUnit.SECONDS);
            assertEquals(StunMethod.REFRESH, next.method());
            assertEquals(Duration.ZERO, next.attribute(StunAttribute.Lifetime.class).orElseThrow().lifetime());
            var failure = assertInstanceOf(java.util.concurrent.ExecutionException.class,
                    org.junit.jupiter.api.Assertions.assertThrows(Exception.class, () -> outcome.get(5, TimeUnit.SECONDS)));
            assertInstanceOf(IOException.class, failure.getCause());
        }
    }

    @Test
    @DisplayName("returns from closing a TLS connection whose writer is blocked on a server that stopped reading")
    void tlsCloseWithStalledWriter() throws Exception {
        var stack = NetworkStack.system(Thread.ofVirtual().factory(), TestCertificates.clientContext());
        try (var server = (SSLServerSocket) TestCertificates.serverContext().getServerSocketFactory().createServerSocket(0, 10, LOOPBACK)) {
            var accepted = new CompletableFuture<Socket>();
            Thread.ofVirtual().start(() -> {
                try {
                    var socket = server.accept();
                    socket.setReceiveBufferSize(4096);
                    // the first read completes the handshake; then the server never reads again
                    socket.getInputStream().read();
                    accepted.complete(socket);
                } catch (IOException exception) {
                    accepted.completeExceptionally(exception);
                }
            });
            var connection = stack.connectTls(InetSocketAddress.createUnresolved("localhost", server.getLocalPort()),
                    "localhost", Duration.ofSeconds(10));
            var writer = Thread.ofVirtual().start(() -> {
                var chunk = ByteBuffer.allocate(16 * 1024);
                try {
                    while (true) {
                        connection.write(chunk.clear());
                    }
                } catch (IOException exception) {
                    // closed under the writer
                }
            });
            Thread.sleep(1500);
            assertTrue(writer.isAlive(), "the writer is blocked on the full stream");
            var closer = Thread.ofVirtual().start(() -> {
                try {
                    connection.close();
                } catch (IOException exception) {
                    throw new java.io.UncheckedIOException(exception);
                }
            });
            closer.join(Duration.ofSeconds(5));
            assertFalse(closer.isAlive(), "close() returned");
            writer.join(Duration.ofSeconds(5));
            assertFalse(writer.isAlive(), "closing ended the blocked write");
            accepted.get(5, TimeUnit.SECONDS).close();
        }
    }

    @Test
    @DisplayName("answers a CreatePermission and a ChannelBind queued behind relayed data that overflows the send queue")
    void requestsSurviveFullQueue() throws Exception {
        try (var server = new ServerSocket()) {
            // a small receive buffer, so the stalled relay holds little and the client's queue fills
            server.setReceiveBufferSize(4096);
            server.bind(new InetSocketAddress(LOOPBACK, 0), 50);
            var resume = new CountDownLatch(1);
            var answered = new java.util.concurrent.ConcurrentLinkedQueue<StunMethod>();
            Thread.ofVirtual().start(() -> {
                try (var socket = server.accept()) {
                    write(socket, allocated(readStun(socket)));
                    // the relay stalls, as one whose path is slower than the sender does, until the test resumes it
                    resume.await();
                    while (true) {
                        var message = readStun(socket);
                        if (message.messageClass() == com.github.auties00.parley.stun.StunClass.REQUEST) {
                            answered.add(message.method());
                            write(socket, message.successResponse(List.of()).encode(true));
                        }
                    }
                } catch (Exception exception) {
                    // the client closed
                }
            });
            try (var client = connect(server.getLocalPort())) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                var peer = new InetSocketAddress(InetAddress.ofLiteral("10.0.0.1"), 4000);
                var datagram = ByteBuffer.allocate(1200);
                // fills the socket buffers and the queue, so the writer blocks
                for (var i = 0; i < 1000; i++) {
                    allocation.send(datagram.clear(), peer);
                }
                var permission = new CompletableFuture<Void>();
                Thread.ofVirtual().start(() -> {
                    try {
                        allocation.createPermission(InetAddress.ofLiteral("10.0.0.2"), Duration.ofSeconds(20));
                        permission.complete(null);
                    } catch (Exception exception) {
                        permission.completeExceptionally(exception);
                    }
                });
                var channel = new CompletableFuture<Integer>();
                Thread.ofVirtual().start(() -> {
                    try {
                        channel.complete(allocation.bindChannel(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.3"),
                                5000), Duration.ofSeconds(20)));
                    } catch (Exception exception) {
                        channel.completeExceptionally(exception);
                    }
                });
                Thread.sleep(300);
                // 2.4 MB more than the 512 KiB queue holds: every frame queued before them is dropped to make room,
                // unless it is one of the client's requests, which the stream sends only once
                for (var i = 0; i < 2000; i++) {
                    allocation.send(datagram.clear(), peer);
                }
                resume.countDown();
                var resumed = System.nanoTime();
                permission.get(5, TimeUnit.SECONDS);
                assertTrue(channel.get(5, TimeUnit.SECONDS) >= 0x4000);
                assertTrue(System.nanoTime() - resumed < Duration.ofSeconds(5).toNanos());
                assertTrue(answered.contains(StunMethod.CREATE_PERMISSION), "answered " + answered);
                assertTrue(answered.contains(StunMethod.CHANNEL_BIND), "answered " + answered);
            }
        }
    }
}
