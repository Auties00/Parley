package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that over TCP a write that makes no progress for thirty seconds closes the connection to the relay even
/// when the client sends nothing more, so the allocation stops reporting itself active without waiting for the next
/// frame, which may be the refresh minutes later.
@DisplayName("TURN over TCP with a relay that stopped reading")
@Timeout(90)
class TurnStreamStallNotClosedWhileIdleTest {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    @Test
    @DisplayName("closes the connection once a write made no progress for thirty seconds, even when nothing else is sent")
    void closedAfterStall() throws Exception {
        try (var server = new ServerSocket()) {
            server.setReceiveBufferSize(4096);
            server.bind(new InetSocketAddress(LOOPBACK, 0));
            var accepted = new CompletableFuture<Socket>();
            Thread.ofVirtual().start(() -> {
                try {
                    var socket = server.accept();
                    var request = readStun(socket.getInputStream());
                    var response = request.successResponse(List.of(
                            new StunAttribute.XorRelayedAddress(new InetSocketAddress(LOOPBACK, 50000)),
                            new StunAttribute.Lifetime(Duration.ofMinutes(10)))).encode(true);
                    socket.getOutputStream().write(response.array(), response.arrayOffset(), response.remaining());
                    // the relay stalls: it never reads again, but keeps the connection open
                    accepted.complete(socket);
                } catch (Exception exception) {
                    accepted.completeExceptionally(exception);
                }
            });
            var client = TurnClient.connect(new TurnServer("127.0.0.1", server.getLocalPort(), TurnTransport.TCP),
                    new TurnCredentials("u", "p"), NetworkStack.system(Thread.ofVirtual().factory()),
                    MonotonicClock.system(), Duration.ofSeconds(5));
            var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
            try (var socket = accepted.get(10, TimeUnit.SECONDS)) {
                var peer = new InetSocketAddress(InetAddress.ofLiteral("10.0.0.1"), 4000);
                var datagram = ByteBuffer.allocate(1200);
                // far more than the socket buffers hold, so the writer ends up blocked on the stalled stream
                for (var i = 0; i < 20_000; i++) {
                    allocation.send(datagram.clear(), peer);
                }
                assertTrue(allocation.isActive());
                // nothing more is sent: the stall timeout must still close the connection
                var deadline = System.nanoTime() + Duration.ofSeconds(33).toNanos();
                while (allocation.isActive() && System.nanoTime() < deadline) {
                    Thread.sleep(250);
                }
                assertFalse(allocation.isActive(), "33 seconds after the last write made progress the connection to the "
                        + "relay is still open and the allocation reports itself active");
            } finally {
                client.close();
            }
        }
    }

    private static StunMessage readStun(InputStream input) throws Exception {
        var header = input.readNBytes(StunMessage.HEADER_LENGTH);
        var length = ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
        var body = input.readNBytes(length);
        return StunMessage.decode(ByteBuffer.allocate(header.length + body.length).put(header).put(body).flip()).copy();
    }
}
