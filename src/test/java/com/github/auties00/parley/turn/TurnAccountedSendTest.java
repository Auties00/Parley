package com.github.auties00.parley.turn;

import com.github.auties00.parley.framing.FrameWriter;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The accounted relay of an allocation over a stream, which code outside the library uses to learn which of its
/// datagrams left: each frame is reported once, as written, with the bytes it was submitted with.
@DisplayName("TurnAllocation accounted send")
@Timeout(60)
class TurnAccountedSendTest {
    private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");

    private static StunMessage readStun(DataInputStream in) throws Exception {
        var header = new byte[20];
        in.readFully(header);
        var length = ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
        var body = new byte[length];
        in.readFully(body);
        return StunMessage.decode(ByteBuffer.allocate(20 + length).put(header).put(body).flip());
    }

    @Test
    @DisplayName("reports every relayed datagram written, once, with its length")
    void accounted() throws Exception {
        var indications = new AtomicInteger();
        var received = new CountDownLatch(10);
        try (var server = new ServerSocket(0, 50, LOOPBACK)) {
            Thread.ofVirtual().start(() -> {
                try (Socket socket = server.accept()) {
                    var in = new DataInputStream(socket.getInputStream());
                    var allocate = readStun(in);
                    var answer = allocate.successResponse(List.of(
                            new StunAttribute.XorRelayedAddress(new InetSocketAddress(LOOPBACK, 50000)),
                            new StunAttribute.Lifetime(Duration.ofMinutes(10)))).encode(true);
                    var bytes = new byte[answer.remaining()];
                    answer.get(bytes);
                    socket.getOutputStream().write(bytes);
                    socket.getOutputStream().flush();
                    while (true) {
                        var message = readStun(in);
                        if (StunMethod.SEND.equals(message.method())) {
                            indications.incrementAndGet();
                            received.countDown();
                        }
                    }
                } catch (Exception ignored) {
                    // the client closed
                }
            });
            var written = new AtomicLong();
            var writtenFrames = new AtomicInteger();
            var discarded = new AtomicInteger();
            var accounting = new FrameWriter.Accounting() {
                @Override
                public void written(int bytes) {
                    writtenFrames.incrementAndGet();
                    written.addAndGet(bytes);
                }

                @Override
                public void discarded(int bytes) {
                    discarded.incrementAndGet();
                }
            };
            try (var client = TurnClient.connect(new TurnServer("127.0.0.1", server.getLocalPort(), TurnTransport.TCP),
                    new TurnCredentials("u", "p"), NetworkStack.system(Thread.ofVirtual().factory()),
                    MonotonicClock.system(), Duration.ofSeconds(3))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(3));
                var peer = new InetSocketAddress(InetAddress.ofLiteral("10.0.0.1"), 4000);
                for (var datagram = 0; datagram < 10; datagram++) {
                    allocation.send(ByteBuffer.allocate(100), peer, accounting);
                }
                assertTrue(received.await(10, TimeUnit.SECONDS));
                var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
                while (writtenFrames.get() < 10 && System.nanoTime() < deadline) {
                    Thread.sleep(5);
                }
                assertEquals(10, writtenFrames.get());
                assertEquals(1000, written.get());
                assertEquals(0, discarded.get());
                assertEquals(10, indications.get());
            }
        }
    }
}
