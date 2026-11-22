package com.github.auties00.parley.turn;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// What the TURN client accepts from the server's side of the relay: Data indications from peers it holds no
/// permission for, malformed peer addresses, and a refused writer thread on a stream connection.
@DisplayName("TURN receive path")
@Timeout(60)
class TurnReceivePathTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private TestTurnServer server;
    private NetworkStack stack;

    @BeforeEach
    void start() throws IOException {
        server = TestTurnServer.start();
        stack = NetworkStack.system(Thread.ofVirtual().name("turn-receive-", 0).factory(), TestCertificates.clientContext());
    }

    @AfterEach
    void stop() throws Exception {
        server.close();
    }

    private static ByteBuffer indication(InetSocketAddress peer, List<StunAttribute> extra, boolean fingerprint) {
        var attributes = new java.util.ArrayList<StunAttribute>();
        attributes.add(new StunAttribute.XorPeerAddress(peer));
        attributes.addAll(extra);
        var encoded = StunMessage.indication(StunMethod.DATA, attributes).encode(fingerprint);
        return ByteBuffer.allocate(encoded.remaining()).put(encoded).flip();
    }

    @Test
    @DisplayName("drops Data indications and ICMP reports of peers without a permission (RFC 8656 12.6)")
    void unpermittedPeers() throws Exception {
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack,
                MonotonicClock.system(), TIMEOUT)) {
            var received = new LinkedBlockingQueue<InetSocketAddress>();
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((source, data, arrival) ->
                    received.add(source)), TIMEOUT);
            var stranger = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.66"), 4444);
            assertTrue(allocation.onDataIndication(indication(stranger,
                    List.of(new StunAttribute.Data(ByteBuffer.wrap(new byte[]{1}))), true), 0));
            allocation.onDataIndication(StunMessage.decode(indication(stranger,
                    List.of(new StunAttribute.Data(ByteBuffer.wrap(new byte[]{2}))), false)), 0);
            allocation.onDataIndication(StunMessage.decode(indication(stranger,
                    List.of(new StunAttribute.Icmp(3, 3, 0)), false)), 0);
            assertNull(received.poll(200, TimeUnit.MILLISECONDS), "a peer without permission was delivered");
            assertEquals(3, allocation.unpermittedIndicationsDropped());
            assertEquals(0, allocation.icmpErrorsReceived(), "an ICMP report of a peer without permission counted");

            var friend = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 4444);
            allocation.createPermission(friend.getAddress(), TIMEOUT);
            assertTrue(allocation.onDataIndication(indication(friend,
                    List.of(new StunAttribute.Data(ByteBuffer.wrap(new byte[]{3}))), true), 0));
            assertEquals(friend, received.poll(5, TimeUnit.SECONDS));
        }
    }

    @Test
    @DisplayName("reads Data indications with truncated or random peer addresses without throwing")
    void dataIndicationFuzz() throws Exception {
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack,
                MonotonicClock.system(), TIMEOUT)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((source, data, arrival) -> {
            }), TIMEOUT);
            allocation.createPermission(InetAddress.ofLiteral("127.0.0.1"), TIMEOUT);
            // the 24-byte packet anyone spoofing the server could send: XOR-PEER-ADDRESS of length 0, last in the message
            var empty = ByteBuffer.allocate(24).putShort((short) 0x0017).putShort((short) 4).putInt(StunMessage.MAGIC_COOKIE)
                    .putLong(1).putInt(2).putShort((short) 0x0012).putShort((short) 0).flip();
            assertTrue(StunMessage.isStun(empty));
            assertDoesNotThrow(() -> allocation.onDataIndication(empty, 0));
            var random = FuzzInputs.random(8656);
            int[] types = {0x0012, 0x0013, 0x8028};
            for (var round = 0; round < FuzzInputs.iterations(50_000); round++) {
                var length = 20 + random.nextInt(61);
                var packet = ByteBuffer.allocate(length);
                packet.putShort((short) 0x0017).putShort((short) 0).putInt(StunMessage.MAGIC_COOKIE)
                        .putLong(random.nextLong()).putInt(random.nextInt());
                while (packet.remaining() >= 4) {
                    var valueLength = random.nextInt(Math.min(packet.remaining(), 24));
                    packet.putShort((short) types[random.nextInt(types.length)]).putShort((short) valueLength);
                    var padded = Math.min(packet.remaining(), (valueLength + 3) & ~3);
                    for (var index = 0; index < padded; index++) {
                        packet.put((byte) random.nextInt(256));
                    }
                }
                var body = (packet.position() - 20) & ~3;
                packet.putShort(2, (short) body).limit(20 + body).position(0);
                if (StunMessage.isStun(packet)) {
                    var message = packet.duplicate();
                    assertDoesNotThrow(() -> allocation.onDataIndication(message, 0),
                            () -> java.util.HexFormat.of().formatHex(packet.array(), 0, packet.limit()));
                }
            }
        }
    }

    @Test
    @DisplayName("closes the TCP connection it opened when the stack refuses the connection's writer thread")
    void refusedWriterClosesConnection() throws Exception {
        try (var listener = new ServerSocket(0, 1, InetAddress.ofLiteral("127.0.0.1"))) {
            listener.setSoTimeout((int) TIMEOUT.toMillis());
            var system = NetworkStack.system(Thread.ofVirtual().factory());
            // connects through the system stack, but refuses every thread the client asks of it
            var refusing = new NetworkStack() {
                @Override
                public com.github.auties00.parley.net.DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
                    return system.bindUdp(local);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTcp(InetSocketAddress remote, Duration timeout)
                        throws IOException {
                    return system.connectTcp(remote, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTls(InetSocketAddress remote, String name,
                                                                                Duration timeout) throws IOException {
                    return system.connectTls(remote, name, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamListener listenTcp(InetSocketAddress local) throws IOException {
                    return system.listenTcp(local);
                }

                @Override
                public List<com.github.auties00.parley.net.NetworkInterfaceAddress> interfaceAddresses() throws IOException {
                    return system.interfaceAddresses();
                }

                @Override
                public java.util.concurrent.ThreadFactory threadFactory() {
                    return _ -> null;
                }
            };
            var turn = new TurnServer("127.0.0.1", listener.getLocalPort(), TurnTransport.TCP);
            var failure = new java.util.concurrent.atomic.AtomicReference<Throwable>();
            var connecting = Thread.ofVirtual().start(() -> {
                try {
                    TurnClient.connect(turn, server.credentials(), refusing, MonotonicClock.system(), TIMEOUT).close();
                } catch (Throwable thrown) {
                    failure.set(thrown);
                }
            });
            try (var accepted = listener.accept()) {
                accepted.setSoTimeout((int) TIMEOUT.toMillis());
                int read;
                try {
                    read = accepted.getInputStream().read();
                } catch (SocketTimeoutException leaked) {
                    read = 0;
                } catch (IOException reset) {
                    read = -1;
                }
                assertEquals(-1, read, "the connection was left open");
            }
            connecting.join(TIMEOUT);
            assertTrue(failure.get() instanceof IllegalStateException, () -> "connect ended with " + failure.get());
        }
    }
}
