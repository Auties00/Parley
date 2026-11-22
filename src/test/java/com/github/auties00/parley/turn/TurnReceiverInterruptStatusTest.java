package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// The data receiver of a [TurnAllocation] runs on the client's reading thread; an interrupt status it leaves set
/// must not end the connection to the server.
@DisplayName("TURN data receiver that leaves its interrupt status set")
@Timeout(60)
class TurnReceiverInterruptStatusTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private TestTurnServer server;
    private NetworkStack stack;
    private DatagramChannel peer;

    @BeforeEach
    void start() throws IOException {
        server = TestTurnServer.start();
        stack = NetworkStack.system(Thread.ofVirtual().name("turn-interrupt-", 0).factory(), TestCertificates.clientContext());
        peer = DatagramChannel.open().bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
    }

    @AfterEach
    void stop() throws IOException {
        server.close();
        peer.close();
    }

    @ParameterizedTest
    @EnumSource(TurnTransport.class)
    @DisplayName("keeps relaying every datagram after the receiver restored its interrupt status")
    void receiverInterruptStatus(TurnTransport transport) throws Exception {
        try (var client = TurnClient.connect(server.turnServer(transport), server.credentials(), stack,
                MonotonicClock.system(), TIMEOUT)) {
            var received = new LinkedBlockingQueue<Integer>();
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((_, data, _) -> {
                received.add(data.get(data.position()) & 0xFF);
                Thread.currentThread().interrupt();
            }), TIMEOUT);
            var peerAddress = (InetSocketAddress) peer.getLocalAddress();
            allocation.createPermission(peerAddress.getAddress(), TIMEOUT);
            for (var value = 1; value <= 3; value++) {
                peer.send(ByteBuffer.wrap(new byte[]{(byte) value}), allocation.relayedAddress());
                assertEquals(value, received.poll(5, TimeUnit.SECONDS), "datagram " + value + " delivered");
            }
            allocation.send(ByteBuffer.wrap(new byte[]{4}), peerAddress);
        }
    }
}
