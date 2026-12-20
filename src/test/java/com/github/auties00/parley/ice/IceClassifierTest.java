package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.PacketClassifier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;

import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// Covers the classifier of an [IceAgent] over loopback sockets: a datagram shaped like STUN, first byte `2` with
/// the magic cookie, is the agent's under the default RFC 7983 classifier and the application's once the classifier
/// leaves first bytes `2` and `3` out of STUN, while the agent's own checks, whose first bytes are `0` and `1`, keep
/// working.
@DisplayName("IceAgent classifier")
@Timeout(60)
class IceClassifierTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    /// {@return a datagram that parses as a STUN header: type `0x0200`, no attributes, the magic cookie}
    private static byte[] stunShaped() {
        return ByteBuffer.allocate(20).putShort((short) 0x0200).putShort((short) 0).putInt(0x2112A442)
                .putLong(0x0102030405060708L).putInt(0x090A0B0C).array();
    }

    @Test
    @DisplayName("hands STUN-shaped datagrams outside the classifier's STUN class to the receiver")
    void narrowedStun() throws Exception {
        var narrowed = PacketClassifier.builder(PacketClassifier.RFC7983).unroute(2, 3).build();
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING),
                loopbackBuilder().role(IceRole.CONTROLLED).classifier(narrowed), candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            var secondInbox = new IceTestPeers.Inbox();
            var firstInbox = new IceTestPeers.Inbox();
            peers.second.setReceiver(secondInbox);
            peers.first.setReceiver(firstInbox);
            var datagram = stunShaped();
            byte[] received = null;
            for (var attempt = 0; attempt < 20 && received == null; attempt++) {
                peers.first.send(ByteBuffer.wrap(datagram));
                received = secondInbox.next(Duration.ofMillis(250));
            }
            assertArrayEquals(datagram, received);
            // The default classifier keeps trying first byte 2 as STUN, so the agent takes the datagram
            for (var attempt = 0; attempt < 4; attempt++) {
                peers.second.send(ByteBuffer.wrap(datagram));
            }
            assertNull(firstInbox.next(Duration.ofMillis(500)));
        }
    }
}
