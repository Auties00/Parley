package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/// RFC 8489 section 6.3: "If the indication contains unknown comprehension-required attributes, the indication is
/// discarded and processing ceases." A Data indication carrying one never reaches the receiver of the allocation.
@DisplayName("TURN Data indication with an unknown comprehension-required attribute")
@Timeout(30)
class TurnDataIndicationUnknownAttributeTest {
    @Test
    @DisplayName("a Data indication with an unknown comprehension-required attribute is discarded")
    void discarded() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var peer = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 4444);
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-1"));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                return List.<ByteBuffer>of(ScriptedTurnServer.success(request, List.of(
                        new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.XorMappedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofMinutes(10)))));
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var received = new LinkedBlockingQueue<Byte>();
                var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((source, data, arrival) ->
                        received.add(data.get(data.position()))), Duration.ofSeconds(5));
                allocation.createPermission(peer.getAddress(), Duration.ofSeconds(5));

                // control: a plain Data indication is delivered
                server.sendToClient(StunMessage.indication(StunMethod.DATA, List.of(
                        new StunAttribute.XorPeerAddress(peer),
                        new StunAttribute.Data(ByteBuffer.wrap(new byte[]{1})))).encode(true));
                assertNotNull(received.poll(5, TimeUnit.SECONDS), "the plain Data indication was not delivered");

                // 0x7F00 is comprehension-required (below 0x8000) and unknown
                server.sendToClient(StunMessage.indication(StunMethod.DATA, List.of(
                        new StunAttribute.XorPeerAddress(peer),
                        new StunAttribute.Data(ByteBuffer.wrap(new byte[]{2})),
                        new StunAttribute.Unknown(0x7F00, ByteBuffer.wrap(new byte[4])))).encode(true));
                assertNull(received.poll(1, TimeUnit.SECONDS),
                        "a Data indication with an unknown comprehension-required attribute was delivered");
            }
        }
    }
}
