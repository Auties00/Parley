package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 8656 section 12: once the server answers a ChannelBind with success the channel is bound, and the server
/// relays the peer's datagrams as ChannelData from then on. A ChannelData message the server sends right after the
/// success response must reach the allocation's receiver, not be dropped as a message on an unbound channel.
@DisplayName("TURN ChannelData right after a ChannelBind success")
@Timeout(60)
class TurnChannelDataAfterBindLostTest {
    private static final int PEERS = 200;

    @Test
    @DisplayName("a ChannelData message sent right after the ChannelBind success is delivered")
    void delivered() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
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
            if (StunMethod.CHANNEL_BIND.equals(request.method())) {
                var channel = request.attribute(StunAttribute.ChannelNumber.class).orElseThrow().channel();
                // the peer's datagram, relayed on the channel the server just bound
                var channelData = ByteBuffer.allocate(8).putShort((short) channel).putShort((short) 4)
                        .putInt(channel).flip();
                return List.of(ScriptedTurnServer.success(request, List.of()), channelData);
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var received = new AtomicInteger();
                var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((source, data, arrival) ->
                        received.incrementAndGet()), Duration.ofSeconds(5));
                for (var i = 0; i < PEERS; i++) {
                    allocation.bindChannel(new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 1000 + i),
                            Duration.ofSeconds(5));
                }
                Thread.sleep(500);
                assertEquals(PEERS, received.get(), "ChannelData messages sent right after their ChannelBind success "
                        + "were dropped");
            }
        }
    }
}
