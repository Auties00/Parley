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
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// [TurnClient#close()] deletes the allocation with a zero-lifetime Refresh within a one-second close timeout; over
/// UDP that budget must still hold the 500 ms retransmission, or one lost datagram leaves the allocation on the server.
@DisplayName("TurnClient.close() over UDP and a lost zero-lifetime Refresh")
@Timeout(30)
class TurnCloseRefreshNotRetransmittedTest {
    @Test
    @DisplayName("retransmits the zero-lifetime Refresh within the close timeout when the first one is lost")
    void retransmitted() throws Exception {
        var deletions = new AtomicInteger();
        try (var server = new ScriptedTurnServer((self, request) -> answer(request, deletions))) {
            var client = TurnClient.connect(server.turnServer(), server.credentials(),
                    NetworkStack.system(Thread.ofVirtual().factory()), MonotonicClock.system(), Duration.ofSeconds(5));
            client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
            client.close();
            // the first zero-lifetime Refresh is lost on the way: the server must see it again
            assertTrue(deletions.get() >= 2, "the server got " + deletions.get()
                    + " zero-lifetime Refresh request(s): the deletion was never retransmitted after the loss");
        }
    }

    private static List<ByteBuffer> answer(StunMessage request, AtomicInteger deletions) {
        if (StunMethod.ALLOCATE.equals(request.method())) {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-1"));
            }
            return List.of(ScriptedTurnServer.success(request, List.of(
                    new StunAttribute.XorRelayedAddress(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50000)),
                    new StunAttribute.XorMappedAddress(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 40000)),
                    new StunAttribute.Lifetime(Duration.ofMinutes(10)))));
        }
        if (StunMethod.REFRESH.equals(request.method()) && request.attribute(StunAttribute.Lifetime.class)
                .map(lifetime -> lifetime.lifetime().isZero()).orElse(false)) {
            if (deletions.incrementAndGet() == 1) {
                // lost in the network: no answer, and the server never saw it
                return List.of();
            }
            return List.of(ScriptedTurnServer.success(request,
                    List.of(new StunAttribute.Lifetime(Duration.ZERO))));
        }
        return List.of();
    }
}
