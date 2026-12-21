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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [TurnAllocation#isActive()] documents "whether the allocation is usable: not closed, not expired, and not reported
/// gone by the server", and the class that an allocation fails "when a refresh cannot reach the server before the
/// allocation expires". A server that stops answering lets the granted lifetime run out: from then on the server holds
/// no allocation, every datagram [TurnAllocation#send(ByteBuffer,InetSocketAddress)] relays is lost, and the
/// allocation must no longer report itself active, whatever refresh request is still waiting for an answer.
@DisplayName("TURN allocation whose lifetime ran out while a refresh waits for an answer")
@Timeout(60)
class TurnExpiredAllocationReportedActiveTest {
    @Test
    @DisplayName("isActive() turns false once the granted lifetime has run out unrefreshed")
    void inactiveOnceExpired() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-1"));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                // two seconds, so the client refreshes after one
                return List.<ByteBuffer>of(ScriptedTurnServer.success(request, List.of(
                        new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.XorMappedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofSeconds(2)))));
            }
            // the server went away: nothing answers the Refresh, and the allocation expires two seconds after it
            // was granted
            return List.of();
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var granted = System.nanoTime();
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(15));
                assertTrue(allocation.isActive());
                // two seconds of lifetime, plus a second and a half of slack
                var expired = granted + Duration.ofMillis(3_500).toNanos();
                while (System.nanoTime() < expired) {
                    Thread.sleep(50);
                }
                var refreshes = server.received().stream().filter(request -> StunMethod.REFRESH.equals(request.method()))
                        .count();
                assertFalse(allocation.isActive(), "the allocation's two-second lifetime ran out "
                        + Duration.ofNanos(System.nanoTime() - granted).minusSeconds(2).toMillis() + " ms ago without "
                        + "a successful Refresh (" + refreshes + " unanswered Refresh transmissions), yet it still "
                        + "reports itself active and relays sends to a server that no longer holds it");
            }
        }
    }
}
