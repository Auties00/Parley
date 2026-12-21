package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An authentic Allocate success the client refuses still created an allocation on the server, so the client deletes
/// it with a zero-lifetime Refresh instead of leaving it until its lifetime runs out.
@DisplayName("TURN Allocate success refused by the client")
@Timeout(30)
class TurnAllocateUnrequestedFamilyLeakTest {
    private static final InetSocketAddress RELAYED = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);

    @Test
    @DisplayName("a grant of only an unrequested family is deleted")
    void unrequestedFamily() throws Exception {
        assertDeleted(TurnException.class, List.of(
                new StunAttribute.XorRelayedAddress(RELAYED),
                new StunAttribute.XorMappedAddress(RELAYED),
                new StunAttribute.Lifetime(Duration.ofMinutes(10))));
    }

    @Test
    @DisplayName("a grant with no relayed address is deleted")
    void noRelayedAddress() throws Exception {
        assertDeleted(TurnException.class, List.of(
                new StunAttribute.XorMappedAddress(RELAYED),
                new StunAttribute.Lifetime(Duration.ofMinutes(10))));
    }

    @Test
    @DisplayName("a grant carrying an unknown comprehension-required attribute is deleted")
    void unknownComprehensionRequired() throws Exception {
        // 0x7FAA is an unassigned comprehension-required attribute type
        assertDeleted(IOException.class, List.of(
                new StunAttribute.XorRelayedAddress(new InetSocketAddress(InetAddress.ofLiteral("::1"), 50_000)),
                new StunAttribute.XorMappedAddress(RELAYED),
                new StunAttribute.Lifetime(Duration.ofMinutes(10)),
                new StunAttribute.Unknown(0x7FAA, ByteBuffer.wrap(new byte[4]))));
    }

    private static void assertDeleted(Class<? extends Exception> failure, List<StunAttribute> grant) throws Exception {
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-1"));
            }
            if (StunMethod.REFRESH.equals(request.method())) {
                return List.of(ScriptedTurnServer.success(request, List.of(new StunAttribute.Lifetime(Duration.ZERO))));
            }
            return List.of(ScriptedTurnServer.success(request, grant));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5));
            assertThrows(failure, () -> client.allocate(TurnAllocationOptions.IPV6, Duration.ofSeconds(5)));
            client.close();
            var deleted = server.received().stream()
                    .anyMatch(message -> StunMethod.REFRESH.equals(message.method())
                            && message.attribute(StunAttribute.Lifetime.class)
                            .map(lifetime -> lifetime.lifetime().isZero()).orElse(false));
            assertTrue(deleted, "the server granted an allocation that was never deleted; received "
                    + server.received());
        }
    }
}
