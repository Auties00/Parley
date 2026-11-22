package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A 401 whose NONCE starts with the cookie prefix but carries padded base64 features is answered as a nonce
/// without security features, so the Allocate completes.
@DisplayName("TURN Allocate with a padded nonce cookie")
@Timeout(30)
class TurnClientPaddedNonceCookieTest {
    @Test
    @DisplayName("a 401 whose nonce cookie features are padded base64 does not crash the Allocate")
    void paddedCookie() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "obMatJos2QQ==abcdef"));
            }
            return List.<ByteBuffer>of(ScriptedTurnServer.success(request, List.of(
                    new StunAttribute.XorRelayedAddress(relayed),
                    new StunAttribute.XorMappedAddress(relayed),
                    new StunAttribute.Lifetime(Duration.ofMinutes(10)))));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                assertEquals(relayed, allocation.relayedAddress());
            }
        }
    }
}
