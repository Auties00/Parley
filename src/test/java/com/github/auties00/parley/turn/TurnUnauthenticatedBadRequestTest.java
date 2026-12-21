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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

/// RFC 8489 section 9.2.5 (the long-term credential mechanism the TURN client implements): "If the response is an
/// error response with an error code of 400 (Bad Request) and does not contain either the MESSAGE-INTEGRITY or
/// MESSAGE-INTEGRITY-SHA256 attribute, then the response MUST be discarded, as if it were never received. This means
/// that retransmits, if applicable, will continue." The rule covers every request of the mechanism, the first,
/// unauthenticated Allocate included: a 400 anyone who saw the transaction id can forge must not end the
/// transaction, and the server's genuine 401 challenge that follows it must still be answered.
@DisplayName("TURN 400 without message integrity")
@Timeout(60)
class TurnUnauthenticatedBadRequestTest {
    @Test
    @DisplayName("a 400 without message integrity to the first Allocate is discarded and the 401 after it answered")
    void discarded() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                // a 400 without integrity (forged, or sent before the server authenticated anything) reaches the
                // client just before the server's challenge
                return List.of(request.errorResponse(400, "Bad Request", List.of()).encode(true),
                        ScriptedTurnServer.challenge(request, "nonce-1"));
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
                assertDoesNotThrow(() -> client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(15)),
                        "the 400 without message integrity ended the Allocate instead of being discarded");
            }
        }
    }
}
