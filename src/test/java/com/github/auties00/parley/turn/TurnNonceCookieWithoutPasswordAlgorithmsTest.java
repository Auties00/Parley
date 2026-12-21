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

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 8489 section 9.2.5: "For all other responses [than 401 and 438], if the NONCE attribute starts with the 'nonce
/// cookie' with the STUN Security Feature 'Password algorithms' bit set to 1 but PASSWORD-ALGORITHMS is not present,
/// the response MUST be ignored." The TURN client implements the nonce cookie (it reads both security feature bits
/// and refuses such a 401 or 438), so a success response whose `NONCE` announces password algorithms without
/// `PASSWORD-ALGORITHMS` must not complete the Allocate.
@DisplayName("TURN response whose nonce cookie announces PASSWORD-ALGORITHMS it does not carry")
@Timeout(60)
class TurnNonceCookieWithoutPasswordAlgorithmsTest {
    /// A nonce cookie whose security features (base64 `gAAA`, 0x800000) set the "Password algorithms" bit.
    private static final String COOKIE_NONCE = StunAttribute.Nonce.COOKIE_PREFIX + "gAAA" + "abcdef";

    @Test
    @DisplayName("an Allocate success with such a NONCE is ignored instead of creating the allocation")
    void ignored() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        assertTrue(new StunAttribute.Nonce(COOKIE_NONCE).passwordAlgorithmsFeature());
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-1"));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                return List.<ByteBuffer>of(ScriptedTurnServer.success(request, List.of(
                        new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.XorMappedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofMinutes(10)),
                        new StunAttribute.Nonce(COOKIE_NONCE))));
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                Object outcome;
                try {
                    outcome = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(3));
                } catch (IOException expected) {
                    outcome = expected;
                }
                assertInstanceOf(IOException.class, outcome, "the client created the allocation from a response it "
                        + "must ignore: " + outcome);
            }
        }
    }
}
