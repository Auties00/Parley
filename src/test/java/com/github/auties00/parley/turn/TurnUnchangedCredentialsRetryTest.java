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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/// RFC 8489 section 9.2.5: a client that gets a 401 (Unauthenticated) "MUST NOT perform this retry if it is not
/// changing the USERNAME, USERHASH, REALM, or its associated password from the previous attempt". Once an allocation
/// exists, every request of the client is signed with the credentials the server accepted for it. A 401 to such a
/// request with the same `REALM` (the server no longer accepts the username or password, as with an expired
/// ephemeral TURN credential) must therefore fail the request at once, not send it again with the same username,
/// realm and password under the new nonce.
@DisplayName("TURN 401 to a signed request whose realm did not change")
@Timeout(60)
class TurnUnchangedCredentialsRetryTest {
    @Test
    @DisplayName("a CreatePermission answered 401 with the same realm is not retried with the same credentials")
    void notRetried() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var nonces = new AtomicInteger(1);
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-" + nonces.get()));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                return List.<ByteBuffer>of(ScriptedTurnServer.success(request, List.of(
                        new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.XorMappedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofMinutes(10)))));
            }
            if (StunMethod.CREATE_PERMISSION.equals(request.method())) {
                // the credential is no longer accepted: a challenge in the same realm, with a fresh nonce
                return List.of(ScriptedTurnServer.challenge(request, "nonce-" + nonces.incrementAndGet()));
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(15));
                Throwable thrown = null;
                try {
                    allocation.createPermission(InetAddress.ofLiteral("192.0.2.1"), Duration.ofSeconds(15));
                } catch (Throwable failure) {
                    thrown = failure;
                }
                assertInstanceOf(TurnException.class, thrown);
                var permissions = server.received().stream()
                        .filter(request -> StunMethod.CREATE_PERMISSION.equals(request.method()))
                        .map(StunMessage::transactionId)
                        .distinct()
                        .count();
                assertEquals(1, permissions, "the client sent " + permissions + " signed CreatePermission requests "
                        + "with the same username, realm and password after the server answered the first with 401");
            }
        }
    }
}
