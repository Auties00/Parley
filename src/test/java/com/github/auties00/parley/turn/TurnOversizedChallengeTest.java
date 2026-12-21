package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunKey;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunPasswordAlgorithm;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A TURN server chooses the `REALM` and `NONCE` every later request of the client echoes. RFC 8489 limits each to
/// 763 bytes, but nothing stops a hostile or broken server from sending tens of kilobytes: a realm in its 401 and a
/// nonce in a later 438 that together no longer fit the 65535 bytes a STUN message's length counts. The client then
/// cannot encode its next request. [TurnClient#allocate(TurnAllocationOptions,Duration)] documents [TurnException]
/// and [IOException] for what a server does, and [TurnAllocation] documents that an allocation whose refreshes do
/// not reach the server before it expires fails, so neither may end in an unchecked exception thrown out of the
/// encoder.
@DisplayName("TURN challenge whose REALM and NONCE do not fit a request")
@Timeout(60)
class TurnOversizedChallengeTest {
    /// A realm RFC 8489 forbids (it allows 763 bytes) that still fits a request with a short nonce.
    private static final String LONG_REALM = "r".repeat(30_000);

    /// A nonce that fits a response, but not a request next to [#LONG_REALM].
    private static final String LONG_NONCE = "n".repeat(40_000);

    private static StunKey key() {
        return StunKey.longTerm(ScriptedTurnServer.USERNAME, LONG_REALM, ScriptedTurnServer.PASSWORD,
                StunPasswordAlgorithm.MD5);
    }

    private static ByteBuffer challenge(StunMessage request) {
        return request.errorResponse(401, "Unauthenticated", List.of(new StunAttribute.Realm(LONG_REALM),
                new StunAttribute.Nonce("nonce-1"))).encode(true);
    }

    private static ByteBuffer staleNonce(StunMessage request) {
        return request.errorResponse(438, "Stale Nonce", List.of(new StunAttribute.Nonce(LONG_NONCE))).encode(true);
    }

    @Test
    @DisplayName("allocate() fails with an IOException, not with the encoder's IllegalArgumentException")
    void allocate() throws Exception {
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(challenge(request));
            }
            return List.of(staleNonce(request));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                Throwable thrown = null;
                try {
                    client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                } catch (Throwable failure) {
                    thrown = failure;
                }
                assertInstanceOf(IOException.class, thrown, "allocate() must report what a server did as a "
                        + "TurnException or an IOException, as documented, but threw " + thrown);
            }
        }
    }

    @Test
    @DisplayName("close() returns normally and ends the client's threads after such a challenge")
    void close() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var threads = new CopyOnWriteArrayList<Thread>();
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(challenge(request));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                return List.of(request.successResponse(List.of(new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.XorMappedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofMinutes(10)))).encode(key(), StunIntegrity.HMAC_SHA1, true));
            }
            // the nonce went stale: every later request, the zero-lifetime Refresh of close() included, is challenged
            return List.of(staleNonce(request));
        })) {
            var factory = Thread.ofVirtual().uncaughtExceptionHandler((_, _) -> {
            }).factory();
            var stack = NetworkStack.system(task -> {
                var thread = factory.newThread(task);
                threads.add(thread);
                return thread;
            });
            var client = TurnClient.connect(server.turnServer(), server.credentials(), stack, MonotonicClock.system(),
                    Duration.ofSeconds(5));
            client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
            Throwable thrown = null;
            try {
                client.close();
            } catch (Throwable failure) {
                thrown = failure;
            }
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (threads.stream().anyMatch(Thread::isAlive) && System.nanoTime() < deadline) {
                Thread.sleep(50);
            }
            var alive = threads.stream().filter(Thread::isAlive).count();
            assertTrue(thrown == null && alive == 0, "close() threw " + thrown + " and left " + alive
                    + " of the client's threads running on its open socket");
        }
    }

    @Test
    @DisplayName("an allocation whose Refresh can no longer be encoded expires instead of staying active unrefreshed")
    void refresh() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var refreshes = new CopyOnWriteArrayList<StunMessage>();
        var uncaught = new CopyOnWriteArrayList<Throwable>();
        var refreshSeen = new AtomicBoolean();
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(challenge(request));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                // two seconds, so the client refreshes after one
                return List.of(request.successResponse(List.of(new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.XorMappedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofSeconds(2)))).encode(key(), StunIntegrity.HMAC_SHA1, true));
            }
            if (StunMethod.REFRESH.equals(request.method())) {
                refreshes.add(request);
                refreshSeen.set(true);
                return List.of(staleNonce(request));
            }
            return List.of(request.successResponse(List.of()).encode(key(), StunIntegrity.HMAC_SHA1, true));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().uncaughtExceptionHandler((_, failure) -> uncaught.add(failure))
                    .factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                assertTrue(allocation.isActive());
                // the two-second lifetime ends unrefreshed: every Refresh is answered 438 with the long nonce
                var deadline = System.nanoTime() + Duration.ofSeconds(12).toNanos();
                while (allocation.isActive() && System.nanoTime() < deadline) {
                    Thread.sleep(100);
                }
                assertTrue(refreshSeen.get(), "the client never refreshed");
                assertFalse(allocation.isActive(), "the allocation's two-second lifetime ended ten seconds ago without "
                        + "a successful Refresh, yet it is still reported active; the refresh thread ended with "
                        + uncaught);
            }
        }
    }
}
