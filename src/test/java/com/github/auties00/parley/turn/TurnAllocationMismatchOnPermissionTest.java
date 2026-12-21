package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// [TurnAllocation] documents that an allocation fails, and [TurnAllocation#isActive()] turns `false`, when the server
/// reports it gone with 437 Allocation Mismatch. A server that lost the allocation (it expired or the server
/// restarted) answers every request on the 5-tuple with 437, CreatePermission and ChannelBind included, yet only a
/// 437 to the periodic Refresh, up to nine minutes later, fails the allocation.
@DisplayName("TURN allocation reported gone by a CreatePermission or ChannelBind")
@Timeout(30)
class TurnAllocationMismatchOnPermissionTest {
    @Test
    @DisplayName("a 437 to CreatePermission fails the allocation")
    void createPermission() throws Exception {
        run(StunMethod.CREATE_PERMISSION);
    }

    @Test
    @DisplayName("a 437 to ChannelBind fails the allocation")
    void channelBind() throws Exception {
        run(StunMethod.CHANNEL_BIND);
    }

    private static void run(StunMethod refused) throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var peer = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 4444);
        try (var server = new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-1"));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                return List.<ByteBuffer>of(ScriptedTurnServer.success(request, List.of(
                        new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofMinutes(10)))));
            }
            if (refused.equals(request.method())) {
                // the server no longer holds an allocation for this 5-tuple
                return List.of(request.errorResponse(StunAttribute.ErrorCode.ALLOCATION_MISMATCH,
                        "Allocation Mismatch", List.of()).encode(ScriptedTurnServer.key(), StunIntegrity.HMAC_SHA1, true));
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                var failure = assertThrows(TurnException.class, () -> {
                    if (refused.equals(StunMethod.CREATE_PERMISSION)) {
                        allocation.createPermission(peer.getAddress(), Duration.ofSeconds(5));
                    } else {
                        allocation.bindChannel(peer, Duration.ofSeconds(5));
                    }
                });
                assertEquals(StunAttribute.ErrorCode.ALLOCATION_MISMATCH, failure.errorCode().orElse(0));
                assertFalse(allocation.isActive(),
                        "the server reported the allocation gone with 437, but it is still reported active");
            }
        }
    }
}
