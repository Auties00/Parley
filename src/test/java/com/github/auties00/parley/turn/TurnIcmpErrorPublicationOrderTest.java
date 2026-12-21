package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [TurnAllocation#icmpErrorsReceived()] counts the ICMP errors the server reported and
/// [TurnAllocation#lastIcmpError()] returns "the last ICMP error the server reported, or an empty optional before
/// one". A caller that sees the count turn to one and then asks for the error must get it: the reading thread must not
/// count an error before it publishes it (`TurnClientTest.icmpIndication` reads them in this order).
@DisplayName("TURN ICMP error count and last ICMP error")
@Timeout(120)
class TurnIcmpErrorPublicationOrderTest {
    private static final int ROUNDS = 400;

    @Test
    @DisplayName("lastIcmpError() reports an error as soon as icmpErrorsReceived() counts it")
    void published() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var peer = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.7"), 4000);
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
            if (StunMethod.CREATE_PERMISSION.equals(request.method())) {
                try {
                    self.sendToClient(ScriptedTurnServer.success(request, List.of()));
                    // the relay's datagram to the peer was refused: the server reports the ICMP error
                    self.sendToClient(StunMessage.indication(StunMethod.DATA, List.of(
                            new StunAttribute.XorPeerAddress(peer),
                            new StunAttribute.Icmp(3, 3, 0))).encode(false));
                } catch (IOException exception) {
                    throw new UncheckedIOException(exception);
                }
                return List.of();
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            var missing = 0;
            for (var round = 0; round < ROUNDS; round++) {
                try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                        MonotonicClock.system(), Duration.ofSeconds(5))) {
                    var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(10));
                    allocation.createPermission(peer.getAddress(), Duration.ofSeconds(10));
                    var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
                    while (allocation.icmpErrorsReceived() == 0 && System.nanoTime() < deadline) {
                        Thread.onSpinWait();
                    }
                    if (allocation.icmpErrorsReceived() == 1 && allocation.lastIcmpError().isEmpty()) {
                        missing++;
                    }
                }
            }
            assertEquals(0, missing, "in " + missing + " of " + ROUNDS + " allocations icmpErrorsReceived() already "
                    + "counted the server's ICMP error while lastIcmpError() still reported none");
        }
    }
}
