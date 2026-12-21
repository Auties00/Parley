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

/// [TurnAllocation#unpermittedIndicationsDropped()] documents "how many Data indications were dropped because their
/// `XOR-PEER-ADDRESS` names a peer the client installed no permission for", and [TurnAllocationOptions] allows an
/// allocation without a receiver, whose relayed datagrams are dropped. Such an allocation still drops the Data
/// indications of unpermitted peers for that reason, and must count them, as it does for an indication the reading
/// thread decodes in full (one with a `SOFTWARE` attribute, say).
@DisplayName("TURN unpermitted Data indications of an allocation without a receiver")
@Timeout(60)
class TurnUnpermittedCountWithoutReceiverTest {
    private static final int SENT = 20;

    @Test
    @DisplayName("Data indications from a peer without a permission are counted whatever their attributes")
    void counted() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var stranger = new InetSocketAddress(InetAddress.ofLiteral("198.51.100.9"), 6000);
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
                    for (var i = 0; i < SENT; i++) {
                        // half the indications as servers send them, half with a SOFTWARE attribute too
                        var attributes = i % 2 == 0
                                ? List.<StunAttribute>of(new StunAttribute.XorPeerAddress(stranger),
                                new StunAttribute.Data(ByteBuffer.wrap(new byte[]{1, 2, 3})))
                                : List.<StunAttribute>of(new StunAttribute.XorPeerAddress(stranger),
                                new StunAttribute.Data(ByteBuffer.wrap(new byte[]{1, 2, 3})),
                                new StunAttribute.Software("relay"));
                        self.sendToClient(StunMessage.indication(StunMethod.DATA, attributes).encode(true));
                    }
                } catch (IOException exception) {
                    throw new UncheckedIOException(exception);
                }
                return List.of();
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        })) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                // no receiver: the application only sends through the relay
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(10));
                allocation.createPermission(InetAddress.ofLiteral("192.0.2.1"), Duration.ofSeconds(10));
                var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
                while (allocation.unpermittedIndicationsDropped() < SENT && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                assertEquals(SENT, allocation.unpermittedIndicationsDropped(), "the allocation dropped " + SENT
                        + " Data indications of a peer without a permission but counted only the ones it decoded");
            }
        }
    }
}
