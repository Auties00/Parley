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
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [TurnAllocation#bindChannel(InetSocketAddress,Duration)] documents that the binding also installs a permission for
/// the peer's IP address (RFC 8656 section 12.1), and a permission covers every port of that address. From the moment
/// the server answers the ChannelBind it relays what the peer's host sends from its other ports as Data indications.
/// The client must deliver them: the permission is being installed while the request is in flight and is installed
/// once it succeeded, with no moment in between in which the peer's address counts as unpermitted.
@DisplayName("TURN Data indications from the peer of a ChannelBind that just succeeded")
@Timeout(120)
class TurnDataIndicationAfterChannelBindTest {
    private static final int PEERS = 400;

    /// The Data indications the server relays from another port of the peer right after it bound the channel.
    private static final int BURST = 60;

    @Test
    @DisplayName("Data indications from another port of the bound peer's address are never dropped as unpermitted")
    void delivered() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var sent = new AtomicInteger();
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
            if (StunMethod.CHANNEL_BIND.equals(request.method())) {
                var peer = request.attribute(StunAttribute.XorPeerAddress.class).orElseThrow().address();
                // the peer's host also sends from another port (RTCP without rtcp-mux, a second candidate): the
                // permission the ChannelBind installed covers it, so the server relays it in Data indications
                var other = new InetSocketAddress(peer.getAddress(), peer.getPort() + 1);
                try {
                    self.sendToClient(ScriptedTurnServer.success(request, List.of()));
                    for (var i = 0; i < BURST; i++) {
                        self.sendToClient(StunMessage.indication(StunMethod.DATA, List.of(
                                new StunAttribute.XorPeerAddress(other),
                                new StunAttribute.Data(ByteBuffer.wrap(new byte[]{1, 2, 3, 4})))).encode(false));
                        sent.incrementAndGet();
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
                var received = new AtomicInteger();
                var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((source, data, arrival) ->
                        received.incrementAndGet()), Duration.ofSeconds(5));
                for (var i = 0; i < PEERS; i++) {
                    var peer = new InetSocketAddress(InetAddress.getByAddress(new byte[]{(byte) 192, 0, (byte) (2 + i / 250),
                            (byte) (1 + i % 250)}), 5000);
                    allocation.bindChannel(peer, Duration.ofSeconds(5));
                }
                var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
                while (received.get() + allocation.unpermittedIndicationsDropped() < sent.get()
                        && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                assertEquals(0, allocation.unpermittedIndicationsDropped(), "Data indications from the address of a "
                        + "peer whose ChannelBind had just succeeded were dropped as coming from an unpermitted peer ("
                        + received.get() + " of " + sent.get() + " delivered)");
            }
        }
    }
}
