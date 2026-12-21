package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunAttributeCodec;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunClientTransactions;
import com.github.auties00.parley.stun.StunDialect;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunRetransmissionSchedule;
import com.github.auties00.parley.stun.StunTransactionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// One process runs a TURN client against a scripted server and, beside it, a control protocol tunnelled over an
/// in-memory carrier whose dialect gives method `0x003` and attribute `0x7F24` meanings of its own. Each side is fed
/// the other's messages: the tunnel's requests reach the TURN server and the TURN client as Allocate requests whose
/// attribute TURN does not understand, which the client ignores, and the server's Allocate response reaches the
/// tunnel as a response that answers none of its transactions.
@DisplayName("A tunnel dialect that reuses a TURN method")
@Timeout(30)
class TurnTunnelDialectTest {
    /// The list attribute of the tunnel, comprehension-required.
    private static final int LIST = 0x7F24;

    /// The tunnel's dialect: `0x003` is its own request.
    private static final StunDialect TUNNEL = StunDialect.builder(StunDialect.RFC8489)
            .method(0x003, "OPEN")
            .codec(LIST, new SourcesCodec())
            .build();

    @Test
    @DisplayName("allocates on the TURN socket while the tunnel uses the same method number, each ignoring the other's messages")
    void sameNumberTwoMeanings() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var turnRequests = new CopyOnWriteArrayList<StunMessage>();
        var allocateResponse = new AtomicReference<ByteBuffer>();
        try (var server = new ScriptedTurnServer((_, request) -> {
            turnRequests.add(request);
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-1"));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                var response = ScriptedTurnServer.success(request, List.of(
                        new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.XorMappedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofMinutes(10))));
                allocateResponse.set(response.duplicate());
                return List.of(response);
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        });
             var raw = DatagramChannel.open().bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0))) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                assertEquals(relayed, allocation.relayedAddress());
                assertTrue(turnRequests.stream().anyMatch(request -> StunMethod.ALLOCATE.equals(request.method())
                        && request.attribute(StunAttribute.RequestedTransport.class).isPresent()));

                // the tunnel: requests go to a responder that reads them in the tunnel's dialect; before the tunnel's
                // own answer, its reader gets the TURN server's Allocate response, which answers none of its requests
                var tunnelRequests = new CopyOnWriteArrayList<StunMessage>();
                var turnAnswerMatched = new AtomicReference<Boolean>();
                var failure = new AtomicReference<Throwable>();
                var tunnel = new StunClientTransactions(MonotonicClock.system());
                var request = StunMessage.request(StunMethod.of(0x003), new StunTransactionId(0, 1),
                        List.of(new Sources(new int[]{11, 22, 33}))).withDialect(TUNNEL);
                var wire = request.encode(true);
                var acknowledged = tunnel.execute(request, sent -> {
                    var datagram = sent.encode(true);
                    Thread.ofVirtual().start(() -> {
                        try {
                            var turnAnswer = StunMessage.decode(allocateResponse.get().duplicate(), TUNNEL);
                            assertEquals("OPEN", TUNNEL.methodName(turnAnswer.method()));
                            turnAnswerMatched.compareAndSet(null, tunnel.complete(turnAnswer));
                            var received = StunMessage.decode(datagram, TUNNEL);
                            tunnelRequests.add(received.copy());
                            var ack = received.successResponse(List.of(new Sources(new int[]{11})));
                            tunnel.complete(StunMessage.decode(ack.encode(true), TUNNEL));
                        } catch (Throwable throwable) {
                            failure.compareAndSet(null, throwable);
                        }
                    });
                }, StunRetransmissionSchedule.unbounded(Duration.ofSeconds(1)), _ -> true);
                assertNull(failure.get());
                assertEquals(Boolean.FALSE, turnAnswerMatched.get(), "the TURN response answered a tunnel request");
                var received = tunnelRequests.getFirst();
                assertEquals("OPEN", TUNNEL.methodName(received.method()));
                assertEquals(List.of(), received.unknownComprehensionRequired());
                assertEquals(3, received.attribute(Sources.class).orElseThrow().ids().length);
                assertEquals(1, acknowledged.message().attribute(Sources.class).orElseThrow().ids().length);

                // the tunnel's request and its answer, on the TURN client's socket, are an Allocate request and a
                // response to no TURN transaction: the client ignores both and keeps its allocation working
                server.sendToClient(wire.duplicate());
                server.sendToClient(acknowledged.message().encode(true));
                var peer = InetAddress.ofLiteral("192.0.2.9");
                allocation.createPermission(peer, Duration.ofSeconds(5));
                assertTrue(allocation.hasPermission(peer));
                assertTrue(allocation.isActive());

                // the tunnel's request, on the TURN server's socket, is an Allocate whose list TURN does not
                // understand
                raw.send(wire.duplicate(), new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"),
                        server.turnServer().port()));
                var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
                StunMessage asTurn = null;
                while (asTurn == null) {
                    assertTrue(System.nanoTime() < deadline, "the TURN server never read the tunnel's request");
                    asTurn = turnRequests.stream()
                            .filter(message -> message.transactionId().equals(request.transactionId()))
                            .findFirst().orElse(null);
                    Thread.sleep(5);
                }
                assertEquals(StunMethod.ALLOCATE, asTurn.method());
                assertEquals(StunClass.REQUEST, asTurn.messageClass());
                assertFalse(asTurn.has(Sources.class));
                assertEquals(List.of(LIST), asTurn.unknownComprehensionRequired());
            }
        }
    }

    /// A list of 32-bit identifiers, as a request names the streams it wants.
    ///
    /// @param ids the identifiers
    record Sources(int[] ids) implements StunAttribute.Custom {
        @Override
        public int type() {
            return LIST;
        }
    }

    /// Reads and writes [Sources]: the identifiers, four bytes each.
    static final class SourcesCodec implements StunAttributeCodec<Sources> {
        @Override
        public Sources decode(int type, ByteBuffer value, StunTransactionId transactionId) throws StunFormatException {
            if ((value.remaining() & 3) != 0) {
                throw new StunFormatException("list of " + value.remaining() + " bytes");
            }
            var ids = new int[value.remaining() / 4];
            for (var index = 0; index < ids.length; index++) {
                ids[index] = value.getInt(value.position() + index * 4);
            }
            return new Sources(ids);
        }

        @Override
        public int encodedLength(Sources attribute) {
            return attribute.ids().length * 4;
        }

        @Override
        public void encode(Sources attribute, ByteBuffer destination, StunTransactionId transactionId) {
            for (var id : attribute.ids()) {
                destination.putInt(id);
            }
        }
    }
}
