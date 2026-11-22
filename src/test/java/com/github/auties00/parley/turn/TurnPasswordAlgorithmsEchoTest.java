package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 8489 section 9.2.5: when a 401 carries `PASSWORD-ALGORITHMS`, "the request MUST contain the
/// PASSWORD-ALGORITHMS attribute with the same content", and a server answers a request whose list differs from the
/// one it sent with 400 (section 9.2.4), which is how the bid-down protection works. An algorithm entry may carry
/// parameters (section 14.11); the client must echo them byte for byte.
@DisplayName("TURN client echo of PASSWORD-ALGORITHMS")
@Timeout(30)
class TurnPasswordAlgorithmsEchoTest {
    /// An unknown algorithm `0x0003` with four bytes of parameters, then SHA-256 without parameters.
    private static final byte[] OFFERED = HexFormat.of().parseHex("00030004deadbeef" + "00020000");

    @Test
    @DisplayName("the signed retry carries the offered PASSWORD-ALGORITHMS unchanged")
    void echoedUnchanged() throws Exception {
        try (var channel = DatagramChannel.open()) {
            channel.bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
            var echoed = new CompletableFuture<byte[]>();
            var server = Thread.ofVirtual().start(() -> {
                var buffer = ByteBuffer.allocate(70_000);
                try {
                    while (channel.isOpen()) {
                        buffer.clear();
                        var source = channel.receive(buffer);
                        buffer.flip();
                        var raw = buffer.duplicate();
                        var request = StunMessage.decode(buffer).copy();
                        if (!request.has(StunAttribute.MessageIntegritySha256.class)
                                && !request.has(StunAttribute.MessageIntegrity.class)) {
                            channel.send(request.errorResponse(401, "Unauthenticated", List.of(
                                    new StunAttribute.Realm("realm.test"),
                                    new StunAttribute.Nonce("obMatJos2gAAAnonce"),
                                    new StunAttribute.Unknown(StunAttribute.PasswordAlgorithms.TYPE,
                                            ByteBuffer.wrap(OFFERED)))).encode(true), source);
                            continue;
                        }
                        echoed.complete(attribute(raw, StunAttribute.PasswordAlgorithms.TYPE));
                        channel.send(request.errorResponse(400, "Bad Request", List.of()).encode(true), source);
                    }
                } catch (Exception exception) {
                    echoed.completeExceptionally(exception);
                }
            });
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            var port = ((InetSocketAddress) channel.getLocalAddress()).getPort();
            try (var client = TurnClient.connect(new TurnServer("127.0.0.1", port, TurnTransport.UDP),
                    new TurnCredentials("user", "pass"), stack, MonotonicClock.system(), Duration.ofSeconds(5))) {
                try {
                    client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(3));
                } catch (Exception _) {
                    // the server answers 400 to the signed request; only what the request carried matters
                }
            }
            assertEquals(HexFormat.of().formatHex(OFFERED),
                    HexFormat.of().formatHex(echoed.get(5, TimeUnit.SECONDS)),
                    "the signed request does not carry PASSWORD-ALGORITHMS with the same content as the 401");
            server.interrupt();
        }
    }

    /// {@return the value of the first attribute of `type` in an encoded STUN message, or an empty array}
    private static byte[] attribute(ByteBuffer message, int type) {
        var start = message.position();
        var end = start + StunMessage.HEADER_LENGTH + (message.getShort(start + 2) & 0xFFFF);
        var offset = start + StunMessage.HEADER_LENGTH;
        while (offset + 4 <= end) {
            var attributeType = message.getShort(offset) & 0xFFFF;
            var length = message.getShort(offset + 2) & 0xFFFF;
            if (attributeType == type) {
                var value = new byte[length];
                message.get(offset + 4, value);
                return value;
            }
            offset += 4 + ((length + 3) & ~3);
        }
        return new byte[0];
    }
}
