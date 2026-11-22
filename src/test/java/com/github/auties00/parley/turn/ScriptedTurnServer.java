package com.github.auties00.parley.turn;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunKey;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunPasswordAlgorithm;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiFunction;

/// A UDP TURN server for bug reproductions whose answers a test scripts: every request it receives is recorded and
/// handed to a function that returns the encoded datagrams to send back.
final class ScriptedTurnServer implements AutoCloseable {
    static final String USERNAME = "user";
    static final String PASSWORD = "pass";
    static final String REALM = "realm.test";

    private final DatagramChannel channel;
    private final List<StunMessage> received = new CopyOnWriteArrayList<>();
    private final BiFunction<ScriptedTurnServer, StunMessage, List<ByteBuffer>> script;
    private volatile InetSocketAddress client;
    private final Thread thread;

    ScriptedTurnServer(BiFunction<ScriptedTurnServer, StunMessage, List<ByteBuffer>> script) throws IOException {
        this.script = script;
        channel = DatagramChannel.open();
        channel.bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
        thread = Thread.ofVirtual().start(this::serve);
    }

    static StunKey key() {
        return StunKey.longTerm(USERNAME, REALM, PASSWORD, StunPasswordAlgorithm.MD5);
    }

    /// {@return a 401 challenge to `request` with the given nonce}
    static ByteBuffer challenge(StunMessage request, String nonce) {
        return request.errorResponse(401, "Unauthenticated", List.of(new StunAttribute.Realm(REALM),
                new StunAttribute.Nonce(nonce))).encode(true);
    }

    /// {@return a success response to `request` signed with the long-term key}
    static ByteBuffer success(StunMessage request, List<StunAttribute> attributes) {
        return request.successResponse(attributes).encode(key(), StunIntegrity.HMAC_SHA1, true);
    }

    static boolean signed(StunMessage request) {
        return request.has(StunAttribute.MessageIntegrity.class) || request.has(StunAttribute.MessageIntegritySha256.class);
    }

    TurnServer turnServer() throws IOException {
        var local = (InetSocketAddress) channel.getLocalAddress();
        return new TurnServer("127.0.0.1", local.getPort(), TurnTransport.UDP);
    }

    TurnCredentials credentials() {
        return new TurnCredentials(USERNAME, PASSWORD);
    }

    List<StunMessage> received() {
        return received;
    }

    /// Sends a raw datagram to the last client that spoke to the server.
    void sendToClient(ByteBuffer datagram) throws IOException {
        channel.send(datagram, client);
    }

    private void serve() {
        var buffer = ByteBuffer.allocate(70_000);
        while (channel.isOpen()) {
            try {
                buffer.clear();
                var source = (InetSocketAddress) channel.receive(buffer);
                client = source;
                buffer.flip();
                StunMessage message;
                try {
                    message = StunMessage.decode(buffer).copy();
                } catch (Exception exception) {
                    continue;
                }
                received.add(message);
                for (var answer : script.apply(this, message)) {
                    channel.send(answer, source);
                }
            } catch (IOException exception) {
                return;
            }
        }
    }

    @Override
    public void close() throws IOException {
        channel.close();
        thread.interrupt();
    }
}
