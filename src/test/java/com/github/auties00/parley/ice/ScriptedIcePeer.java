package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunKey;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiPredicate;

/// A remote ICE peer scripted by a test: UDP sockets on the IPv4 loopback address that answer the Binding requests
/// an agent sends them (when the test's policy allows) and record every request and response they receive.
final class ScriptedIcePeer implements AutoCloseable {
    /// The peer's ICE parameters.
    final IceParameters parameters = IceParameters.generate(false);

    /// The username fragment the peer's candidates carry, its parameters' unless the test gave credentials.
    final String usernameFragment;

    /// The key the peer verifies requests and signs responses with, its parameters' unless the test gave credentials.
    final StunKey key;

    /// Whether the username fragment is one a candidate's `ufrag` attribute can carry.
    private final boolean signalledUfrag;

    /// The sockets, one per remote candidate.
    final List<DatagramSocket> sockets = new ArrayList<>();

    /// Every STUN message received, with the index of the socket it arrived on.
    final List<Received> received = new CopyOnWriteArrayList<>();

    /// Whether a request arriving on socket `index` is answered now.
    private volatile BiPredicate<Integer, StunMessage> answer = (_, _) -> true;

    /// The agent's local parameters, for the requests the peer sends.
    private volatile IceParameters agentParameters;

    /// One received STUN message.
    record Received(int socket, StunMessage message, InetSocketAddress source) {
    }

    ScriptedIcePeer(int count) throws SocketException {
        this(count, null);
    }

    /// Creates a peer whose checks verify under `credentials` instead of its parameters, or under its parameters for
    /// `null`.
    ScriptedIcePeer(int count, IceCredentials credentials) throws SocketException {
        this.usernameFragment = credentials == null ? parameters.usernameFragment() : credentials.usernameFragment();
        this.key = credentials == null ? parameters.key() : credentials.integrityKey();
        this.signalledUfrag = credentials == null;
        for (var index = 0; index < count; index++) {
            var socket = new DatagramSocket(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
            sockets.add(socket);
            var socketIndex = index;
            Thread.ofVirtual().start(() -> read(socketIndex, socket));
        }
    }

    void answerWhen(BiPredicate<Integer, StunMessage> policy) {
        this.answer = policy;
    }

    void agentParameters(IceParameters parameters) {
        this.agentParameters = parameters;
    }

    InetSocketAddress address(int index) {
        return (InetSocketAddress) sockets.get(index).getLocalSocketAddress();
    }

    /// {@return a host candidate of socket `index` with the given local preference}
    IceCandidate hostCandidate(int index, int localPreference) {
        return new IceCandidate("p" + index, 1, IceProtocol.UDP, IceCandidate.computePriority(126, localPreference, 1),
                "127.0.0.1", address(index).getPort(), IceCandidateType.HOST, java.util.Optional.empty(),
                java.util.Optional.empty(),
                signalledUfrag ? java.util.Optional.of(usernameFragment) : java.util.Optional.empty(),
                java.util.Optional.empty());
    }

    /// Sends a Binding request to `target` from socket `index`, signed with the agent's key.
    void sendRequest(int index, InetSocketAddress target, long priority, List<StunAttribute> extra) throws Exception {
        var attributes = new ArrayList<StunAttribute>(List.of(
                new StunAttribute.Username(agentParameters.usernameFragment() + ":" + usernameFragment),
                new StunAttribute.Priority(priority),
                new StunAttribute.IceControlled(42L)));
        attributes.addAll(extra);
        var encoded = StunMessage.request(StunMethod.BINDING, attributes)
                .encode(agentParameters.key(), StunIntegrity.HMAC_SHA1, true);
        send(index, encoded, target);
    }

    private void send(int index, ByteBuffer encoded, InetSocketAddress target) throws Exception {
        var bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        sockets.get(index).send(new DatagramPacket(bytes, bytes.length, target));
    }

    private void read(int index, DatagramSocket socket) {
        var buffer = new byte[2048];
        while (!socket.isClosed()) {
            var packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(packet);
                var data = ByteBuffer.wrap(java.util.Arrays.copyOf(packet.getData(), packet.getLength()));
                if (!StunMessage.isStun(data)) {
                    continue;
                }
                var message = StunMessage.decode(data);
                var source = (InetSocketAddress) packet.getSocketAddress();
                received.add(new Received(index, message, source));
                if (message.messageClass() == StunClass.REQUEST && message.verifyIntegrity(key)
                        && answer.test(index, message)) {
                    var response = message.successResponse(List.of(new StunAttribute.XorMappedAddress(source)))
                            .encode(key, StunIntegrity.HMAC_SHA1, true);
                    send(index, response, source);
                }
            } catch (Exception exception) {
                if (socket.isClosed()) {
                    return;
                }
            }
        }
    }

    /// {@return the requests received on socket `index`}
    long requests(int index) {
        return received.stream().filter(entry -> entry.socket() == index
                && entry.message().messageClass() == StunClass.REQUEST).count();
    }

    /// {@return the requests received on socket `index` that carry `USE-CANDIDATE`}
    long nominations(int index) {
        return received.stream().filter(entry -> entry.socket() == index
                && entry.message().messageClass() == StunClass.REQUEST
                && entry.message().has(StunAttribute.UseCandidate.class)).count();
    }

    @Override
    public void close() {
        sockets.forEach(DatagramSocket::close);
    }
}
