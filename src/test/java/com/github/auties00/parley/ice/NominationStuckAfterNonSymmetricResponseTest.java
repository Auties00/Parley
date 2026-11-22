package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A controlling agent whose nominating check is answered from another address than it went to: the peer's route
/// for that path changed (a multihomed peer, a NAT that moved the flow), so every answer on the path is
/// non-symmetric from then on and the pair fails (RFC 8445 section 7.2.5.2.1). A second path still answers; the
/// agent must nominate it, or a controlled peer never selects a pair.
@DisplayName("A nominating check answered non-symmetrically")
@Timeout(60)
class NominationStuckAfterNonSymmetricResponseTest {
    @Test
    @DisplayName("lets the controlling agent nominate the other valid pair")
    void nominatesTheOtherPair() throws Exception {
        var parameters = IceParameters.generate();
        var sockets = List.of(new DatagramSocket(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0)),
                new DatagramSocket(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0)));
        var moved = new AtomicBoolean();
        var nominations = new AtomicInteger[]{new AtomicInteger(), new AtomicInteger()};
        for (var index = 0; index < 2; index++) {
            var socket = sockets.get(index);
            var socketIndex = index;
            Thread.ofVirtual().start(() -> answer(socket, socketIndex, sockets, parameters, moved, nominations));
        }
        try (var agent = IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING).tcpCandidates(false).build()) {
            agent.setRemoteParameters(parameters);
            agent.gather();
            for (var index = 0; index < 2; index++) {
                agent.addRemoteCandidate(new IceCandidate("p" + index, 1, IceProtocol.UDP,
                        IceCandidate.computePriority(126, 60000 - index * 1000, 1), "127.0.0.1",
                        sockets.get(index).getLocalPort(), IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.empty()));
            }
            agent.endOfRemoteCandidates();
            var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            while (nominations[1].get() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(50);
            }
            assertTrue(nominations[1].get() > 0, () -> "the agent nominated the first path " + nominations[0].get()
                    + " time(s), whose answer came from elsewhere, and in 20 s never nominated the second path, which"
                    + " answers every check: state " + agent.state() + ", selected " + agent.selectedPair()
                    + ", pairs " + agent.statistics().pairs().stream().map(pair -> pair.pair() + " " + pair.state()
                    + (pair.nominated() ? " nominated" : "")).toList());
        } finally {
            sockets.forEach(DatagramSocket::close);
        }
    }

    /// Answers the checks that reach `socket`; once the first nominating check reached socket 0, its answers leave
    /// from socket 1.
    private static void answer(DatagramSocket socket, int index, List<DatagramSocket> sockets, IceParameters parameters,
                               AtomicBoolean moved, AtomicInteger[] nominations) {
        var buffer = new byte[2048];
        while (!socket.isClosed()) {
            try {
                var packet = new DatagramPacket(buffer, buffer.length);
                socket.receive(packet);
                var data = ByteBuffer.wrap(Arrays.copyOf(packet.getData(), packet.getLength()));
                if (!StunMessage.isStun(data)) {
                    continue;
                }
                var message = StunMessage.decode(data);
                if (message.messageClass() != StunClass.REQUEST || !message.verifyIntegrity(parameters.key())) {
                    continue;
                }
                var nominating = message.has(StunAttribute.UseCandidate.class);
                if (nominating) {
                    nominations[index].incrementAndGet();
                    if (index == 0) {
                        moved.set(true);
                    }
                }
                var source = (InetSocketAddress) packet.getSocketAddress();
                var encoded = message.successResponse(List.of(new StunAttribute.XorMappedAddress(source)))
                        .encode(parameters.key(), StunIntegrity.HMAC_SHA1, true);
                var bytes = new byte[encoded.remaining()];
                encoded.get(bytes);
                var from = index == 0 && moved.get() ? sockets.get(1) : socket;
                from.send(new DatagramPacket(bytes, bytes.length, source));
            } catch (Exception exception) {
                if (socket.isClosed()) {
                    return;
                }
            }
        }
    }
}
