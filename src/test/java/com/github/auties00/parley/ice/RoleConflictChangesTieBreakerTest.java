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
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A controlling agent against a scripted peer on the loopback interface that answers the first check with a signed
/// 487 Role Conflict and every later one with a success, recording the role attribute of each request.
@DisplayName("Tie-breaker after a 487 Role Conflict (RFC 8445 section 7.2.5.1)")
@Timeout(30)
class RoleConflictChangesTieBreakerTest {
    @Test
    @DisplayName("the check repeated after a 487 carries the new role and a new tie-breaker value")
    void tieBreakerChanges() throws Exception {
        var peerParameters = IceParameters.generate(false);
        var requests = new CopyOnWriteArrayList<StunMessage>();
        try (var socket = new DatagramSocket(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
             var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).build()) {
            Thread.ofVirtual().start(() -> {
                var buffer = new byte[2048];
                while (!socket.isClosed()) {
                    try {
                        var packet = new DatagramPacket(buffer, buffer.length);
                        socket.receive(packet);
                        var data = ByteBuffer.wrap(Arrays.copyOf(packet.getData(), packet.getLength()));
                        if (!StunMessage.isStun(data)) {
                            continue;
                        }
                        var request = StunMessage.decode(data);
                        if (request.messageClass() != StunClass.REQUEST || !request.verifyIntegrity(peerParameters.key())) {
                            continue;
                        }
                        var source = (InetSocketAddress) packet.getSocketAddress();
                        var first = requests.isEmpty();
                        requests.add(request);
                        var response = first
                                ? request.errorResponse(StunAttribute.ErrorCode.ROLE_CONFLICT, "Role Conflict", List.of())
                                : request.successResponse(List.of(new StunAttribute.XorMappedAddress(source)));
                        var encoded = response.encode(peerParameters.key(), StunIntegrity.HMAC_SHA1, true);
                        var bytes = new byte[encoded.remaining()];
                        encoded.get(bytes);
                        socket.send(new DatagramPacket(bytes, bytes.length, source));
                    } catch (Exception exception) {
                        if (socket.isClosed()) {
                            return;
                        }
                    }
                }
            });
            agent.gather();
            agent.setRemoteParameters(peerParameters);
            agent.addRemoteCandidate(new IceCandidate("p", 1, IceProtocol.UDP, IceCandidate.computePriority(126, 65535, 1),
                    "127.0.0.1", socket.getLocalPort(), IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                    Optional.of(peerParameters.usernameFragment()), Optional.empty()));
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (requests.size() < 2 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(requests.size() >= 2, "the agent repeated the check after the 487");
            var before = requests.get(0).attribute(StunAttribute.IceControlling.class).orElseThrow().tieBreaker();
            // section 7.2.5.1: the agent that sent ICE-CONTROLLING switches to the controlled role
            assertEquals(IceRole.CONTROLLED, agent.role());
            var after = requests.get(1).attribute(StunAttribute.IceControlled.class).orElseThrow().tieBreaker();
            // section 7.2.5.1: "The agent MUST change the tiebreaker value."
            assertNotEquals(Long.toUnsignedString(before), Long.toUnsignedString(after),
                    "the check sent after the role switch carries the tie-breaker of the check the 487 answered");
        }
    }
}
