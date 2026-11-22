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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A full agent against a scripted peer on the loopback interface that first answers every check, then answers the
/// consent checks with an authenticated 403 Forbidden, the immediate revocation of consent of RFC 7675 section 5.2.
@DisplayName("Consent revoked by an authenticated 403 response (RFC 7675 section 5.2)")
@Timeout(30)
class ConsentNotRevokedByForbiddenResponseTest {
    @Test
    @DisplayName("stops sending on the selected pair once the peer answers its consent checks with a signed 403")
    void forbiddenRevokesConsent() throws Exception {
        var peerParameters = IceParameters.generate(false);
        var forbid = new AtomicBoolean();
        var forbidden = new AtomicInteger();
        var defaults = IceTimers.DEFAULT;
        // a consent check about every 200 ms; consent still expires only after the 30 s of RFC 7675 section 5.1
        var timers = new IceTimers(defaults.pacing(), defaults.checkRetransmission(), defaults.reliableCheckTimeout(),
                defaults.nominationDelay(), Duration.ofMillis(200), defaults.disconnectedAfter(), defaults.consentExpiry(),
                defaults.gatherTimeout(), defaults.resolveTimeout());
        try (var socket = new DatagramSocket(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
             var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).timers(timers).build()) {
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
                        StunMessage response;
                        if (forbid.get()) {
                            response = request.errorResponse(StunAttribute.ErrorCode.FORBIDDEN, "Forbidden", List.of());
                            forbidden.incrementAndGet();
                        } else {
                            response = request.successResponse(List.of(new StunAttribute.XorMappedAddress(source)));
                        }
                        // valid and authenticated: signed with the key the agent verifies responses under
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
            agent.endOfRemoteCandidates();
            assertTrue(agent.awaitConnected(Duration.ofSeconds(10)), "the agent connects to the scripted peer");
            assertDoesNotThrow(() -> agent.send(ByteBuffer.wrap(new byte[]{1, 2, 3})), "consent holds while the peer answers");

            forbid.set(true);
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (forbidden.get() < 1 && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(forbidden.get() >= 1, "the peer answered a consent check with 403");
            // well past the next consent check, far short of the 30 s expiry
            Thread.sleep(500);

            assertThrows(IceException.class, () -> agent.send(ByteBuffer.wrap(new byte[]{1, 2, 3})),
                    "the peer revoked consent with " + forbidden.get() + " authenticated 403 responses, but the agent still"
                            + " sends on the pair: state " + agent.state() + ", selected " + agent.selectedPair());
        }
    }
}
