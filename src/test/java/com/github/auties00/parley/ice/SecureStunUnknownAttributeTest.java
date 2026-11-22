package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.turn.TestCertificates;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import javax.net.ssl.SSLServerSocket;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 8489 section 6.3.4: "If the success response contains unknown comprehension-required attributes, the response
/// is discarded and the transaction is considered to have failed." A `stuns:` Binding success that carries one must
/// not yield a server-reflexive candidate, as the same response over UDP does not.
@DisplayName("stuns: Binding success with an unknown comprehension-required attribute")
@Timeout(60)
class SecureStunUnknownAttributeTest {
    @Test
    @DisplayName("gathers no server-reflexive candidate from the discarded response and reports a candidate error")
    void discarded() throws Exception {
        var answered = new AtomicInteger();
        try (var listener = (SSLServerSocket) TestCertificates.serverContext().getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.ofLiteral("127.0.0.1"))) {
            Thread.ofVirtual().start(() -> {
                while (!listener.isClosed()) {
                    try {
                        var socket = listener.accept();
                        Thread.ofVirtual().start(() -> answer(socket, answered));
                    } catch (IOException exception) {
                        return;
                    }
                }
            });
            var stack = NetworkStack.system(Thread.ofVirtual().factory(), TestCertificates.clientContext());
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = loopbackBuilder().networkStack(stack)
                    .iceServers(List.of(IceServer.of("stuns:localhost:" + listener.getLocalPort())))
                    .hostCandidatePolicy(HostCandidatePolicy.NONE).eventListener(events::add).build()) {
                agent.gather();
                var deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
                while (!events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE))) {
                    assertTrue(System.nanoTime() < deadline, "gathering did not end");
                    Thread.sleep(10);
                }
                assertTrue(answered.get() > 0, "the stuns: server was never asked");
                var reflexive = events.stream().filter(IceEvent.CandidateGathered.class::isInstance)
                        .map(IceEvent.CandidateGathered.class::cast)
                        .filter(event -> event.candidate().type() == IceCandidateType.SERVER_REFLEXIVE).toList();
                assertEquals(List.of(), reflexive, "a candidate came from a response that must be discarded");
                assertTrue(events.stream().anyMatch(event -> event instanceof IceEvent.CandidateError error
                                && error.reason().contains("0x7FAA")),
                        "the failed transaction was not reported as a candidate error");
            }
        }
    }

    private static void answer(Socket socket, AtomicInteger answered) {
        try (socket) {
            var input = new DataInputStream(socket.getInputStream());
            var header = new byte[20];
            input.readFully(header);
            var body = new byte[((header[2] & 0xFF) << 8) | (header[3] & 0xFF)];
            input.readFully(body);
            var request = StunMessage.decode(ByteBuffer.allocate(20 + body.length).put(header).put(body).flip());
            var source = (InetSocketAddress) socket.getRemoteSocketAddress();
            // 0x7FAA is an unassigned comprehension-required attribute type
            var response = request.successResponse(List.of(new StunAttribute.XorMappedAddress(source),
                    new StunAttribute.Unknown(0x7FAA, ByteBuffer.wrap(new byte[4])))).encode(true);
            var bytes = new byte[response.remaining()];
            response.get(bytes);
            socket.getOutputStream().write(bytes);
            socket.getOutputStream().flush();
            answered.incrementAndGet();
            Thread.sleep(2_000);
        } catch (Exception exception) {
            // the agent closed the connection
        }
    }
}
