package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunRetransmission;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// After an ICE restart the selected pair is retained under the old credentials; once its consent expires the
/// agent drops those credentials and their HMAC key, so Binding requests signed with them are no longer answered
/// with success, also after the new generation selected a pair of its own.
@DisplayName("IceAgent superseded credentials")
@Timeout(60)
class SupersededCredentialsAuthenticateAfterRetainedPairExpiresTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    @Test
    @DisplayName("refuses requests signed with the pre-restart credentials once the retained pair is gone")
    void oldCredentialsRefused() throws Exception {
        var defaults = IceTimers.DEFAULT;
        var timers = new IceTimers(defaults.pacing(), new StunRetransmission(Duration.ofMillis(100), 3, 2, false),
                Duration.ofSeconds(2), Duration.ofMillis(100), Duration.ofMillis(200), Duration.ofMillis(800),
                Duration.ofSeconds(2), Duration.ofSeconds(2), Duration.ofSeconds(2));
        var network = new MemoryNetworkStack.Network();
        var peerStack = new MemoryNetworkStack(network, List.of(address("10.0.0.2")));
        DatagramEndpoint peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000));
        var first = IceParameters.generate();
        var second = IceParameters.generate();
        var oldLocal = IceParameters.generate();
        var answerWith = new AtomicReference<IceParameters>(first);
        var responses = new LinkedBlockingQueue<StunMessage>();
        var agentAddress = new AtomicReference<InetSocketAddress>();
        var reader = Thread.ofVirtual().start(() -> {
            var buffer = ByteBuffer.allocate(2048);
            while (true) {
                try {
                    buffer.clear();
                    var source = peer.receive(buffer);
                    var message = StunMessage.decode(buffer.flip());
                    if (message.messageClass() == StunClass.REQUEST) {
                        agentAddress.set(source);
                        var credentials = answerWith.get();
                        var username = message.attribute(StunAttribute.Username.class).orElseThrow().value();
                        if (credentials != null && username.startsWith(credentials.usernameFragment() + ":")) {
                            peer.send(message.successResponse(List.of(new StunAttribute.XorMappedAddress(source)))
                                    .encode(credentials.key(), StunIntegrity.HMAC_SHA1, true), source);
                        }
                    } else {
                        responses.add(message);
                    }
                } catch (Exception exception) {
                    return;
                }
            }
        });
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .localParameters(oldLocal).timers(timers).tcpCandidates(false).role(IceRole.CONTROLLING).build()) {
            agent.setRemoteParameters(first);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.gather();
            await(() -> agent.state() == IceTransportState.CONNECTED || agent.state() == IceTransportState.COMPLETED,
                    "the first generation to connect");
            // the application restarts ICE; the selected pair is retained under the old credentials
            agent.restart(IceParameters.generate());
            // the peer goes silent on the old generation, so the retained pair's consent expires
            answerWith.set(null);
            await(() -> agent.selectedPair().isEmpty(), "the retained pair's consent to expire");
            // the new generation connects
            answerWith.set(second);
            agent.setRemoteParameters(second);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            await(() -> agent.selectedPair().isPresent(), "the new generation to select a pair");
            // a Binding request signed with the credentials the restart replaced, which nothing uses any more
            var probe = StunMessage.request(StunMethod.BINDING, List.of(
                    new StunAttribute.Username(oldLocal.usernameFragment() + ":" + first.usernameFragment()),
                    new StunAttribute.Priority(1L << 24), new StunAttribute.IceControlled(42)));
            responses.clear();
            peer.send(probe.encode(oldLocal.key(), StunIntegrity.HMAC_SHA1, true), agentAddress.get());
            StunMessage answer = null;
            var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            while (answer == null && System.nanoTime() < deadline) {
                var next = responses.poll(100, TimeUnit.MILLISECONDS);
                if (next != null && next.transactionId().equals(probe.transactionId())) {
                    answer = next;
                }
            }
            assertNotNull(answer, "the agent did not answer the probe at all");
            assertNotEquals(StunClass.SUCCESS_RESPONSE, answer.messageClass(),
                    "a request signed with credentials superseded by the restart, whose retained pair is gone, was"
                            + " authenticated and answered with success");
        } finally {
            peer.close();
            reader.interrupt();
        }
    }
}
