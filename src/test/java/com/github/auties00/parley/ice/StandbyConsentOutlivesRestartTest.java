package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that an ICE restart ([IceAgent#restart(IceParameters)]) stops the consent checks of the old generation's
/// standby pairs, so no check under the new credentials reaches a remote address only the old generation had.
@DisplayName("IceAgent standby consent across a restart")
@Timeout(60)
class StandbyConsentOutlivesRestartTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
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
    @DisplayName("sends no check to a remote address of the old generation once the new one selected its pair")
    void noConsentOnDroppedStandby() throws Exception {
        var defaults = IceTimers.DEFAULT;
        var timers = new IceTimers(defaults.pacing(), defaults.checkRetransmission(), defaults.reliableCheckTimeout(),
                Duration.ofMillis(100), Duration.ofMillis(300), Duration.ofSeconds(5), Duration.ofSeconds(10),
                Duration.ofSeconds(2), Duration.ofSeconds(2));
        var network = new MemoryNetworkStack.Network();
        var peerStack = new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.2"), address("eth1", "10.0.1.2")));
        var kept = new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000);
        var dropped = new InetSocketAddress(InetAddress.ofLiteral("10.0.1.2"), 9000);
        var oldRemote = IceParameters.generate();
        var newRemote = IceParameters.generate();
        var toDropped = new AtomicInteger();
        var counting = new AtomicBoolean();
        var sockets = List.of(peerStack.bindUdp(kept), peerStack.bindUdp(dropped));
        var readers = new ArrayList<Thread>();
        for (DatagramEndpoint socket : sockets) {
            readers.add(Thread.ofVirtual().start(() -> {
                var buffer = ByteBuffer.allocate(2048);
                while (true) {
                    try {
                        buffer.clear();
                        var source = socket.receive(buffer);
                        var message = StunMessage.decode(buffer.flip());
                        if (message.messageClass() != StunClass.REQUEST) {
                            continue;
                        }
                        if (socket.localAddress().equals(dropped) && counting.get()) {
                            toDropped.incrementAndGet();
                        }
                        var username = message.attribute(StunAttribute.Username.class).orElseThrow().value();
                        var credentials = username.startsWith(newRemote.usernameFragment() + ":") ? newRemote : oldRemote;
                        socket.send(message.successResponse(List.of(new StunAttribute.XorMappedAddress(source)))
                                .encode(credentials.key(), StunIntegrity.HMAC_SHA1, true), source);
                    } catch (Exception exception) {
                        return;
                    }
                }
            }));
        }
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"))))
                .timers(timers).tcpCandidates(false).role(IceRole.CONTROLLING).build()) {
            agent.setRemoteParameters(oldRemote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130705407 10.0.1.2 9000 typ host"));
            agent.gather();
            await(() -> agent.state() == IceTransportState.CONNECTED || agent.state() == IceTransportState.COMPLETED,
                    "the first generation to connect");
            await(() -> agent.statistics().pairs().stream()
                    .filter(pair -> pair.state() == IceCandidatePairState.SUCCEEDED).count() == 2, "both pairs to be valid");
            // a restart whose new generation no longer has the peer's second address
            agent.restart(IceParameters.generate());
            agent.setRemoteParameters(newRemote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            await(() -> agent.statistics().pairs().stream().anyMatch(pair -> pair.generation() == 1
                    && pair.nominated() && pair.state() == IceCandidatePairState.SUCCEEDED), "the new generation to nominate");
            counting.set(true);
            Thread.sleep(3000);
            assertEquals(0, toDropped.get(), "checks were still sent to " + dropped
                    + ", a remote address only the old generation had, after the new generation selected its pair");
        } finally {
            sockets.forEach(DatagramEndpoint::close);
            readers.forEach(Thread::interrupt);
        }
    }
}
