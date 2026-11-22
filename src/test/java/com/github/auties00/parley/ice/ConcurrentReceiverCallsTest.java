package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the [com.github.auties00.parley.net.PacketReceiver] contract on an agent with two host candidates: a
/// transport calls its receiver "one packet at a time and in arrival order", yet each socket of the agent has its own
/// reading thread that calls the receiver directly, so datagrams arriving on two candidates at once (a multihomed
/// host, a pair retained across a restart beside the new one, a relay beside a host path) reach the receiver from two
/// threads at the same time.
@DisplayName("IceAgent receiver calls")
@Timeout(60)
class ConcurrentReceiverCallsTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("never calls the receiver from two threads at once")
    void serial() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var agentStack = new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"), address("eth1", "10.0.0.2")));
        var peerStack = new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.9")));
        var inside = new AtomicInteger();
        var overlaps = new AtomicInteger();
        var received = new AtomicInteger();
        try (var agent = IceAgent.builder().networkStack(agentStack).tcpCandidates(false).role(IceRole.CONTROLLING)
                .receiver((packet, arrival) -> {
                    if (inside.incrementAndGet() > 1) {
                        overlaps.incrementAndGet();
                    }
                    var end = System.nanoTime() + 200_000;
                    while (System.nanoTime() < end) {
                        Thread.onSpinWait();
                    }
                    received.incrementAndGet();
                    inside.decrementAndGet();
                }).build()) {
            var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.9"), 0));
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
            var hosts = agent.localCandidates().stream().map(candidate -> candidate.socketAddress().orElseThrow()).toList();
            assertEquals(2, hosts.size(), "a host candidate on each interface: " + hosts);
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.9 "
                    + peer.localAddress().getPort() + " typ host"));
            // RFC 8445 section 12.1: media may arrive on any pair before the checks end
            var media = new byte[]{(byte) 0x80, 0x60, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1};
            for (var i = 0; i < 2000; i++) {
                peer.send(ByteBuffer.wrap(media), hosts.get(i % 2));
            }
            var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            while (received.get() < 2000 && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(2000, received.get(), "every datagram reached the receiver");
            assertEquals(0, overlaps.get(), "receiver calls that overlapped another one");
            peer.close();
        }
    }
}
