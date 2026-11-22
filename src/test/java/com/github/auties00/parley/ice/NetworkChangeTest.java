package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Moves one of two connected agents to another network interface, as a Wi-Fi to cellular handover does, and checks
/// that media flows again: after an ICE restart, and without one when the agent follows the network.
@DisplayName("IceAgent network changes")
@Timeout(60)
class NetworkChangeTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    private static boolean selectedFrom(IceAgent agent, String ip) {
        return agent.selectedPair().map(pair -> pair.local().address().equals(ip)).orElse(false);
    }

    private static void exchange(IceAgent sender, IceAgent receiver) throws Exception {
        var inbox = new IceTestPeers.Inbox();
        receiver.setReceiver(inbox);
        var payload = new byte[]{(byte) 0x80, 0x60, 9, 8, 7, 6, 5, 4};
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (System.nanoTime() < deadline) {
            try {
                sender.send(ByteBuffer.wrap(payload));
            } catch (java.io.IOException exception) {
                // no pair selected yet
            }
            var received = inbox.next(Duration.ofMillis(100));
            if (received != null) {
                assertArrayEquals(payload, received);
                return;
            }
        }
        throw new AssertionError("no datagram crossed the selected pair");
    }

    @Test
    @DisplayName("gathers on the new interface at an ICE restart after a handover and reconnects")
    void restartAfterHandover() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var mobile = new MemoryNetworkStack(network, List.of(address("10.0.0.1")));
        var first = IceAgent.builder().networkStack(mobile).tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            exchange(peers.first, peers.second);
            mobile.setInterfaces(List.of(address("10.0.0.3")));
            var firstNew = IceParameters.generate();
            var secondNew = IceParameters.generate();
            peers.first.restart(firstNew);
            peers.second.restart(secondNew);
            peers.first.setRemoteParameters(secondNew);
            peers.second.setRemoteParameters(firstNew);
            await(() -> peers.first.gatheringState() == IceGatheringState.COMPLETE, "the restart's gathering");
            peers.first.localCandidates().forEach(peers.second::addRemoteCandidate);
            peers.second.localCandidates().forEach(peers.first::addRemoteCandidate);
            await(() -> selectedFrom(peers.first, "10.0.0.3"), "a pair from the new interface");
            assertTrue(peers.first.localCandidates().stream().noneMatch(candidate -> candidate.address().equals("10.0.0.1")),
                    "the candidate of the gone interface was removed");
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
        }
    }

    @Test
    @DisplayName("follows a handover without a restart when it polls the network, trickling the new candidate")
    void continualGathering() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var mobile = new MemoryNetworkStack(network, List.of(address("10.0.0.1")));
        var first = IceAgent.builder().networkStack(mobile).tcpCandidates(false).role(IceRole.CONTROLLING)
                .networkPollInterval(Duration.ofMillis(100));
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            exchange(peers.first, peers.second);
            mobile.setInterfaces(List.of(address("10.0.0.3")));
            await(() -> selectedFrom(peers.first, "10.0.0.3"), "a pair from the new interface");
            await(() -> peers.second.selectedPair().map(pair -> pair.remote().address().equals("10.0.0.3")).orElse(false),
                    "the peer to select it too");
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
            assertEquals(IceGatheringState.COMPLETE, peers.first.gatheringState());
        }
    }
}
