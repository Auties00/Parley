package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.MemoryNetworkStack.NatType;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.turn.MemoryTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Connects two ICE agents that sit behind NATs of every RFC 4787 kind on an in-memory network, with a STUN and TURN
/// server on the public side, and checks which kind of pair carries the media: a direct one (server-reflexive or
/// peer-reflexive) wherever hole punching can work, the relay only where it cannot.
@DisplayName("ICE through NATs")
@Timeout(60)
class NatTraversalTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static boolean relayed(IceCandidatePair pair) {
        return pair.local().type() == IceCandidateType.RELAY || pair.remote().type() == IceCandidateType.RELAY;
    }

    @ParameterizedTest(name = "{0} and {1}: relayed = {2}")
    @CsvSource({
            "FULL_CONE, FULL_CONE, false",
            "RESTRICTED_CONE, PORT_RESTRICTED_CONE, false",
            "PORT_RESTRICTED_CONE, PORT_RESTRICTED_CONE, false",
            "FULL_CONE, SYMMETRIC, false",
            "RESTRICTED_CONE, SYMMETRIC, false",
            "PORT_RESTRICTED_CONE, SYMMETRIC, true",
            "SYMMETRIC, SYMMETRIC, true"
    })
    @DisplayName("selects a direct pair where hole punching works and the relay where it cannot")
    void traversal(NatType firstNat, NatType secondNat, boolean expectRelay) throws Exception {
        var network = new MemoryNetworkStack.Network();
        var serverStack = new MemoryNetworkStack(network, List.of(address("203.0.113.1")));
        try (var server = new MemoryTurnServer(serverStack, InetAddress.ofLiteral("203.0.113.1"))) {
            var servers = List.of(new IceServer(List.of(java.net.URI.create(server.stunUri()), java.net.URI.create(server.turnUri())),
                    Optional.of("user"), Optional.of("password")));
            var firstStack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), firstNat, false));
            var secondStack = new MemoryNetworkStack(network, List.of(address("10.1.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.2"), secondNat, false));
            var first = IceAgent.builder().networkStack(firstStack).iceServers(servers).tcpCandidates(false).role(IceRole.CONTROLLING);
            var second = IceAgent.builder().networkStack(secondStack).iceServers(servers).tcpCandidates(false).role(IceRole.CONTROLLED);
            try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                var pair = waitForNomination(peers.first);
                assertEquals(expectRelay, relayed(pair), pair::toString);
                var inbox = new IceTestPeers.Inbox();
                peers.second.setReceiver(inbox);
                var payload = new byte[]{(byte) 0x80, 0x60, 1, 2, 3, 4, 5, 6};
                assertArrayEquals(payload, sendUntilReceived(peers.first, inbox, payload));
            }
        }
    }

    @Test
    @DisplayName("still checks the relay pairs, the only ones that work, when ten addresses per side fill the checklist with host pairs")
    void fullChecklistKeepsRelayPairs() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var serverStack = new MemoryNetworkStack(network, List.of(address("203.0.113.1")));
        try (var server = new MemoryTurnServer(serverStack, InetAddress.ofLiteral("203.0.113.1"))) {
            var servers = List.of(new IceServer(List.of(java.net.URI.create(server.stunUri()), java.net.URI.create(server.turnUri())),
                    Optional.of("user"), Optional.of("password")));
            var firstAddresses = new java.util.ArrayList<NetworkInterfaceAddress>();
            var secondAddresses = new java.util.ArrayList<NetworkInterfaceAddress>();
            for (var index = 1; index <= 10; index++) {
                firstAddresses.add(new NetworkInterfaceAddress("eth" + index, InetAddress.ofLiteral("10.0.0." + index), 24,
                        false, false, false));
                secondAddresses.add(new NetworkInterfaceAddress("eth" + index, InetAddress.ofLiteral("10.1.0." + index), 24,
                        false, false, false));
            }
            var firstStack = new MemoryNetworkStack(network, firstAddresses,
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.SYMMETRIC, false));
            var secondStack = new MemoryNetworkStack(network, secondAddresses,
                    network.nat(InetAddress.ofLiteral("198.51.100.2"), NatType.SYMMETRIC, false));
            var first = IceAgent.builder().networkStack(firstStack).iceServers(servers).tcpCandidates(false).role(IceRole.CONTROLLING);
            var second = IceAgent.builder().networkStack(secondStack).iceServers(servers).tcpCandidates(false).role(IceRole.CONTROLLED);
            try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                var pair = waitForNomination(peers.first);
                assertTrue(relayed(pair), pair::toString);
                var inbox = new IceTestPeers.Inbox();
                peers.second.setReceiver(inbox);
                var payload = new byte[]{(byte) 0x80, 0x60, 1, 2, 3, 4, 5, 6};
                assertArrayEquals(payload, sendUntilReceived(peers.first, inbox, payload));
            }
        }
    }

    @Test
    @DisplayName("connects through the relay with a checklist of four pairs, forming the relay pairs once the host pairs fail")
    void smallChecklistLimit() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var serverStack = new MemoryNetworkStack(network, List.of(address("203.0.113.1")));
        try (var server = new MemoryTurnServer(serverStack, InetAddress.ofLiteral("203.0.113.1"))) {
            var servers = List.of(new IceServer(List.of(java.net.URI.create(server.stunUri()), java.net.URI.create(server.turnUri())),
                    Optional.of("user"), Optional.of("password")));
            var firstStack = new MemoryNetworkStack(network, List.of(address("10.0.0.1"), address("10.0.0.2")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.SYMMETRIC, false));
            var secondStack = new MemoryNetworkStack(network, List.of(address("10.1.0.1"), address("10.1.0.2")),
                    network.nat(InetAddress.ofLiteral("198.51.100.2"), NatType.SYMMETRIC, false));
            // checks that give up after 500 ms, so the host pairs that fill the checklist fail and make room for the
            // relay pairs waiting behind them well within the test's timeout
            var timers = new IceTimers(Duration.ofMillis(50), new com.github.auties00.parley.stun.StunRetransmission(
                    Duration.ofMillis(100), 3, 2, false), Duration.ofSeconds(2), Duration.ofMillis(500),
                    Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofSeconds(30), Duration.ofSeconds(5),
                    Duration.ofSeconds(5));
            var first = IceAgent.builder().networkStack(firstStack).iceServers(servers).tcpCandidates(false)
                    .role(IceRole.CONTROLLING).maxCandidatePairs(4).timers(timers);
            var second = IceAgent.builder().networkStack(secondStack).iceServers(servers).tcpCandidates(false)
                    .role(IceRole.CONTROLLED).maxCandidatePairs(4).timers(timers);
            try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
                peers.gather();
                peers.awaitConnected(TIMEOUT);
                assertTrue(relayed(waitForNomination(peers.first)));
            }
        }
        assertThrows(IllegalArgumentException.class, () -> IceAgent.builder().maxCandidatePairs(0));
    }

    @Test
    @DisplayName("reaches a host behind a symmetric NAT without any server, through the peer-reflexive candidate its checks reveal")
    void peerReflexiveWithoutServer() throws Exception {
        var network = new MemoryNetworkStack.Network();
        // no server: the symmetric side only learns its mapping toward the peer from the peer's answers
        var firstStack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.SYMMETRIC, false));
        var secondStack = new MemoryNetworkStack(network, List.of(address("198.51.100.9")));
        var first = IceAgent.builder().networkStack(firstStack).tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(secondStack).tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            var selected = waitForNomination(peers.second);
            assertEquals(IceCandidateType.PEER_REFLEXIVE, selected.remote().type(),
                    "the public side sees the NATed side only through its mapping: " + selected);
            assertEquals("198.51.100.1", selected.remote().address());
        }
    }

    @ParameterizedTest(name = "NATed side controlling = {0}, {1}")
    @CsvSource({"true, FULL_CONE", "false, FULL_CONE", "true, PORT_RESTRICTED_CONE", "false, PORT_RESTRICTED_CONE"})
    @DisplayName("resumes both directions within seconds of a NAT rebinding, without waiting for the disconnection delay")
    void natRebinding(boolean natedControls, NatType type) throws Exception {
        var network = new MemoryNetworkStack.Network();
        var nat = network.nat(InetAddress.ofLiteral("198.51.100.1"), type, false);
        var natedStack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")), nat);
        var openStack = new MemoryNetworkStack(network, List.of(address("198.51.100.9")));
        // a consent check every second, so the NATed side shows its new mapping at most 1.2 s after the rebinding,
        // while the disconnection delay stays at its 10 s
        var defaults = IceTimers.DEFAULT;
        var timers = new IceTimers(defaults.pacing(), defaults.checkRetransmission(), defaults.reliableCheckTimeout(),
                defaults.nominationDelay(), Duration.ofSeconds(1), defaults.disconnectedAfter(), defaults.consentExpiry(),
                defaults.gatherTimeout(), defaults.resolveTimeout());
        var nated = IceAgent.builder().networkStack(natedStack).tcpCandidates(false).timers(timers)
                .role(natedControls ? IceRole.CONTROLLING : IceRole.CONTROLLED);
        var open = IceAgent.builder().networkStack(openStack).tcpCandidates(false).timers(timers)
                .role(natedControls ? IceRole.CONTROLLED : IceRole.CONTROLLING);
        try (var peers = new IceTestPeers(nated, open, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            waitForNomination(peers.first);
            var before = waitForNomination(peers.second);
            var atNated = new IceTestPeers.Inbox();
            var atOpen = new IceTestPeers.Inbox();
            peers.first.setReceiver(atNated);
            peers.second.setReceiver(atOpen);
            var early = new byte[]{(byte) 0x80, 0x60, 1, 2, 3, 4, 5, 6};
            assertArrayEquals(early, sendUntilReceived(peers.first, atOpen, early));
            assertArrayEquals(early, sendUntilReceived(peers.second, atNated, early));
            nat.rebind();
            var late = new byte[]{(byte) 0x80, 0x60, 9, 9, 9, 9, 9, 9};
            var start = System.nanoTime();
            var openResumed = -1L;
            var natedResumed = -1L;
            while ((openResumed < 0 || natedResumed < 0) && System.nanoTime() - start < TIMEOUT.toNanos()) {
                peers.first.send(ByteBuffer.wrap(late));
                peers.second.send(ByteBuffer.wrap(late));
                if (openResumed < 0 && java.util.Arrays.equals(late, atOpen.next(Duration.ofMillis(50)))) {
                    openResumed = System.nanoTime() - start;
                }
                if (natedResumed < 0 && java.util.Arrays.equals(late, atNated.next(Duration.ofMillis(50)))) {
                    natedResumed = System.nanoTime() - start;
                }
            }
            assertTrue(openResumed >= 0, "nothing reached the public side after the rebinding");
            assertTrue(natedResumed >= 0, "nothing reached the NATed side after the rebinding");
            // a new mapping's check at most 1.2 s after the rebinding, then two probes of the old pair a second apart
            var bound = Duration.ofSeconds(6);
            assertTrue(openResumed < bound.toNanos(), "NATed -> public resumed after " + Duration.ofNanos(openResumed));
            assertTrue(natedResumed < bound.toNanos(), "public -> NATed resumed after " + Duration.ofNanos(natedResumed));
            var after = peers.second.selectedPair().orElseThrow();
            assertEquals(IceCandidateType.PEER_REFLEXIVE, after.remote().type(), after::toString);
            assertTrue(after.remote().port() != before.remote().port(), "the public side still sends to the old mapping");
        }
    }

    /// Waits until the agent's selected pair is nominated, and returns it.
    private static IceCandidatePair waitForNomination(IceAgent agent) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (System.nanoTime() < deadline) {
            if (agent.state() == IceTransportState.COMPLETED || agent.state() == IceTransportState.CONNECTED) {
                var selected = agent.selectedPair();
                if (selected.isPresent() && agent.statistics().pairs().stream()
                        .anyMatch(pair -> pair.nominated() && pair.state() == IceCandidatePairState.SUCCEEDED)) {
                    return selected.get();
                }
            }
            Thread.sleep(20);
        }
        return agent.selectedPair().orElseThrow();
    }

    /// Sends a datagram on the selected pair until it arrives, which a relay whose channel is still binding may need.
    private static byte[] sendUntilReceived(IceAgent sender, IceTestPeers.Inbox inbox, byte[] payload) throws Exception {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (System.nanoTime() < deadline) {
            sender.send(ByteBuffer.wrap(payload));
            var received = inbox.next(Duration.ofMillis(200));
            if (received != null) {
                return received;
            }
        }
        throw new AssertionError("no datagram crossed the selected pair");
    }
}
