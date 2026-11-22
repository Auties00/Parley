package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.MemoryNetworkStack.NatType;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.turn.MemoryTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Two Parley agents on an in-memory network: one behind a port-restricted NAT, which lets a datagram in only from an
/// address its host sent to, the other on the public network and following its interfaces with
/// [IceAgent.Builder#networkPollInterval(Duration)]. Once they are connected the public agent's address changes; it
/// gathers a host candidate on the new address and the test trickles it to the NATed agent, as the builder tells the
/// application to.
@DisplayName("A remote candidate trickled after the nomination")
@Timeout(120)
class TrickledCandidateAfterNominationTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("is checked once the selected pair is lost, so a handover of the peer recovers without an ICE restart")
    void handoverOfThePeerRecovers() throws Exception {
        var network = new MemoryNetworkStack.Network();
        try (var server = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                InetAddress.ofLiteral("203.0.113.1"))) {
            var stun = List.of(new IceServer(List.of(URI.create(server.stunUri())), Optional.empty(), Optional.empty()));
            var natedStack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.PORT_RESTRICTED_CONE, false));
            var movingStack = new MemoryNetworkStack(network, List.of(address("198.51.100.9")));
            var atNated = new IceTestPeers.Inbox();
            var atMoving = new IceTestPeers.Inbox();
            var nated = IceAgent.builder().networkStack(natedStack).iceServers(stun).tcpCandidates(false)
                    .role(IceRole.CONTROLLING).receiver(atNated);
            var moving = IceAgent.builder().networkStack(movingStack).tcpCandidates(false)
                    .role(IceRole.CONTROLLED).receiver(atMoving).networkPollInterval(Duration.ofMillis(200));
            // IceTestPeers trickles every candidate either agent gathers to the other, at any time
            try (var peers = new IceTestPeers(nated, moving, _ -> true, _ -> true)) {
                peers.gather();
                peers.awaitConnected(Duration.ofSeconds(20));
                assertTrue(crosses(peers.first, atMoving, (byte) 1, Duration.ofSeconds(10)), "NATed -> public before the move");
                assertTrue(crosses(peers.second, atNated, (byte) 1, Duration.ofSeconds(10)), "public -> NATed before the move");

                // the public agent's address changes, as in a handover from one network to another
                movingStack.setInterfaces(List.of(address("198.51.100.19")));
                var trickled = System.nanoTime() + Duration.ofSeconds(10).toNanos();
                while (peers.first.remoteCandidates().stream().noneMatch(candidate -> candidate.address().equals("198.51.100.19"))) {
                    assertTrue(System.nanoTime() < trickled, "the candidate on the new address was trickled to the NATed agent");
                    Thread.sleep(20);
                }

                // nothing but the NATed agent's own check to the new address can open its NAT for the peer
                var deadline = System.nanoTime() + Duration.ofSeconds(75).toNanos();
                var forth = false;
                var back = false;
                while (!(forth && back) && System.nanoTime() < deadline
                        && !(peers.first.state() == IceTransportState.FAILED && peers.second.state() == IceTransportState.FAILED)) {
                    forth |= crosses(peers.first, atMoving, (byte) 2, Duration.ofMillis(100));
                    back |= crosses(peers.second, atNated, (byte) 2, Duration.ofMillis(100));
                }
                var pairs = peers.first.statistics().pairs().stream().map(pair -> pair.pair() + " " + pair.state()).toList();
                assertTrue(forth && back, "after the peer moved to 198.51.100.19 and trickled its new candidate, no data crosses"
                        + " (NATed -> moved: " + forth + ", moved -> NATed: " + back + "); the NATed agent is "
                        + peers.first.state() + " and the moved one " + peers.second.state() + "; the NATed agent holds the"
                        + " remote candidates " + peers.first.remoteCandidates().stream().map(candidate -> candidate.address()
                        + ":" + candidate.port()).toList() + " but only the pairs " + pairs);
            }
        }
    }

    /// {@return whether a datagram tagged `tag` sent by `sender` reaches `inbox` within `timeout`}
    private static boolean crosses(IceAgent sender, IceTestPeers.Inbox inbox, byte tag, Duration timeout) throws Exception {
        var deadline = System.nanoTime() + timeout.toNanos();
        do {
            try {
                sender.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, tag, 1, 2}));
            } catch (IOException notConnected) {
                // no selected pair, or consent on it expired
            }
            byte[] received;
            while ((received = inbox.next(Duration.ofMillis(20))) != null) {
                if (received[1] == tag) {
                    return true;
                }
            }
        } while (System.nanoTime() < deadline);
        return false;
    }
}
