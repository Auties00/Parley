package com.github.auties00.parley.ice;

import com.github.auties00.parley.mdns.MemoryMdnsLink;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.turn.MemoryTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An agent with a relayed candidate and a peer on the same in-memory network that hides its host address behind an
/// mDNS name. The peer's connectivity check reaches the agent's host candidate before the peer's `.local` candidate
/// arrives through signalling, so the agent first learns the peer's address as a peer-reflexive candidate; the
/// `.local` candidate then arrives and resolves to the same address.
@DisplayName("Relay pairs with a peer host hidden behind an mDNS name")
@Timeout(60)
class RelayPairWithHiddenPeerHostTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("forms no pair of its relayed candidate with the mDNS candidate, and names the hidden address to no TURN server")
    void hiddenHostStaysOffTheRelay() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var link = new MemoryMdnsLink();
        try (var server = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                InetAddress.ofLiteral("203.0.113.1"))) {
            var turn = List.of(new IceServer(List.of(URI.create(server.turnUri())), Optional.of("user"), Optional.of("password")));
            var agentCandidates = new CopyOnWriteArrayList<IceCandidate>();
            var peerCandidates = new CopyOnWriteArrayList<IceCandidate>();
            try (var agent = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("192.0.2.10"))))
                    .iceServers(turn).tcpCandidates(false).role(IceRole.CONTROLLING)
                    .mdnsFactory(IceTestPeers.memoryMdns(link, "10.9.0.1"))
                    .eventListener(event -> {
                        if (event instanceof IceEvent.CandidateGathered(var candidate, var source)) {
                            agentCandidates.add(candidate);
                        }
                    }).build();
                 var peer = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("192.0.2.20"))))
                         .tcpCandidates(false).role(IceRole.CONTROLLED).hostCandidatePolicy(HostCandidatePolicy.MDNS)
                         .mdnsFactory(IceTestPeers.memoryMdns(link, "10.9.0.2"))
                         .eventListener(event -> {
                             if (event instanceof IceEvent.CandidateGathered(var candidate, var source)) {
                                 peerCandidates.add(candidate);
                             }
                         }).build()) {
                agent.gather();
                peer.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(20)));
                assertTrue(peer.awaitGatheringComplete(Duration.ofSeconds(20)));
                assertTrue(agent.localCandidates().stream().anyMatch(candidate -> candidate.type() == IceCandidateType.RELAY),
                        "the agent has a relayed candidate");
                assertTrue(peerCandidates.stream().allMatch(IceCandidate::isMdns), "the peer signals only its .local name");
                agent.setRemoteParameters(peer.localParameters());
                peer.setRemoteParameters(agent.localParameters());

                // the peer checks the agent's host candidate before its own candidate crossed the signalling channel
                agentCandidates.stream().filter(candidate -> candidate.type() == IceCandidateType.HOST)
                        .forEach(peer::addRemoteCandidate);
                var learned = System.nanoTime() + Duration.ofSeconds(10).toNanos();
                while (agent.remoteCandidates().isEmpty()) {
                    assertTrue(System.nanoTime() < learned, "the peer's check revealed its address to the agent");
                    Thread.sleep(20);
                }
                // then the .local candidate arrives and resolves to the address the check came from
                peerCandidates.forEach(agent::addRemoteCandidate);
                var resolved = System.nanoTime() + Duration.ofSeconds(10).toNanos();
                while (agent.remoteCandidates().stream().noneMatch(IceCandidate::isMdns)) {
                    assertTrue(System.nanoTime() < resolved, "the .local candidate resolved");
                    Thread.sleep(20);
                }
                Thread.sleep(500);

                // draft-ietf-mmusic-mdns-ice-candidates section 3.3.2: "the ICE agent MUST NOT form candidate pairs
                // between its own relay candidates and remote mDNS candidates", as the TURN server would learn the
                // address the name hides
                var relayed = agent.statistics().pairs().stream()
                        .filter(pair -> pair.pair().local().type() == IceCandidateType.RELAY && pair.pair().remote().isMdns())
                        .map(pair -> pair.pair() + " " + pair.state()).toList();
                var named = new ArrayList<String>();
                for (var sent : network.sent()) {
                    if (!sent.to().getAddress().getHostAddress().equals("203.0.113.1")) {
                        continue;
                    }
                    try {
                        var message = StunMessage.decode(ByteBuffer.wrap(sent.bytes()));
                        message.attribute(StunAttribute.XorPeerAddress.class)
                                .filter(target -> target.address().getAddress().getHostAddress().equals("192.0.2.20"))
                                .ifPresent(target -> named.add(message.method() + " " + message.messageClass()));
                    } catch (StunFormatException notStun) {
                        // ChannelData
                    }
                }
                assertEquals(List.of(), relayed, "the checklist pairs the relayed candidate with the peer's mDNS candidate;"
                        + " the TURN server was sent " + named.stream().distinct().toList() + " for the hidden address 192.0.2.20");
                assertEquals(List.of(), named.stream().distinct().toList(),
                        "the TURN server was told the address the peer hides behind its .local name");
            }
        }
    }
}
