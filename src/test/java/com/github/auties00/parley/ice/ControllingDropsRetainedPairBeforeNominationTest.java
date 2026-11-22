package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.DatagramPacket;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A full controlling agent on the loopback interface under simulated time, and a scripted controlled peer with three
/// sockets. The agent nominates the pair of the peer's first socket; then both sides restart ICE and the peer signals
/// the new generation's candidates on its two other sockets, answering the checks of the lower-priority one only, so
/// the agent waits the nomination delay before it nominates. The controlled peer keeps sending its media on the pair
/// the restart retained until a nominating check of the new generation reaches it (RFC 8445 section 12.1), so the
/// agent keeps that pair, its route and its credentials until then, although a pair of the new generation is valid.
@DisplayName("The pair retained across an ICE restart on the controlling side")
@Timeout(60)
class ControllingDropsRetainedPairBeforeNominationTest {
    @Test
    @DisplayName("keeps receiving the peer's media on the retained pair until the peer is told the new pair")
    void retainedUntilNominated() throws Exception {
        var time = new ManualTime();
        var inbox = new IceTestPeers.Inbox();
        try (var peer = new ScriptedIcePeer(3);
             var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).receiver(inbox)
                     .clock(time).scheduler(time.scheduler()).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
            agent.setRemoteParameters(peer.parameters);
            agent.addRemoteCandidate(peer.hostCandidate(0, 65535));
            agent.endOfRemoteCandidates();
            peer.agentParameters(agent.localParameters());
            var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            for (var step = 0; step < 200 && nominations(peer, 0) == 0; step++) {
                time.advanceSlowly(Duration.ofMillis(50), Duration.ofMillis(50));
            }
            time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(50));
            assertEquals(peer.address(0).getPort(), agent.selectedPair().orElseThrow().remote().port());
            assertTrue(deliversFrom(peer, 0, target, inbox), "no media before the restart");

            // both sides restart; the peer keeps its password, so the scripted peer answers both generations; its
            // first new candidate is the lower-priority one, so the agent waits the nomination delay for the other
            agent.restart(IceParameters.generate());
            agent.setRemoteParameters(new IceParameters("peernewgeneration", peer.parameters.password(), false));
            for (var index = 1; index <= 2; index++) {
                agent.addRemoteCandidate(new IceCandidate("q" + index, 1, IceProtocol.UDP,
                        IceCandidate.computePriority(126, 60000 + index * 100, 1), "127.0.0.1",
                        peer.address(index).getPort(), IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.empty()));
            }
            // the peer answers the pair of its first new socket at once, the other one never
            peer.answerWhen((socket, _) -> socket != 2);

            var dropped = new ArrayList<String>();
            for (var step = 0; step < 40 && nominations(peer, 1) + nominations(peer, 2) == 0; step++) {
                time.advanceSlowly(Duration.ofMillis(25), Duration.ofMillis(25));
                if (nominations(peer, 1) + nominations(peer, 2) == 0 && !deliversFrom(peer, 0, target, inbox)) {
                    dropped.add(step * 25 + " ms, selected " + agent.selectedPair().orElse(null));
                }
            }
            assertEquals(new ArrayList<String>(), dropped, "the peer's media on the retained pair, sent before any"
                    + " nominating check of the new generation reached it, was dropped");
            assertTrue(nominations(peer, 1) > 0, "the agent never nominated the valid pair of the new generation");
            time.advanceSlowly(Duration.ofMillis(500), Duration.ofMillis(50));
            assertEquals(peer.address(1).getPort(), agent.selectedPair().orElseThrow().remote().port());
        }
    }

    private static long nominations(ScriptedIcePeer peer, int socket) {
        return peer.received.stream().filter(entry -> entry.socket() == socket
                && entry.message().messageClass() == StunClass.REQUEST
                && entry.message().has(StunAttribute.UseCandidate.class)).count();
    }

    /// Sends one RTP-looking datagram from the peer's socket `index` and reports whether the agent delivered it.
    private static boolean deliversFrom(ScriptedIcePeer peer, int index, InetSocketAddress target,
                                        IceTestPeers.Inbox inbox) throws Exception {
        var payload = new byte[]{(byte) 0x80, 0x60, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7};
        peer.sockets.get(index).send(new DatagramPacket(payload, payload.length, target));
        return inbox.next(Duration.ofMillis(300)) != null;
    }
}
