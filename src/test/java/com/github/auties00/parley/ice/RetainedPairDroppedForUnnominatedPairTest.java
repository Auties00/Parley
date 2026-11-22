package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.DatagramPacket;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A full controlled agent on the loopback interface under simulated time, checked by a scripted controlling peer.
/// The peer nominates the pair of its first socket; then both sides restart ICE, and the peer signals the new
/// generation's candidates on two other sockets while it keeps sending its media on the pair the restart retained.
/// The retained pair's nomination belongs to the old generation, so it must not conclude the new checklist and let
/// the controlled agent select a valid pair the peer never nominated.
@DisplayName("The pair retained across an ICE restart on the controlled side")
@Timeout(60)
class RetainedPairDroppedForUnnominatedPairTest {
    @Test
    @DisplayName("keeps carrying the peer's media until the peer nominates a pair of the new generation")
    void retainedUntilNomination() throws Exception {
        var time = new ManualTime();
        var inbox = new IceTestPeers.Inbox();
        try (var peer = new ScriptedIcePeer(3);
             var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLED).receiver(inbox)
                     .clock(time).scheduler(time.scheduler()).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
            agent.setRemoteParameters(peer.parameters);
            agent.addRemoteCandidate(peer.hostCandidate(0, 65535));
            agent.endOfRemoteCandidates();
            peer.agentParameters(agent.localParameters());
            var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            for (var step = 0; step < 200 && agent.statistics().pairs().stream()
                    .noneMatch(pair -> pair.state() == IceCandidatePairState.SUCCEEDED); step++) {
                time.advanceSlowly(Duration.ofMillis(50), Duration.ofMillis(50));
            }
            nominate(peer, agent.localParameters(), peer.parameters.usernameFragment(), 0, target);
            time.advanceSlowly(Duration.ofSeconds(2), Duration.ofMillis(50));
            assertEquals(peer.address(0).getPort(), agent.selectedPair().orElseThrow().remote().port());
            assertTrue(deliversFrom(peer, 0, target, inbox, time), "no media before the restart");

            // both sides restart; the peer keeps its password, so the scripted peer answers both generations
            var retainedLocal = agent.localParameters();
            agent.restart(IceParameters.generate());
            var peerRestarted = new IceParameters("peernewgeneration", peer.parameters.password(), false);
            agent.setRemoteParameters(peerRestarted);
            for (var index = 1; index <= 2; index++) {
                agent.addRemoteCandidate(new IceCandidate("q" + index, 1, IceProtocol.UDP,
                        IceCandidate.computePriority(126, 65535 - index * 100, 1), "127.0.0.1",
                        peer.address(index).getPort(), IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.empty()));
            }
            agent.endOfRemoteCandidates();

            // the agent checks the new generation; the peer answers but has not nominated a pair of it yet, and
            // its media still flows on the retained pair
            var lost = 0;
            for (var round = 0; round < 20; round++) {
                time.advanceSlowly(Duration.ofMillis(100), Duration.ofMillis(50));
                if (!deliversFrom(peer, 0, target, inbox, time)) {
                    lost++;
                }
            }
            var selected = agent.selectedPair().orElseThrow();
            var pairs = agent.statistics().pairs().stream().map(pair -> pair.pair().remote().port() + " gen "
                    + pair.generation() + " " + pair.state() + (pair.nominated() ? " nominated" : "")
                    + (pair.selected() ? " selected" : "")).toList();
            assertEquals(0, lost, "rounds whose media on the retained pair the agent dropped; selected "
                    + selected + ", pairs " + pairs + ", retained ufrag " + retainedLocal.usernameFragment());
            assertEquals(peer.address(0).getPort(), selected.remote().port(),
                    "the agent selected a pair the peer never nominated: " + pairs);
        }
    }

    /// Sends one RTP-looking datagram from the peer's socket `index` and reports whether the agent delivered it.
    private static boolean deliversFrom(ScriptedIcePeer peer, int index, InetSocketAddress target,
                                        IceTestPeers.Inbox inbox, ManualTime time) throws Exception {
        var payload = new byte[]{(byte) 0x80, 0x60, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7};
        peer.sockets.get(index).send(new DatagramPacket(payload, payload.length, target));
        return inbox.next(Duration.ofMillis(500)) != null;
    }

    /// Sends a nominating check from the peer's socket `index`, with `ICE-CONTROLLING`, to the agent.
    private static void nominate(ScriptedIcePeer peer, IceParameters local, String peerUfrag, int index,
                                 InetSocketAddress target) throws Exception {
        var request = StunMessage.request(StunMethod.BINDING, List.of(
                new StunAttribute.Username(local.usernameFragment() + ":" + peerUfrag),
                new StunAttribute.Priority(IceCandidate.computePriority(110, 65535, 1)),
                new StunAttribute.IceControlling(Long.MAX_VALUE),
                new StunAttribute.UseCandidate()));
        var encoded = request.encode(local.key(), StunIntegrity.HMAC_SHA1, true);
        var bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        peer.sockets.get(index).send(new DatagramPacket(bytes, bytes.length, target));
    }
}
