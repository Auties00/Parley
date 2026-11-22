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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A full controlled agent on the loopback interface under simulated time, checked by a scripted controlling peer
/// with two sockets, as a browser on a Wi-Fi and a cellular interface: the agent validates both pairs and selects
/// the first, which the peer nominates.
///
/// The first path blacks out until the agent gives its pair up and the peer moves to the second
/// pair and nominates it. When the first path comes back the peer moves back and nominates it again, as a browser
/// moves back to its better interface: the agent's new check of the first pair succeeds, which gives the pair its
/// consent back, so the agent selects it again instead of staying on the pair the peer left.
@DisplayName("A pair that once lost consent")
@Timeout(60)
class ExpiredPairNeverReselectedTest {
    @Test
    @DisplayName("is selected again once the peer nominates it and the agent's new check of it succeeds")
    void reselectedAfterRenomination() throws Exception {
        var time = new ManualTime();
        try (var peer = new ScriptedIcePeer(2);
             var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLED)
                     .clock(time).scheduler(time.scheduler()).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
            agent.setRemoteParameters(peer.parameters);
            agent.addRemoteCandidate(peer.hostCandidate(0, 65535));
            agent.addRemoteCandidate(peer.hostCandidate(1, 60000));
            agent.endOfRemoteCandidates();
            peer.agentParameters(agent.localParameters());
            var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            for (var step = 0; step < 200 && valid(agent) < 2; step++) {
                time.advanceSlowly(Duration.ofMillis(50), Duration.ofMillis(50));
            }
            assertEquals(2, valid(agent), () -> "pairs: " + describe(agent));
            nominate(peer, agent, 0, target);
            time.advanceSlowly(Duration.ofSeconds(10), Duration.ofMillis(100));
            assertTrue(selectedOn(agent, peer, 0), () -> "pairs: " + describe(agent));

            // the first path blacks out; the peer moves to the second one and nominates it
            peer.answerWhen((socket, _) -> socket != 0);
            // the agent gives the pair up at its first consent check ten seconds after the last answer, and consent
            // checks leave four to six seconds apart, so that takes up to sixteen seconds of the blackout
            for (var second = 0; second < 20 && !selectedOn(agent, peer, 1); second++) {
                if (second >= 3) {
                    nominate(peer, agent, 1, target);
                }
                time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(100));
            }
            assertTrue(selectedOn(agent, peer, 1), () -> "the agent did not move to the second pair: " + describe(agent));

            // the first path comes back and the peer moves back to it
            peer.answerWhen((_, _) -> true);
            for (var second = 0; second < 8; second++) {
                nominate(peer, agent, 0, target);
                time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(100));
            }
            assertTrue(selectedOn(agent, peer, 0), () -> "the agent stays on the pair the peer left: " + describe(agent));
        }
    }

    /// Sends a nominating check from the peer's socket `index`, with `ICE-CONTROLLING`, to the agent.
    private static void nominate(ScriptedIcePeer peer, IceAgent agent, int index, InetSocketAddress target)
            throws Exception {
        var local = agent.localParameters();
        var request = StunMessage.request(StunMethod.BINDING, List.of(
                new StunAttribute.Username(local.usernameFragment() + ":" + peer.parameters.usernameFragment()),
                new StunAttribute.Priority(IceCandidate.computePriority(110, index == 0 ? 65535 : 60000, 1)),
                new StunAttribute.IceControlling(Long.MAX_VALUE),
                new StunAttribute.UseCandidate()));
        var encoded = request.encode(local.key(), StunIntegrity.HMAC_SHA1, true);
        var bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        peer.sockets.get(index).send(new DatagramPacket(bytes, bytes.length, target));
    }

    private static long valid(IceAgent agent) {
        return agent.statistics().pairs().stream().filter(pair -> pair.state() == IceCandidatePairState.SUCCEEDED).count();
    }

    private static boolean selectedOn(IceAgent agent, ScriptedIcePeer peer, int index) {
        return agent.selectedPair().map(pair -> pair.remote().port() == peer.address(index).getPort()).orElse(false);
    }

    private static List<String> describe(IceAgent agent) {
        return agent.statistics().pairs().stream().map(pair -> pair.pair().remote().port() + " " + pair.state()
                + (pair.nominated() ? " nominated" : "") + (pair.selected() ? " selected" : "")
                + " requests " + pair.requestsSent() + " responses " + pair.responsesReceived()).toList();
    }
}
