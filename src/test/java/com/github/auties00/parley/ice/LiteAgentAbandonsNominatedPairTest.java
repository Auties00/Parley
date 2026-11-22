package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A lite agent on the loopback interface under simulated time, checked by a scripted full peer from two sockets:
/// the peer nominates the pair of its first socket and keeps checking both pairs every second, as a browser does,
/// then its checks stop arriving on the nominated pair for longer than the disconnection delay but well inside the
/// 30 seconds consent lasts (RFC 7675 section 5.1), and resume, the pair nominated again.
@DisplayName("A lite agent across an outage shorter than the consent expiry")
@Timeout(60)
class LiteAgentAbandonsNominatedPairTest {
    @Test
    @DisplayName("keeps the nominated pair selected while only a pair the peer did not nominate answers")
    void selectedPairSurvivesTheOutage() throws Exception {
        var time = new ManualTime();
        try (var peer = new ScriptedIcePeer(2); var agent = liteAgent(time)) {
            var target = connect(agent, peer, time);

            // the outage: nothing arrives on the nominated pair for 18 s, on the other pair for the last 11 s of them
            for (var second = 0; second < 7; second++) {
                peer.sendRequest(1, target, 1, List.of());
                time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(50));
            }
            time.advanceSlowly(Duration.ofSeconds(11), Duration.ofMillis(50));
            assertEquals(peer.address(0).getPort(), agent.selectedPair().orElseThrow().remote().port(),
                    "the lite agent kept the nominated pair through the outage");

            resume(peer, target, time, 0);
            assertSelected(agent, peer, 0);
        }
    }

    @Test
    @DisplayName("selects the first pair again when the peer nominates it after moving to the second one")
    void reselectsAfterAMove() throws Exception {
        var time = new ManualTime();
        try (var peer = new ScriptedIcePeer(2); var agent = liteAgent(time)) {
            var target = connect(agent, peer, time);

            // the peer moves to the second pair: the first one falls silent and is given up after the disconnection delay
            for (var second = 0; second < 20; second++) {
                peer.sendRequest(1, target, 1, NOMINATE);
                time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(50));
            }
            assertSelected(agent, peer, 1);

            // and comes back to the first pair, the higher-priority one
            resume(peer, target, time, 0);
            assertSelected(agent, peer, 0);
        }
    }

    private static final List<StunAttribute> NOMINATE = List.of(new StunAttribute.UseCandidate());

    private static IceAgent liteAgent(ManualTime time) {
        return IceTestPeers.loopbackBuilder().lite(true).tcpCandidates(false)
                .clock(time).scheduler(time.scheduler()).build();
    }

    /// Connects the agent to the peer, the pair of the peer's first socket nominated, and returns the agent's address.
    private static InetSocketAddress connect(IceAgent agent, ScriptedIcePeer peer, ManualTime time) throws Exception {
        agent.gather();
        assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
        agent.setRemoteParameters(peer.parameters);
        agent.addRemoteCandidate(peer.hostCandidate(0, 65535));
        agent.addRemoteCandidate(peer.hostCandidate(1, 65000));
        agent.endOfRemoteCandidates();
        peer.agentParameters(agent.localParameters());
        var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
        resume(peer, target, time, 0);
        assertSelected(agent, peer, 0);
        return target;
    }

    /// Checks both pairs every second for six seconds, nominating the pair of the peer's socket `nominated`.
    private static void resume(ScriptedIcePeer peer, InetSocketAddress target, ManualTime time, int nominated) throws Exception {
        for (var second = 0; second < 6; second++) {
            peer.sendRequest(0, target, 1, nominated == 0 ? NOMINATE : List.of());
            peer.sendRequest(1, target, 1, nominated == 1 ? NOMINATE : List.of());
            time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(50));
        }
    }

    private static void assertSelected(IceAgent agent, ScriptedIcePeer peer, int socket) {
        var pairs = agent.statistics().pairs().stream().map(pair -> pair.pair() + " " + pair.state()
                + (pair.nominated() ? " nominated" : "") + " requests received " + pair.requestsReceived()).toList();
        var selected = agent.selectedPair();
        assertTrue(selected.isPresent(), () -> "no selected pair; state " + agent.state() + ", pairs " + pairs);
        assertEquals(peer.address(socket).getPort(), selected.get().remote().port(), () -> "pairs " + pairs);
        assertDoesNotThrow(() -> agent.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 1})));
        assertTrue(agent.state() == IceTransportState.CONNECTED || agent.state() == IceTransportState.COMPLETED,
                () -> "the lite agent is " + agent.state());
    }
}
