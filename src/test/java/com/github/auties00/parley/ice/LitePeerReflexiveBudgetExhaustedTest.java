package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A lite agent on the loopback interface, called by a scripted full peer that behaves as a browser behind a NAT
/// that rebinds during a long call: after each rebinding the peer's checks on its selected pair arrive from a new
/// address, each carrying `USE-CANDIDATE` as a browser's do, so the lite agent, which selects the pair a nominating
/// check arrives on, follows. Each new address is a peer-reflexive candidate; the pairs of the addresses the peer
/// left stay nominated and are never checked again, since a lite agent sends no checks. After the peer-reflexive
/// budget of [IceAgent#MAX_PEER_REFLEXIVE_CANDIDATES] addresses, the next rebinding must still be followed.
@DisplayName("A lite agent whose peer's address keeps changing")
@Timeout(60)
class LitePeerReflexiveBudgetExhaustedTest {
    @Test
    @DisplayName("follows the peer's nominating checks from every new address")
    void followsEveryRebinding() throws Exception {
        var mappings = IceAgent.MAX_PEER_REFLEXIVE_CANDIDATES + 3;
        try (var peer = new ScriptedIcePeer(mappings);
             var agent = IceTestPeers.loopbackBuilder().lite(true).tcpCandidates(false).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
            agent.setRemoteParameters(peer.parameters);
            // the peer signals the address of its first mapping; the others are learned from its checks
            agent.addRemoteCandidate(peer.hostCandidate(0, 65535));
            agent.endOfRemoteCandidates();
            peer.agentParameters(agent.localParameters());
            var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            var nominate = List.<StunAttribute>of(new StunAttribute.UseCandidate());
            var priority = peer.hostCandidate(0, 65535).priority();

            for (var mapping = 0; mapping < mappings; mapping++) {
                // the peer's checks on its selected pair, now leaving from the mapping the NAT gave it last
                for (var check = 0; check < 3; check++) {
                    peer.sendRequest(mapping, target, priority, nominate);
                    Thread.sleep(50);
                }
                var expected = peer.address(mapping).getPort();
                var deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
                while (System.nanoTime() < deadline && agent.selectedPair().map(pair -> pair.remote().port())
                        .orElse(-1) != expected) {
                    Thread.sleep(20);
                }
                var current = mapping;
                assertEquals(expected, agent.selectedPair().map(pair -> pair.remote().port()).orElse(-1),
                        () -> "after the peer's rebinding number " + current + " the lite agent still sends to "
                                + agent.selectedPair() + ", although the peer nominates the pair of its new address;"
                                + " remote candidates dropped: " + agent.statistics().remoteCandidatesDropped()
                                + ", pairs: " + agent.statistics().pairs().size());
            }
        }
    }
}
