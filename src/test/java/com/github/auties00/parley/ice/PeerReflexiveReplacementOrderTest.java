package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A peer-reflexive remote candidate replaced by the signalled candidate at the same address takes the signalled
/// priority, so its pair can rise above pairs ahead of it in the checklist; the checklist must be reordered, or the
/// controlling agent nominates (and selects) a valid pair of lower priority than the best one.
@DisplayName("ICE checklist order after a peer-reflexive candidate is replaced")
class PeerReflexiveReplacementOrderTest {
    @Test
    @DisplayName("the controlling agent nominates the highest-priority valid pair after a prflx replacement")
    void nominatesHighestPriorityPair() throws Exception {
        try (var peer = new ScriptedIcePeer(2);
             var agent = IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING).build()) {
            peer.agentParameters(agent.localParameters());
            agent.setRemoteParameters(peer.parameters);
            var socket0Answered = new AtomicBoolean();
            // socket 1 (the best candidate) answers only once socket 0 answered, so its pair turns valid second,
            // inside the nomination delay
            peer.answerWhen((index, request) -> {
                if (index == 0) {
                    socket0Answered.set(true);
                    return true;
                }
                return socket0Answered.get();
            });
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
            var target = agent.localCandidates().stream()
                    .filter(candidate -> candidate.protocol() == IceProtocol.UDP)
                    .findFirst().orElseThrow().socketAddress().orElseThrow();
            // a check from socket 1 before its candidate is signalled: the agent learns it as peer-reflexive
            peer.sendRequest(1, target, IceCandidate.computePriority(110, 65535, 1), List.of());
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (agent.remoteCandidates().isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(1, agent.remoteCandidates().size(), "the agent learned no peer-reflexive candidate");
            // socket 0 signalled with a low local preference, then socket 1 with the highest
            agent.addRemoteCandidate(peer.hostCandidate(0, 1000));
            agent.addRemoteCandidate(peer.hostCandidate(1, 65535));
            deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (peer.nominations(0) + peer.nominations(1) == 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            Thread.sleep(500);
            var selected = agent.selectedPair().orElseThrow();
            assertEquals(peer.address(1).getPort(), selected.remote().port(),
                    "selected " + selected + " instead of the highest-priority valid pair; nominations on socket 0: "
                            + peer.nominations(0) + ", socket 1: " + peer.nominations(1));
            assertEquals(0, peer.nominations(0), "nominated the lower-priority pair");
        }
    }
}
