package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.DatagramPacket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the peer's retransmissions of a check whose `RTO` exceeds 500 ms, as RFC 8445 section 14.3 sets it for a
/// long checklist: every copy from the same source to the same candidate is answered for the whole transaction.
@DisplayName("Late retransmissions of a peer's check")
@Timeout(60)
class LateCheckRetransmissionDroppedTest {
    @Test
    @DisplayName("answers every retransmission of a check from its own source, on the schedule of an RTO of one second")
    void answersEveryRetransmission() throws Exception {
        var time = new ManualTime();
        try (var peer = new ScriptedIcePeer(1);
             var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLED)
                     .clock(time).scheduler(time.scheduler()).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
            agent.setRemoteParameters(peer.parameters);
            agent.addRemoteCandidate(peer.hostCandidate(0, 65535));
            var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            var local = agent.localParameters();
            var request = StunMessage.request(StunMethod.BINDING, List.of(
                    new StunAttribute.Username(local.usernameFragment() + ":" + peer.parameters.usernameFragment()),
                    new StunAttribute.Priority(IceCandidate.computePriority(110, 65535, 1)),
                    new StunAttribute.IceControlling(Long.MAX_VALUE)));
            var encoded = request.encode(local.key(), StunIntegrity.HMAC_SHA1, true);
            var bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            // the transmissions of one transaction with RTO = 1 s, Rc = 7: 0, 1, 3, 7, 15, 31 and 63 s after the first
            var unanswered = new ArrayList<Integer>();
            var elapsed = 0;
            for (var at : new int[]{0, 1, 3, 7, 15, 31, 63}) {
                time.advanceSlowly(Duration.ofSeconds(at - elapsed), Duration.ofMillis(250));
                elapsed = at;
                var before = answers(peer, request);
                peer.sockets.getFirst().send(new DatagramPacket(bytes, bytes.length, target));
                for (var wait = 0; wait < 100 && answers(peer, request) == before; wait++) {
                    Thread.sleep(10);
                }
                if (answers(peer, request) == before) {
                    unanswered.add(at);
                }
            }
            assertEquals(List.of(), unanswered, "copies of the check left unanswered, by seconds after the first");
        }
    }

    private static long answers(ScriptedIcePeer peer, StunMessage request) {
        return peer.received.stream()
                .filter(entry -> entry.message().messageClass() == StunClass.SUCCESS_RESPONSE
                        && entry.message().transactionId().equals(request.transactionId()))
                .count();
    }
}
