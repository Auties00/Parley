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
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A full controlled agent on the loopback interface under simulated time, checked by a scripted controlling peer
/// with five sockets. The agent validates all five pairs; the peer nominates the pairs of its first and its last
/// socket (as a peer that nominates more than one pair does, aggressively or when it renominates), so the agent
/// selects the first. The agent keeps consent fresh on the selected pair and its three standby pairs; the fifth pair,
/// nominated but outside the standby set, is not checked again after the one check that validated it.
///
/// Forty seconds into the call the first socket stops answering. After the disconnection delay the agent gives that
/// pair up for the only other nominated pair, the fifth, whose last consent response is then more than 30 s old.
/// Such a pair is asked before it is given up, its deadline counting from when its checks started; `send()` must
/// enforce the same deadline, or the first datagram the application sends expires consent on the pair, which fails
/// and loses its nomination although the peer answers every check on it.
@DisplayName("Consent of a nominated fallback pair")
@Timeout(120)
class NominatedFallbackExpiredBySendTest {
    @Test
    @DisplayName("a send on the nominated pair the agent fell back to does not expire it without a check")
    void sendDoesNotExpireNominatedFallback() throws Exception {
        var time = new ManualTime();
        try (var peer = new ScriptedIcePeer(5);
             var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLED)
                     .clock(time).scheduler(time.scheduler()).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
            agent.setRemoteParameters(peer.parameters);
            for (var index = 0; index < 5; index++) {
                agent.addRemoteCandidate(peer.hostCandidate(index, 65535 - index * 1000));
            }
            agent.endOfRemoteCandidates();
            peer.agentParameters(agent.localParameters());
            var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
            for (var step = 0; step < 200 && valid(agent) < 5; step++) {
                time.advanceSlowly(Duration.ofMillis(50), Duration.ofMillis(50));
            }
            assertEquals(5, valid(agent), () -> "pairs: " + describe(agent));

            nominate(peer, agent, 0, target);
            nominate(peer, agent, 4, target);
            time.advanceSlowly(Duration.ofMillis(200), Duration.ofMillis(50));
            assertEquals(peer.address(0).getPort(), agent.selectedPair().orElseThrow().remote().port(),
                    () -> "pairs: " + describe(agent));

            // forty seconds of call, the peer answering every check
            time.advanceSlowly(Duration.ofSeconds(40), Duration.ofMillis(100));

            peer.answerWhen((socket, _) -> socket != 0);
            for (var step = 0; step < 400 && !selectedOn(agent, peer, 4); step++) {
                time.advanceSlowly(Duration.ofMillis(100), Duration.ofMillis(100));
            }
            assertTrue(selectedOn(agent, peer, 4), () -> "the agent did not fall back to the other nominated pair: "
                    + describe(agent));

            var failures = new ArrayList<String>();
            var sentOnFallback = 0;
            for (var step = 0; step < 100 && sentOnFallback < 10; step++) {
                var onFallback = selectedOn(agent, peer, 4);
                try {
                    agent.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 1, 2, 3}));
                    if (onFallback) {
                        sentOnFallback++;
                    }
                } catch (IceException exception) {
                    failures.add(step * 100 + " ms: " + exception.getMessage());
                }
                time.advanceSlowly(Duration.ofMillis(100), Duration.ofMillis(100));
            }
            var fallback = agent.statistics().pairs().stream()
                    .filter(pair -> pair.pair().remote().port() == peer.address(4).getPort())
                    .findFirst().orElseThrow();
            assertTrue(fallback.state() == IceCandidatePairState.SUCCEEDED && fallback.nominated(),
                    "send() expired the nominated pair the peer still answers, without a check: " + failures
                            + "; pairs: " + describe(agent));
            assertTrue(sentOnFallback >= 10, "sent " + sentOnFallback + " datagrams on the nominated pair; send"
                    + " failures " + failures + "; pairs: " + describe(agent));
        }
    }

    /// Sends a nominating check from the peer's socket `index`, with `ICE-CONTROLLING`, to the agent.
    private static void nominate(ScriptedIcePeer peer, IceAgent agent, int index, InetSocketAddress target)
            throws Exception {
        var local = agent.localParameters();
        var request = StunMessage.request(StunMethod.BINDING, List.of(
                new StunAttribute.Username(local.usernameFragment() + ":" + peer.parameters.usernameFragment()),
                new StunAttribute.Priority(IceCandidate.computePriority(110, 65535 - index * 1000, 1)),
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
