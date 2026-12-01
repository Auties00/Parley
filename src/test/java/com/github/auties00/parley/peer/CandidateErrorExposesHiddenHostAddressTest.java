package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.HostCandidatePolicy;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that an `icecandidateerror` event does not reveal a host address the host candidate policy hides: the
/// W3C `address` member is `null` when the local address is not already exposed in a local candidate, and
/// [PeerConnectionEvent.IceCandidateError] promises an empty address when it "must not be exposed". A `stun:` server
/// that does not answer was reported with the private address of the host socket the Binding request left from,
/// under [HostCandidatePolicy#MDNS] and [HostCandidatePolicy#NONE] alike, so the event leaked exactly what the policy
/// keeps out of the candidates. Under [HostCandidatePolicy#EXPOSE] the host address is signalled and still reported.
@DisplayName("icecandidateerror under a hiding host candidate policy")
class CandidateErrorExposesHiddenHostAddressTest {
    @ParameterizedTest
    @EnumSource(value = HostCandidatePolicy.class, names = {"MDNS", "NONE"})
    @DisplayName("reports a STUN server that does not answer without the hidden host address")
    void hidden(HostCandidatePolicy policy) throws Exception {
        for (var error : unreachableStunErrors(policy)) {
            assertTrue(error.address().isEmpty(), "the error exposes the host address the " + policy
                    + " policy hides: " + error);
        }
    }

    @Test
    @DisplayName("reports a STUN server that does not answer with the host address the EXPOSE policy signals")
    void exposed() throws Exception {
        for (var error : unreachableStunErrors(HostCandidatePolicy.EXPOSE)) {
            assertEquals(Optional.of("10.0.0.1"), error.address());
        }
    }

    private static List<PeerConnectionEvent.IceCandidateError> unreachableStunErrors(HostCandidatePolicy policy)
            throws Exception {
        var network = new MemoryNetworkStack.Network();
        var stack = new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false)));
        var configuration = Configuration.builder()
                .networkStack(stack)
                .tcpCandidates(false)
                .hostCandidatePolicy(policy)
                // nothing listens there: the Binding request times out and the server is reported unreachable
                .iceServers(IceServer.of("stun:203.0.113.9:3478"))
                .build();
        var errors = new CopyOnWriteArrayList<PeerConnectionEvent.IceCandidateError>();
        var candidates = new CopyOnWriteArrayList<PeerConnectionEvent.IceCandidateGathered>();
        try (var pc = PeerConnection.create(configuration)) {
            pc.addListener(event -> {
                if (event instanceof PeerConnectionEvent.IceCandidateError error) {
                    errors.add(error);
                } else if (event instanceof PeerConnectionEvent.IceCandidateGathered gathered) {
                    candidates.add(gathered);
                }
            });
            pc.createDataChannel("chat");
            pc.setLocalDescription();
            assertTrue(pc.awaitIceGatheringComplete(Duration.ofSeconds(30)));
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (errors.isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertFalse(errors.isEmpty(), "the unreachable STUN server is reported");
            if (policy != HostCandidatePolicy.EXPOSE) {
                for (var candidate : candidates) {
                    assertFalse(candidate.toString().contains("10.0.0.1"), "a candidate exposes the host: " + candidate);
                }
            }
            return List.copyOf(errors);
        }
    }
}
