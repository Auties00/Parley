package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A full agent and a lite agent on the loopback interface. The full agent learned that its peer is lite, which makes
/// it controlling, and is then given the controlled role through [IceAgent#setRole(IceRole)], as an application that
/// derives the role from the offer and answer would ask of the answerer. RFC 8445 section 6.1.1 has the full agent of
/// a full-to-lite session take the controlling role, since a lite agent never nominates; [IceAgent#setRole(IceRole)]
/// keeps a lite agent controlled against a full peer for that reason, and must equally keep a full agent controlling
/// against a lite one.
@DisplayName("A full agent whose peer is lite")
@Timeout(60)
class FullAgentControlledByLitePeerTest {
    @Test
    @DisplayName("stays controlling and connects when asked to be controlled")
    void staysControlling() throws Exception {
        var full = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING);
        var lite = IceTestPeers.loopbackBuilder().tcpCandidates(false).lite(true);
        try (var peers = new IceTestPeers(full, lite, _ -> true, _ -> true)) {
            peers.first.setRole(IceRole.CONTROLLED);
            peers.gather();
            var connected = peers.first.awaitConnected(Duration.ofSeconds(10))
                    && peers.second.awaitConnected(Duration.ofSeconds(10));
            assertTrue(connected, "neither agent nominates, so ICE does not connect in 10 s: the full agent is " + peers.first.state()
                    + " and " + peers.first.role() + ", the lite agent " + peers.second.state() + ", the pairs "
                    + peers.first.statistics().pairs().stream().map(pair -> pair.pair() + " " + pair.state()
                    + (pair.nominated() ? " nominated" : "")).toList());
            assertEquals(IceRole.CONTROLLING, peers.first.role(), "the full agent of a full-to-lite session is controlling");
        }
    }
}
