package com.github.auties00.parley.ice;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Runs two agents over the IPv6 loopback address and over both loopback addresses at once: connectivity and data
/// over `::1`, and the dual-stack checklist of RFC 8421, which pairs candidates of one family only and checks the
/// pairs of both. Skipped where `::1` cannot be bound.
@DisplayName("ICE over IPv6 and dual stack")
class IceDualStackTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @BeforeAll
    static void requireIpv6() {
        assumeTrue(IceTestPeers.ipv6Loopback(), "::1 cannot be bound");
    }

    private static void exchange(IceAgent from, IceAgent to) throws Exception {
        var inbox = new IceTestPeers.Inbox();
        to.setReceiver(inbox);
        var payload = ("hello " + System.nanoTime()).getBytes(StandardCharsets.UTF_8);
        byte[] received = null;
        for (var attempt = 0; attempt < 20 && received == null; attempt++) {
            from.send(ByteBuffer.wrap(payload));
            received = inbox.next(Duration.ofMillis(250));
        }
        assertArrayEquals(payload, received);
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    /// {@return whether a candidate's address is an IPv6 literal}
    private static boolean ipv6(IceCandidate candidate) {
        return InetAddress.ofLiteral(candidate.address()) instanceof Inet6Address;
    }

    @Test
    @DisplayName("connects over ::1 and exchanges data both ways")
    void ipv6Only() throws Exception {
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder(false, true).role(IceRole.CONTROLLING),
                IceTestPeers.loopbackBuilder(false, true).role(IceRole.CONTROLLED), candidate -> true,
                candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
            var selected = peers.first.selectedPair().orElseThrow();
            assertTrue(ipv6(selected.local()) && ipv6(selected.remote()), "selected " + selected);
        }
    }

    @Test
    @DisplayName("pairs a dual-stack checklist by family only, checks both families and prefers IPv6")
    void dualStack() throws Exception {
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder(true, true).role(IceRole.CONTROLLING),
                IceTestPeers.loopbackBuilder(true, true).role(IceRole.CONTROLLED), candidate -> true,
                candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            exchange(peers.first, peers.second);
            var first = peers.first;
            assertTrue(first.localCandidates().stream().anyMatch(IceDualStackTest::ipv6)
                    && first.localCandidates().stream().anyMatch(candidate -> !ipv6(candidate)),
                    "the agent did not gather on both families: " + first.localCandidates());
            await(() -> first.statistics().pairs().stream().anyMatch(pair -> ipv6(pair.pair().local())
                            && pair.requestsSent() > 0)
                            && first.statistics().pairs().stream().anyMatch(pair -> !ipv6(pair.pair().local())
                            && pair.requestsSent() > 0),
                    "checks on the pairs of both families");
            for (var agent : new IceAgent[]{peers.first, peers.second}) {
                for (var pair : agent.statistics().pairs()) {
                    assertTrue(ipv6(pair.pair().local()) == ipv6(pair.pair().remote()),
                            "a pair mixes families: " + pair.pair());
                }
            }
            var selected = first.selectedPair().orElseThrow();
            assertTrue(ipv6(selected.local()), "RFC 8421 ranks the IPv6 loopback pair first, selected " + selected);
        }
    }
}
