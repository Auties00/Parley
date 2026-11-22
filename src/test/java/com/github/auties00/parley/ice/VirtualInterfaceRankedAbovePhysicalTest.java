package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the rule that virtual and tunnel interfaces rank below physical ones even when the two carry addresses of
/// different families, which the per-family interleaving must not reorder.
@DisplayName("Virtual interface ranking")
@Timeout(30)
class VirtualInterfaceRankedAbovePhysicalTest {
    @Test
    @DisplayName("a host candidate on a VPN interface gets a lower priority than one on the physical interface")
    void virtualBelowPhysical() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var physical = new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral("192.0.2.10"), 24,
                false, false, false);
        // a WireGuard tunnel carrying the only IPv6 address of the host
        var vpn = new NetworkInterfaceAddress("wg0", InetAddress.ofLiteral("2001:db8::10"), 64,
                false, false, true);
        var stack = new MemoryNetworkStack(network, List.of(physical, vpn));
        try (var agent = IceAgent.builder().networkStack(stack).tcpCandidates(false).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
            var candidates = agent.localCandidates();
            var onPhysical = candidates.stream().filter(candidate -> candidate.address().equals("192.0.2.10"))
                    .findFirst().orElseThrow(() -> new AssertionError("no candidate on eth0: " + candidates));
            var onVpn = candidates.stream().filter(candidate -> candidate.address().equals("2001:db8:0:0:0:0:0:10")
                            || candidate.address().equals("2001:db8::10"))
                    .findFirst().orElseThrow(() -> new AssertionError("no candidate on wg0: " + candidates));
            assertTrue(onVpn.priority() < onPhysical.priority(),
                    "the VPN candidate ranks above the physical one: " + onVpn + " / " + onPhysical);
        }
    }
}
