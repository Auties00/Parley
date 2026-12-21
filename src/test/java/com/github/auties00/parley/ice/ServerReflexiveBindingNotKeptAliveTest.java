package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.MemoryNetworkStack.NatType;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.turn.MemoryTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// An agent behind a NAT on an in-memory network under simulated time that gathers a server-reflexive candidate from a
/// STUN server and then waits two minutes for the peer's answer, as the caller of a call that rings does.
@DisplayName("Keeping a server-reflexive candidate alive (RFC 8445 section 5.1.1.4)")
@Timeout(60)
class ServerReflexiveBindingNotKeptAliveTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static long bindingRequests(MemoryNetworkStack.Network network) {
        return network.sent().stream().filter(sent -> sent.to().getAddress().getHostAddress().equals("203.0.113.1"))
                .filter(sent -> {
                    try {
                        var message = StunMessage.decode(ByteBuffer.wrap(sent.bytes()));
                        return StunMethod.BINDING.equals(message.method()) && message.messageClass() == StunClass.REQUEST;
                    } catch (StunFormatException exception) {
                        return false;
                    }
                }).count();
    }

    @Test
    @DisplayName("sends further Binding requests to the STUN server while it waits for the peer")
    void bindingIsRefreshed() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        try (var server = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                InetAddress.ofLiteral("203.0.113.1"))) {
            var stun = List.of(new IceServer(List.of(URI.create(server.stunUri())), Optional.empty(), Optional.empty()));
            var stack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.PORT_RESTRICTED_CONE, false));
            try (var agent = IceAgent.builder().networkStack(stack).iceServers(stun).tcpCandidates(false)
                    .clock(time).scheduler(time.scheduler()).role(IceRole.CONTROLLING).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(20)));
                assertTrue(agent.localCandidates().stream().anyMatch(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE),
                        () -> "a server-reflexive candidate was gathered: " + agent.localCandidates());
                var gathered = bindingRequests(network);

                // the offer is out and the answer has not come yet: ICE processing has not completed, so "the bindings
                // MUST be kept alive by additional Binding requests to the server"; a NAT forgets an idle UDP binding
                // within two minutes or less (RFC 4787 section 4.3)
                time.advanceSlowly(Duration.ofSeconds(120), Duration.ofMillis(500));

                var refreshes = bindingRequests(network) - gathered;
                assertTrue(refreshes > 0, "in 120 s of waiting for the peer the agent sent " + refreshes + " Binding requests"
                        + " to the STUN server after the " + gathered + " that gathered the candidate "
                        + agent.localCandidates().stream().filter(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE)
                        .findFirst().orElseThrow().toSdp());
            }
        }
    }
}
