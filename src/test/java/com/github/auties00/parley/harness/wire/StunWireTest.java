package com.github.auties00.parley.harness.wire;

import com.github.auties00.parley.harness.trace.Delivery;
import com.github.auties00.parley.harness.trace.Impairment;
import com.github.auties00.parley.harness.trace.Scenario;
import com.github.auties00.parley.harness.trace.Side;
import com.github.auties00.parley.harness.trace.TraceContext;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.net.MemoryNetworkStack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.harness.wire.WireCheck.map;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The wire tap over two ICE agents on a trace's network: every datagram goes to a pcap, the intended value of every
/// connectivity check and its answer goes to the sidecar from the credentials, roles and addresses each agent was
/// given, and tshark's STUN dissector reads the capture.
///
/// The expectations come from RFC 8445 section 7.1 (a check carries `USERNAME` as the peer's fragment, a colon and
/// the sender's own, `PRIORITY`, the role attribute of the sender's role, `MESSAGE-INTEGRITY` and `FINGERPRINT`),
/// section 7.2.5.2 and RFC 8489 section 14.2 (a success response carries `XOR-MAPPED-ADDRESS`, the address the
/// request came from), and RFC 8489 section 14.7 (the fingerprint, which tshark verifies). The agents run 40 virtual
/// seconds, so the consent checks of RFC 7675 are on the wire too.
@DisplayName("wire tap: ICE connectivity checks, read by tshark")
@Timeout(value = 3, unit = TimeUnit.MINUTES)
class StunWireTest {
    private static final IceParameters A = new IceParameters("aFrg", "aPassword0123456789abcdef", false);
    private static final IceParameters B = new IceParameters("bFrg", "bPassword0123456789abcdef", false);

    @Test
    @DisplayName("every check and answer carries the credentials, role and addresses the agents were given")
    void checks() throws Exception {
        var tshark = Tshark.require();
        var scenario = new Scenario(2, Delivery.SCHEDULED, Impairment.NONE, Impairment.NONE, List.of());
        try (var context = TraceContext.open(scenario);
             var capture = Capture.open(Capture.directory(), "stun")) {
            var network = context.network();
            network.tap(capture.udpTap(() -> context.scheduler().nanos()));
            var a = context.closeLater(agent(context, network.stack(Side.A, "10.0.0.1"), IceRole.CONTROLLING, A));
            var b = context.closeLater(agent(context, network.stack(Side.B, "10.0.1.1"), IceRole.CONTROLLED, B));
            a.gather();
            b.gather();
            assertTrue(a.awaitGatheringComplete(Duration.ofSeconds(10)) && b.awaitGatheringComplete(Duration.ofSeconds(10)));
            context.settle();
            a.setRemoteParameters(B);
            b.setRemoteParameters(A);
            b.localCandidates().forEach(a::addRemoteCandidate);
            a.localCandidates().forEach(b::addRemoteCandidate);
            a.endOfRemoteCandidates();
            b.endOfRemoteCandidates();
            assertTrue(context.await(() -> a.state() == IceTransportState.CONNECTED
                    || a.state() == IceTransportState.COMPLETED, Duration.ofSeconds(5)), "the agents connect");
            context.advance(Duration.ofSeconds(40));
            var aHost = a.localCandidates().getFirst();
            var bHost = b.localCandidates().getFirst();
            for (var side : List.of(Side.A, Side.B)) {
                var self = side == Side.A ? A : B;
                var peer = side == Side.A ? B : A;
                var from = side == Side.A ? aHost : bHost;
                var to = side == Side.A ? bHost : aHost;
                var role = side == Side.A ? "0x802a" : "0x8029";
                capture.intend(Intent.every("checks of " + side, "stun",
                        map("ip.src", from.address(), "stun.type", "0x0001"),
                        map("stun.att.username", peer.usernameFragment() + ":" + self.usernameFragment(),
                                "ip.dst", to.address(),
                                "udp.dstport", Integer.toString(to.port()),
                                "stun.att.type", "has:0x0024",
                                "stun.att.type#role", "has:" + role,
                                "stun.att.type#integrity", "has:0x0008",
                                "stun.att.type#fingerprint", "has:0x8028",
                                "stun.att.crc32.status", "1"),
                        "RFC 8445 sections 7.1.1 to 7.1.3, RFC 8489 section 14.7; the parameters, roles and candidates "
                                + "the agents were given"));
                capture.intend(Intent.every("answers of " + side, "stun",
                        map("ip.src", from.address(), "stun.type", "0x0101"),
                        map("stun.att.ipv4", to.address(),
                                "stun.att.port", Integer.toString(to.port()),
                                "stun.att.type#integrity", "has:0x0008",
                                "stun.att.type#fingerprint", "has:0x8028",
                                "stun.att.crc32.status", "1"),
                        "RFC 8445 section 7.2.5.2, RFC 8489 section 14.2: XOR-MAPPED-ADDRESS is the request's source"));
            }
            a.close();
            b.close();
            capture.close();
            var report = WireCheck.check(capture, tshark, List.of(), Map.of(), List.of());
            System.out.println("wire check of " + capture.pcap() + ": " + report.frames() + " frames, "
                    + report.comparisons() + " comparisons, table " + report.table());
            assertTrue(report.comparisons() > 0, "nothing was compared");
            report.assertClean();
        }
    }

    private static IceAgent agent(TraceContext context, MemoryNetworkStack stack, IceRole role,
                                  IceParameters parameters) {
        return IceAgent.builder()
                .runtime(context.runtime())
                .networkStack(stack)
                .role(role)
                .localParameters(parameters)
                .tcpCandidates(false)
                .build();
    }
}
