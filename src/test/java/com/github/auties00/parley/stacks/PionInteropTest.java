package com.github.auties00.parley.stacks;

import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTcpType;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The data channel scenarios of [PeerStackInterop] against pion (pion/webrtc, with pion/ice, pion/dtls and
/// pion/sctp), plus what pion alone covers here: DTLS version negotiation against a DTLS 1.2 implementation, ICE-lite
/// on either side, ICE-TCP in both roles, and a relayed connection through coturn over UDP, TCP and TLS.
@DisplayName("pion interop")
class PionInteropTest extends PeerStackInterop {
    @Override
    Stack stack() {
        return Stack.PION;
    }

    @Override
    boolean reportsIceRole() {
        return true;
    }

    @Override
    boolean reportsSelectedPair() {
        return true;
    }

    @Override
    void stackCases(List<DynamicTest> cases) {
        cases.add(test("dtls/default-negotiates-1.2", this::defaultVersion));
        cases.add(test("dtls/1.3-only-refused", this::dtls13Only));
        cases.add(test("ice-lite/stack-lite", this::stackLite));
        cases.add(test("ice-lite/parley-lite/parley-offers", id -> parleyLite(id, Offerer.PARLEY)));
        cases.add(test("ice-lite/parley-lite/stack-offers", id -> parleyLite(id, Offerer.STACK)));
        cases.add(test("ice-tcp/stack-passive", this::stackPassive));
        cases.add(test("ice-tcp/parley-passive", this::parleyPassive));
        for (var transport : TurnTransport.values()) {
            cases.add(test("turn-relay/" + transport.name().toLowerCase(Locale.ROOT), id -> relayed(id, transport)));
        }
    }

    /// The pinned pion/dtls (v3.1.16) implements DTLS 1.2 only, its README listing DTLS 1.3 among the planned
    /// features: Parley offering both versions must settle on DTLS 1.2, `FEFD` (RFC 6347 section 4.1).
    void defaultVersion(String id) throws Exception {
        try (var session = connected(id, Offerer.PARLEY)) {
            exchangeOnSetup(session);
            assertEquals(Optional.of("FEFD"), session.parley().transport().tlsVersion().map(value -> value
                    .toUpperCase(Locale.ROOT)), "the version negotiated with a DTLS 1.2 peer");
            compared(id, "dtls.version-negotiation", "pion/dtls v3.1.16: DTLS 1.2 only");
        }
    }

    /// Parley offering only DTLS 1.3 to a DTLS 1.2 implementation shares no version with it, so the handshake must
    /// fail and the connection never connect (RFC 9147 section 5.3, the version a 1.3 client accepts).
    void dtls13Only(String id) throws Exception {
        try (var session = open(id, Offerer.PARLEY, builder -> builder.dtlsVersions(Set.of(DtlsVersion.DTLS_1_3)),
                List.of())) {
            session.parley().await(PeerConnectionEvent.ConnectionStateChanged.class,
                    event -> event.state() == PeerConnectionState.FAILED
                            || event.state() == PeerConnectionState.CONNECTED, ParleyEnd.TIMEOUT);
            assertFalse(session.parley().raised(PeerConnectionEvent.ConnectionStateChanged.class,
                    event -> event.state() == PeerConnectionState.CONNECTED),
                    "Parley, offering only DTLS 1.3, connected to a DTLS 1.2 implementation");
            compared(id, "dtls.no-shared-version", "pion/dtls v3.1.16: DTLS 1.2 only");
        }
    }

    /// pion answers as an ICE-lite agent (its answer carries `a=ice-lite`): Parley, the full agent, must take the
    /// controlling role (RFC 8445 section 6.1.1), and pion report itself controlled.
    void stackLite(String id) throws Exception {
        try (var session = connected(id, Offerer.PARLEY, UnaryOperator.identity(), List.of("-lite"))) {
            assertTrue(Sdp.flag(session.stackDescription(), "ice-lite"), "pion's answer carries no a=ice-lite");
            exchangeOnSetup(session);
            checkRoles(session, IceRole.CONTROLLING, "RFC 8445 6.1.1: the full agent controls a lite peer");
            checkSelectedPair(session);
        }
    }

    /// Parley runs ICE-lite against pion, a full agent: its description carries `a=ice-lite` (RFC 8839 section
    /// 5.3), it is controlled whichever side offers (RFC 8445 section 6.1.1), and pion reports itself controlling.
    void parleyLite(String id, Offerer offerer) throws Exception {
        try (var session = connected(id, offerer, builder -> builder.iceLite(true), List.of())) {
            assertTrue(Sdp.flag(session.parleyDescription(), "ice-lite"), "Parley's ICE-lite description has no "
                    + "a=ice-lite (RFC 8839 5.3)");
            exchangeOnSetup(session);
            checkRoles(session, IceRole.CONTROLLED, "RFC 8445 6.1.1: a lite agent is controlled");
            checkSelectedPair(session);
        }
    }

    /// pion gathers only passive TCP host candidates, on a listener of the machine's address: Parley connects over
    /// ICE-TCP as the active side (RFC 6544 section 4.5), and both report the TCP pair.
    void stackPassive(String id) throws Exception {
        var host = Hosts.requireHostAddress().getHostAddress();
        try (var session = connected(id, Offerer.PARLEY, builder -> builder.tcpCandidates(true),
                List.of("-tcp", "-tcp-passive", "-tcp-address", host))) {
            exchangeOnSetup(session);
            checkTcpPair(session, IceTcpType.ACTIVE, "passive");
        }
    }

    /// pion gathers no candidate and connects over TCP to Parley's passive candidate: Parley is the passive side of
    /// the ICE-TCP pair (RFC 6544 section 4.5).
    void parleyPassive(String id) throws Exception {
        try (var session = connected(id, Offerer.PARLEY, builder -> builder.tcpCandidates(true), List.of("-tcp"))) {
            exchangeOnSetup(session);
            checkTcpPair(session, IceTcpType.PASSIVE, "active");
        }
    }

    /// Checks that both sides selected a TCP pair, Parley's local end of `parleyType` and pion's of `stackType`.
    private void checkTcpPair(Session session, IceTcpType parleyType, String stackType) throws Exception {
        var pair = session.parley().selectedCandidates().orElseThrow(() -> new AssertionError("no selected pair"));
        assertEquals(IceProtocol.TCP, pair.get(0).protocol(), "Parley's selected pair is not TCP");
        assertEquals(Optional.of(parleyType), pair.get(0).tcpType(), "Parley's tcptype");
        var stats = session.driver().call("stats", "stats");
        var stackLocal = Candidate.parse(stats.text("local"));
        assertEquals("tcp", stackLocal.protocol(), "pion's selected pair is not TCP");
        assertEquals(stackType, stackLocal.tcpType(), "pion's tcptype");
        compared(session.id(), "ice.tcp." + parleyType.name().toLowerCase(Locale.ROOT),
                "pion: its selected pair, RFC 6544 4.5");
        checkSelectedPair(session);
    }

    /// Parley, relay-only, reaches pion through coturn over `transport`: its selected local candidate is a relayed
    /// one on coturn's relay address and port range, pion's selected remote candidate is that same address, and the
    /// setup channel carries data both ways.
    void relayed(String id, TurnTransport transport) throws Exception {
        try (var coturn = Coturn.start(Coturn.Options.of("relay-" + transport.name().toLowerCase(Locale.ROOT),
                Hosts.requireHostAddress()))) {
            var host = coturn.address().getHostAddress();
            var url = switch (transport) {
                case UDP -> "turn:" + host + ":" + coturn.port() + "?transport=udp";
                case TCP -> "turn:" + host + ":" + coturn.port() + "?transport=tcp";
                case TLS -> "turns:localhost:" + coturn.tlsPort() + "?transport=tcp";
            };
            UnaryOperator<com.github.auties00.parley.peer.Configuration.Builder> configure = builder -> {
                builder.iceServers(IceServer.of(url, Coturn.USER, Coturn.PASSWORD))
                        .iceTransportPolicy(IceTransportPolicy.RELAY);
                if (transport == TurnTransport.TLS) {
                    builder.networkStack(NetworkStack.system(Thread.ofVirtual().name("stacks-tls-", 0).factory(),
                            coturn.clientContext()));
                }
                return builder;
            };
            try (var session = connected(id, Offerer.PARLEY, configure, List.of())) {
                exchangeOnSetup(session);
                var local = session.parley().selectedCandidates()
                        .orElseThrow(() -> new AssertionError("no selected pair")).get(0);
                assertEquals(IceCandidateType.RELAY, local.candidateType(), "Parley's selected candidate type");
                assertEquals(Optional.of(host), local.address(), "the relayed address is coturn's relay-ip");
                assertTrue(coturn.relayPort(local.port()), "relayed port " + local.port() + " outside coturn's range "
                        + coturn.relayRange());
                compared(id, "turn.ice-relay." + transport.name().toLowerCase(Locale.ROOT),
                        "coturn's relay-ip and range, pion's selected pair");
                checkSelectedPair(session);
            }
        }
    }
}
