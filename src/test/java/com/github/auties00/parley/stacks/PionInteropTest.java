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
    Optional<String> untappable() {
        return Optional.empty();
    }

    @Override
    void stackCases(List<DynamicTest> cases) {
        cases.add(test("dtls/default-negotiates-1.2", Set.of("dtls.version-negotiation", "message.setup-channel"),
                this::defaultVersion));
        cases.add(test("dtls/1.3-only-refused", Set.of("dtls.no-shared-version"), this::dtls13Only));
        var roles = Set.of("ice.role", "dtls.role", "ice.selected-pair", "message.setup-channel");
        cases.add(test("ice-lite/stack-lite", roles, this::stackLite));
        cases.add(test("ice-lite/parley-lite/parley-offers", roles, id -> parleyLite(id, Offerer.PARLEY)));
        cases.add(test("ice-lite/parley-lite/stack-offers", roles, id -> parleyLite(id, Offerer.STACK)));
        cases.add(test("ice-tcp/stack-passive", Set.of("ice.tcp.active", "ice.selected-pair"), this::stackPassive));
        cases.add(test("ice-tcp/parley-passive", Set.of("ice.tcp.passive", "ice.selected-pair"), this::parleyPassive));
        tappedCase(cases, "consent/interval", Set.of("ice.consent-interval"), this::consentInterval);
        tappedCase(cases, "ice-selected-pair/reported-port", Set.of("ice.selected-pair.local-port"),
                this::reportedPort);
        for (var transport : TurnTransport.values()) {
            var name = transport.name().toLowerCase(Locale.ROOT);
            cases.add(test("turn-relay/" + name, Set.of("turn.ice-relay." + name, "ice.selected-pair"),
                    id -> relayed(id, transport)));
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
        try (var session = open(id, Offerer.PARLEY,
                builder -> refusing(builder).dtlsVersions(Set.of(DtlsVersion.DTLS_1_3)), List.of())) {
            awaitRefusalOutcome(session.parley());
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
        // Parley's passive and simultaneous-open candidates never reach pion, which could otherwise connect to them
        // itself, so the only pair left has Parley's active end
        var signalling = new Signalling(sdp -> Sdp.withoutTcpCandidates(sdp, Set.of("passive", "so")),
                UnaryOperator.identity());
        try (var session = connected(id, Offerer.PARLEY, builder -> builder.tcpCandidates(true),
                List.of("-tcp", "-tcp-passive", "-tcp-address", host), signalling)) {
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

    /// How long the consent case watches the wire once connected, in whole seconds: at a check every 6 s at most, it
    /// holds at least three checks of the pair in use (RFC 7675 section 5.1).
    private static final java.time.Duration CONSENT_WINDOW = java.time.Duration.ofSeconds(20);

    /// Sends a message on `setup` every second for `seconds` seconds, so the pair in use carries data on the wire.
    private static void sendEverySecond(Session session, int seconds, int salt) throws Exception {
        var setup = session.parley().awaitChannel("setup");
        for (var index = 0; index < seconds; index++) {
            ParleyEnd.send(setup, Payload.generated(false, 64, salt + index));
            Thread.sleep(1000);
        }
    }

    /// {@return the client port that carried Parley's data within `[from, to]`, the client's end of the pair in use,
    /// read from the wire}
    private static int dataPort(UdpTap tap, long from, long to) {
        var data = ConsentChecks.dataPorts(tap.datagrams(), from, to);
        assertEquals(1, data.size(), "the client ports that carried Parley's data in the window: " + data);
        return data.firstKey();
    }

    /// Through [#tapped(String, Offerer, TappedBody)], Parley sends a message every second for [#CONSENT_WINDOW]:
    /// the consent checks it sends from the port that carries those DTLS records, read by [StunReading], must come
    /// every 4 to 6 seconds (RFC 7675 section 5.1), no more often and no less.
    void consentInterval(String id) throws Exception {
        tapped(id, Offerer.PARLEY, (session, tap) -> {
            var from = System.nanoTime();
            sendEverySecond(session, (int) CONSENT_WINDOW.toSeconds(), 900);
            var to = System.nanoTime();
            var port = dataPort(tap, from, to);
            var seen = tap.messages();
            var times = ConsentChecks.times(seen, port, from, to);
            // What else the tap saw in the window, by the client's port, for the failure message
            var requests = new java.util.TreeMap<Integer, Integer>();
            for (var each : seen) {
                if (each.toServer() && each.message().is(StunReading.BINDING, StunReading.REQUEST)
                        && each.nanos() - from >= 0 && each.nanos() - to <= 0) {
                    requests.merge(each.client().getPort(), 1, Integer::sum);
                }
            }
            ConsentChecks.judge(times, 3, "the pair in use, from port " + port + " over " + CONSENT_WINDOW
                    + " (Binding requests in the window by port: " + requests + ")");
            compared(id, "ice.consent-interval", "RFC 7675 5.1, the Binding requests on the wire");
        });
    }

    /// Through [#tapped(String, Offerer, TappedBody)], the local port of the pair Parley's statistics report selected
    /// must be the port its data leaves from on the wire (the W3C `RTCTransportStats.selectedCandidatePairId` names
    /// the pair in use).
    void reportedPort(String id) throws Exception {
        tapped(id, Offerer.PARLEY, (session, tap) -> {
            var from = System.nanoTime();
            sendEverySecond(session, 3, 950);
            var to = System.nanoTime();
            var port = dataPort(tap, from, to);
            var local = session.parley().selectedCandidates()
                    .orElseThrow(() -> new AssertionError("no selected pair")).get(0);
            assertEquals(port, local.port(), "the local port of the pair Parley reports selected, against the port "
                    + "its data left from");
            compared(id, "ice.selected-pair.local-port", "the port the data left from, on the wire");
        });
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
