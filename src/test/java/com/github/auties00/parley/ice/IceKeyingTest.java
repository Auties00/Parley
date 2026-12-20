package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongUnaryOperator;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the ICE hooks for peers outside SDP: [IceCredentials] (strict and lenient), [Nomination] and
/// [ConsentPolicy], each against a [ScriptedIcePeer] on the loopback interface under simulated time.
@DisplayName("ICE credentials, nomination and consent policies")
@Timeout(60)
class IceKeyingTest {
    /// A padded base64 username fragment, as a token-issuing peer hands out.
    private static final String PADDED_UFRAG = "dGVzdA==";

    /// A raw, short key that is not valid UTF-8.
    private static final byte[] RAW_KEY = {(byte) 0xFF, 0x00, (byte) 0x80};

    @Nested
    @DisplayName("IceCredentials")
    class Credentials {
        @ParameterizedTest(name = "{0}")
        @ValueSource(strings = {PADDED_UFRAG, "a", "x=y!~", "QUJD+/=="})
        @DisplayName("accepts a printable username fragment leniently")
        void lenientUfrag(String ufrag) {
            var credentials = IceCredentials.lenient(ufrag, RAW_KEY);
            assertEquals(ufrag, credentials.usernameFragment());
            assertEquals(new StunKey(RAW_KEY), credentials.integrityKey());
        }

        @ParameterizedTest(name = "\"{0}\"")
        @ValueSource(strings = {"", "a:b", "with space", "tab\t", "caf\u00e9"})
        @DisplayName("refuses a username fragment no check can carry")
        void refusedUfrag(String ufrag) {
            assertThrows(IllegalArgumentException.class, () -> IceCredentials.lenient(ufrag, RAW_KEY));
        }

        @Test
        @DisplayName("refuses an empty key and a username fragment longer than 256 characters")
        void limits() {
            assertThrows(IllegalArgumentException.class, () -> IceCredentials.lenient("a", new byte[0]));
            assertThrows(IllegalArgumentException.class, () -> IceCredentials.lenient("a".repeat(257), RAW_KEY));
            IceCredentials.lenient("a".repeat(256), RAW_KEY);
        }

        @Test
        @DisplayName("can only be created through strict(...) or lenient(...)")
        void factoriesOnly() {
            assertFalse(IceCredentials.class.isRecord());
            assertEquals(0, IceCredentials.class.getConstructors().length);
            for (var constructor : IceCredentials.class.getDeclaredConstructors()) {
                assertTrue(java.lang.reflect.Modifier.isPrivate(constructor.getModifiers()), constructor::toString);
            }
        }

        @Test
        @DisplayName("takes the strict form from the parameters, keyed by the password's UTF-8 bytes")
        void strict() {
            var parameters = IceParameters.generate();
            var credentials = IceCredentials.strict(parameters);
            assertEquals(parameters.usernameFragment(), credentials.usernameFragment());
            assertEquals(new StunKey(parameters.password().getBytes(StandardCharsets.UTF_8)),
                    credentials.integrityKey());
            assertEquals(credentials, IceCredentials.strict(parameters));
            assertNotEquals(credentials, IceCredentials.lenient(parameters.usernameFragment(), RAW_KEY));
            assertFalse(credentials.toString().contains(parameters.password()));
        }

        @Test
        @DisplayName("connects to a peer whose credentials RFC 8839 refuses")
        void lenientConnects() throws Exception {
            var time = new ManualTime();
            var credentials = IceCredentials.lenient(PADDED_UFRAG, RAW_KEY);
            try (var peer = new ScriptedIcePeer(1, credentials);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING)
                         .remoteCredentials(credentials).clock(time).scheduler(time.scheduler()).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
                agent.addRemoteCandidate(peer.hostCandidate(0, 65535));
                agent.endOfRemoteCandidates();
                awaitSelected(time, agent);
                assertTrue(agent.remoteParameters().isEmpty());
                assertEquals(credentials, agent.remoteCredentials().orElseThrow());
                var request = peer.received.getFirst().message();
                var username = request.attribute(com.github.auties00.parley.stun.StunAttribute.Username.class)
                        .orElseThrow().value();
                assertTrue(username.startsWith(PADDED_UFRAG + ":"), username);
            }
        }
    }

    @Nested
    @DisplayName("lenient peers")
    class LenientPeer {
        @Test
        @DisplayName("learn a peer-reflexive candidate from a check of a lenient peer and connect on it")
        void peerReflexive() throws Exception {
            var time = new ManualTime();
            var credentials = IceCredentials.lenient(PADDED_UFRAG, RAW_KEY);
            try (var peer = new ScriptedIcePeer(1, credentials);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING)
                         .nomination(Nomination.AGGRESSIVE).clock(time).scheduler(time.scheduler()).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
                agent.setRemoteCredentials(credentials, false);
                peer.agentParameters(agent.localParameters());
                var target = agent.localCandidates().getFirst().socketAddress().orElseThrow();
                peer.sendRequest(0, target, IceCandidate.computePriority(110, 65535, 1), java.util.List.of());
                awaitSelected(time, agent);
                var remote = agent.selectedPair().orElseThrow().remote();
                assertEquals(IceCandidateType.PEER_REFLEXIVE, remote.type());
                assertTrue(remote.usernameFragment().isEmpty());
            }
        }
    }

    @Nested
    @DisplayName("nomination")
    class NominationPolicy {
        @Test
        @DisplayName("sends USE-CANDIDATE on every check when aggressive")
        void aggressive() throws Exception {
            var time = new ManualTime();
            try (var peer = new ScriptedIcePeer(1);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING)
                         .nomination(Nomination.AGGRESSIVE).clock(time).scheduler(time.scheduler()).build()) {
                connect(time, peer, agent);
                assertTrue(agent.selectedPair().isPresent());
                assertEquals(peer.requests(0), peer.nominations(0));
                assertTrue(agent.statistics().pairs().stream().anyMatch(IceCandidatePairStatistics::nominated));
            }
        }

        @Test
        @DisplayName("checks first without USE-CANDIDATE when regular")
        void regular() throws Exception {
            var time = new ManualTime();
            try (var peer = new ScriptedIcePeer(1);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING)
                         .clock(time).scheduler(time.scheduler()).build()) {
                connect(time, peer, agent);
                assertFalse(peer.received.getFirst().message()
                        .has(com.github.auties00.parley.stun.StunAttribute.UseCandidate.class));
                assertTrue(peer.nominations(0) < peer.requests(0));
            }
        }
    }

    @Nested
    @DisplayName("consent")
    class Consent {
        @Test
        @DisplayName("sends no consent check when disabled, and keeps consent while the application reports traffic")
        void disabledKeepsConsent() throws Exception {
            var time = new ManualTime();
            var lastAuthentic = new AtomicLong();
            try (var peer = new ScriptedIcePeer(1);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING)
                         .nomination(Nomination.AGGRESSIVE)
                         .consent(ConsentPolicy.disabled(lastAuthentic::get, Duration.ofSeconds(3)))
                         .clock(time).scheduler(time.scheduler()).build()) {
                connect(time, peer, agent);
                var requests = peer.requests(0);
                // the peer answers nothing more, as a peer that answers no consent check, while media keeps arriving
                peer.answerWhen((_, _) -> false);
                for (var second = 0; second < 40; second++) {
                    lastAuthentic.set(time.nanos());
                    time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(250));
                }
                assertTrue(agent.selectedPair().isPresent(), () -> "state " + agent.state());
                assertEquals(requests, peer.requests(0), "consent checks were sent");
                // the media stops: consent expires once the signal is three seconds old
                time.advanceSlowly(Duration.ofSeconds(5), Duration.ofMillis(250));
                assertTrue(agent.selectedPair().isEmpty(), () -> "state " + agent.state());
                assertThrows(IceException.class, () -> agent.send(java.nio.ByteBuffer.allocate(4)));
            }
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("com.github.auties00.parley.ice.IceKeyingTest#unusableSignals")
        @DisplayName("expires consent after the expiry when the signal reports no packet or a time ahead of the clock")
        void unusableSignalExpires(String name, LongUnaryOperator signal) throws Exception {
            var time = new ManualTime();
            try (var peer = new ScriptedIcePeer(1);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING)
                         .nomination(Nomination.AGGRESSIVE)
                         .consent(ConsentPolicy.disabled(() -> signal.applyAsLong(time.nanos()), Duration.ofSeconds(3)))
                         .clock(time).scheduler(time.scheduler()).build()) {
                connect(time, peer, agent);
                peer.answerWhen((_, _) -> false);
                time.advanceSlowly(Duration.ofSeconds(5), Duration.ofMillis(250));
                assertTrue(agent.selectedPair().isEmpty(), () -> "state " + agent.state());
            }
        }

        @Test
        @DisplayName("expires consent after the policy's expiry when every(interval, expiry) goes unanswered")
        void periodic() throws Exception {
            var time = new ManualTime();
            try (var peer = new ScriptedIcePeer(1);
                 var agent = IceTestPeers.loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING)
                         .consent(ConsentPolicy.every(Duration.ofSeconds(1), Duration.ofSeconds(3)))
                         .clock(time).scheduler(time.scheduler()).build()) {
                connect(time, peer, agent);
                var requests = peer.requests(0);
                // fine steps leave the peer's answers real time to arrive between them
                time.advanceSlowly(Duration.ofSeconds(3), Duration.ofMillis(50));
                assertTrue(agent.selectedPair().isPresent(), () -> "state " + agent.state() + " pairs "
                        + agent.statistics().pairs() + " requests " + peer.received.size());
                assertTrue(peer.requests(0) >= requests + 2, "consent checks every second");
                peer.answerWhen((_, _) -> false);
                time.advanceSlowly(Duration.ofSeconds(5), Duration.ofMillis(250));
                assertTrue(agent.selectedPair().isEmpty(), () -> "state " + agent.state());
            }
        }

        @Test
        @DisplayName("refuses durations that cannot pace consent")
        void durations() {
            assertThrows(IllegalArgumentException.class,
                    () -> ConsentPolicy.every(Duration.ZERO, Duration.ofSeconds(1)));
            assertThrows(IllegalArgumentException.class,
                    () -> ConsentPolicy.every(Duration.ofSeconds(2), Duration.ofSeconds(2)));
            assertThrows(IllegalArgumentException.class, () -> ConsentPolicy.disabled(() -> 0, Duration.ZERO));
        }
    }

    /// {@return liveness signals that must never renew consent, each a function of the clock's current time}
    static Stream<Arguments> unusableSignals() {
        return Stream.of(
                Arguments.of("no packet yet", (LongUnaryOperator) _ -> ConsentPolicy.NO_AUTHENTIC_PACKET),
                Arguments.of("Long.MAX_VALUE", (LongUnaryOperator) _ -> Long.MAX_VALUE),
                Arguments.of("an hour ahead", (LongUnaryOperator) now -> now + Duration.ofHours(1).toNanos()));
    }

    /// Gathers, points the agent at the peer's one candidate, and waits until a pair is selected.
    private static void connect(ManualTime time, ScriptedIcePeer peer, IceAgent agent) throws Exception {
        agent.gather();
        assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
        agent.setRemoteParameters(peer.parameters);
        agent.addRemoteCandidate(peer.hostCandidate(0, 65535));
        agent.endOfRemoteCandidates();
        awaitSelected(time, agent);
    }

    /// Advances time until the agent selects a nominated pair, failing after ten simulated seconds.
    private static void awaitSelected(ManualTime time, IceAgent agent) throws InterruptedException {
        for (var step = 0; step < 200; step++) {
            if (agent.statistics().pairs().stream().anyMatch(pair -> pair.selected() && pair.nominated())) {
                return;
            }
            time.advanceSlowly(Duration.ofMillis(50), Duration.ofMillis(50));
        }
        throw new AssertionError("no nominated pair was selected: " + agent.statistics().pairs());
    }
}
