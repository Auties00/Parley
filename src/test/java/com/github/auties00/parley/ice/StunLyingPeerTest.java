package com.github.auties00.parley.ice;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A remote ICE peer that lies about STUN authentication, against an [IceAgent] on an in-memory network.
///
/// As a responder it answers the agent's connectivity checks with a success response that has no
/// `MESSAGE-INTEGRITY`, or one under another password: RFC 8489 section 9.1.4 discards such a response "as if it had
/// never been received", so no pair may succeed (RFC 8445 section 7.2.5.2). As a requester it sends the agent checks
/// without `MESSAGE-INTEGRITY`, without `USERNAME`, under another password or with another username: RFC 8489 section
/// 9.1.3 rejects each with an error response, 400 (Bad Request) when an attribute is missing and 401
/// (Unauthenticated) when the username or the integrity does not verify, and never a success (RFC 8445 section 7.3).
/// Each lie has its control, the same exchange with the honest value, which must succeed. The run is accounted by
/// [CaseLedger] (`target/harness/ice-lying-peer.tsv`).
@Tag("harness")
@DisplayName("A lying STUN peer")
class StunLyingPeerTest {
    private static final CaseLedger LEDGER = new CaseLedger("ice-lying-peer");

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// How the peer answers the agent's checks.
    enum ResponseLie {
        /// A success response without `MESSAGE-INTEGRITY` (only `FINGERPRINT`).
        NO_INTEGRITY,
        /// A success response whose `MESSAGE-INTEGRITY` is computed with another password.
        WRONG_KEY,
        /// The control: a success response under the password the agent was given.
        HONEST
    }

    /// How the peer's own checks are authenticated.
    enum RequestLie {
        /// `USERNAME` and no `MESSAGE-INTEGRITY`: 400.
        NO_INTEGRITY(400),
        /// `MESSAGE-INTEGRITY` and no `USERNAME`: 400.
        NO_USERNAME(400),
        /// `MESSAGE-INTEGRITY` computed with another password: 401.
        WRONG_KEY(401),
        /// A `USERNAME` whose first fragment is not the agent's: 401.
        WRONG_USERNAME(401),
        /// The control: `USERNAME` and `MESSAGE-INTEGRITY` as RFC 8445 section 7.2.2 has them.
        HONEST(0);

        /// The error code RFC 8489 section 9.1.3 requires, or 0 for a success.
        final int code;

        RequestLie(int code) {
            this.code = code;
        }
    }

    private static String id(Enum<?> lie) {
        return lie.name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    @TestFactory
    @DisplayName("no pair succeeds on a response that does not authenticate")
    Stream<DynamicTest> responses() {
        var tests = new ArrayList<DynamicTest>();
        for (var lie : ResponseLie.values()) {
            tests.add(LEDGER.test("response/" + id(lie), () -> response(lie)));
        }
        return tests.stream();
    }

    @TestFactory
    @DisplayName("a check that does not authenticate is answered with the error RFC 8489 requires, never a success")
    Stream<DynamicTest> requests() {
        var tests = new ArrayList<DynamicTest>();
        for (var lie : RequestLie.values()) {
            tests.add(LEDGER.test("request/" + id(lie), () -> request(lie)));
        }
        return tests.stream();
    }

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static void response(ResponseLie lie) throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var remote = IceParameters.generate();
        var other = IceParameters.generate();
        var peerStack = new MemoryNetworkStack(network, List.of(address("10.0.0.2")));
        try (var agent = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).eventListener(events::add).build();
             var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000))) {
            var answered = new java.util.concurrent.atomic.AtomicInteger();
            var answering = Thread.ofVirtual().start(() -> {
                var buffer = ByteBuffer.allocate(1500);
                try {
                    while (true) {
                        buffer.clear();
                        var source = peer.receive(buffer);
                        var request = StunMessage.decode(buffer.flip());
                        if (request.messageClass() != StunClass.REQUEST) {
                            continue;
                        }
                        var success = request.successResponse(List.of(new StunAttribute.XorMappedAddress(source)));
                        var encoded = switch (lie) {
                            case NO_INTEGRITY -> success.encode(true);
                            case WRONG_KEY -> success.encode(other.key(), StunIntegrity.HMAC_SHA1, true);
                            case HONEST -> success.encode(remote.key(), StunIntegrity.HMAC_SHA1, true);
                        };
                        peer.send(encoded, source);
                        answered.incrementAndGet();
                    }
                } catch (IOException | RuntimeException _) {
                    // closed, or a datagram that is no STUN
                }
            });
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering");
            agent.setRemoteParameters(remote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.endOfRemoteCandidates();
            for (var step = 0; step < 300 && !succeeded(agent); step++) {
                time.advanceSlowly(Duration.ofMillis(20), Duration.ofMillis(20));
            }
            assertTrue(answered.get() > 0, "the agent sent no check to answer");
            if (lie == ResponseLie.HONEST) {
                assertTrue(succeeded(agent), "the control: an authentic response did not succeed the pair: "
                        + agent.statistics());
            } else {
                assertFalse(succeeded(agent), "a pair succeeded on a response that does not authenticate (RFC 8489"
                        + " section 9.1.4): " + agent.statistics());
            }
            peer.close();
            answering.join(Duration.ofSeconds(5));
        }
    }

    private static boolean succeeded(IceAgent agent) {
        return agent.statistics().pairs().stream().anyMatch(pair -> pair.state() == IceCandidatePairState.SUCCEEDED);
    }

    private static void request(RequestLie lie) throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var remote = IceParameters.generate();
        var other = IceParameters.generate();
        var peerStack = new MemoryNetworkStack(network, List.of(address("10.0.0.2")));
        try (var agent = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).eventListener(events::add).build();
             var peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000))) {
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering");
            agent.setRemoteParameters(remote);
            var host = events.stream().filter(event -> event instanceof IceEvent.CandidateGathered)
                    .map(event -> ((IceEvent.CandidateGathered) event).candidate())
                    .filter(candidate -> candidate.type() == IceCandidateType.HOST && candidate.protocol() == IceProtocol.UDP)
                    .findFirst().orElseThrow().socketAddress().orElseThrow();
            var local = agent.localParameters();
            var attributes = new ArrayList<StunAttribute>();
            if (lie != RequestLie.NO_USERNAME) {
                var first = lie == RequestLie.WRONG_USERNAME ? other.usernameFragment() : local.usernameFragment();
                attributes.add(new StunAttribute.Username(first + ":" + remote.usernameFragment()));
            }
            attributes.add(new StunAttribute.Priority(IceCandidate.computePriority(110, 65535, 1)));
            attributes.add(new StunAttribute.IceControlled(42L));
            var request = StunMessage.request(StunMethod.BINDING, attributes);
            var encoded = switch (lie) {
                case NO_INTEGRITY -> request.encode(true);
                case WRONG_KEY -> request.encode(other.key(), StunIntegrity.HMAC_SHA1, true);
                default -> request.encode(local.key(), StunIntegrity.HMAC_SHA1, true);
            };
            peer.send(encoded, host);
            var answers = new CopyOnWriteArrayList<StunMessage>();
            var reading = Thread.ofVirtual().start(() -> {
                var buffer = ByteBuffer.allocate(1500);
                try {
                    while (true) {
                        buffer.clear();
                        peer.receive(buffer);
                        buffer.flip();
                        // a decoded message is a view of its buffer, which the next receive reuses
                        var bytes = new byte[buffer.remaining()];
                        buffer.get(bytes);
                        var message = StunMessage.decode(ByteBuffer.wrap(bytes));
                        if (message.messageClass() != StunClass.REQUEST
                                && message.transactionId().equals(request.transactionId())) {
                            answers.add(message);
                        }
                    }
                } catch (IOException | RuntimeException _) {
                    // closed, or a datagram that is no STUN
                }
            });
            for (var step = 0; step < 100 && answers.isEmpty(); step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(10));
            }
            peer.close();
            reading.join(Duration.ofSeconds(5));
            assertFalse(answers.isEmpty(), "the agent did not answer the check (RFC 8489 section 9.1.3 requires a "
                    + (lie.code == 0 ? "success" : "an error response " + lie.code) + ")");
            var answer = answers.getFirst();
            if (lie == RequestLie.HONEST) {
                assertEquals(StunClass.SUCCESS_RESPONSE, answer.messageClass(), "the control: " + answer);
                assertTrue(answer.verifyIntegrity(local.key()), "a success response not signed with the password the "
                        + "request was authenticated with (RFC 8489 section 9.1.3)");
            } else {
                assertEquals(StunClass.ERROR_RESPONSE, answer.messageClass(), "a check that does not authenticate was"
                        + " answered with " + answer + " (RFC 8489 section 9.1.3)");
                assertEquals(lie.code, answer.errorCode().orElseThrow().code(), "the error code of " + answer
                        + " (RFC 8489 section 9.1.3)");
                assertFalse(answer.has(StunAttribute.MessageIntegrity.class)
                                || answer.has(StunAttribute.MessageIntegritySha256.class)
                                || answer.has(StunAttribute.Username.class),
                        "an error response to a check that failed authentication MUST NOT carry MESSAGE-INTEGRITY or"
                                + " USERNAME (RFC 8489 section 9.1.3): " + answer);
            }
        }
    }

    private static void await(java.util.function.BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, "timed out waiting for " + what);
            Thread.sleep(5);
        }
    }
}
