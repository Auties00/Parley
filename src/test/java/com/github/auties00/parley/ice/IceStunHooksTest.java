package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.MemoryNetworkStack.NatType;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunAttributeCodec;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunDialect;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunTransactionId;
import com.github.auties00.parley.turn.MemoryTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import static com.github.auties00.parley.ice.IceTestPeers.loopback;
import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An agent with a STUN dialect, a STUN receiver and a check customizer: against a peer scripted on a raw UDP socket,
/// the agent's checks and answers carry the customizer's attributes before `MESSAGE-INTEGRITY` and `FINGERPRINT`, a
/// refused check goes unanswered, and the STUN the agent does not handle reaches the receiver only from the remote
/// address of a pair; customizers and codecs that fail never stop the agent; and a dialect with a cookie of its own
/// gathers from a STUN server and connects through the muxes.
@DisplayName("ICE agent STUN hooks")
@Timeout(60)
class IceStunHooksTest {
    /// A comprehension-required attribute the dialect decodes into a [Tag].
    private static final int TAG = 0x7F21;

    /// A comprehension-required attribute the dialect declares known, as a relay token.
    private static final int TOKEN = 0x7F10;

    /// A cookie of a dialect's own.
    private static final int COOKIE = 0x0BADC0DE;

    /// The dialect of the agent and the peer: `0x0C1` and `0x1C5` are the peer's own methods.
    private static final StunDialect DIALECT = StunDialect.builder(StunDialect.RFC8489)
            .method(0x0C1, "OPEN")
            .method(0x1C5, "PING")
            .knownAttribute(TOKEN)
            .codec(TAG, new TagCodec())
            .build();

    /// [#DIALECT] with a cookie of its own, which every message must carry.
    private static final StunDialect COOKIE_DIALECT = StunDialect.builder(DIALECT).cookie(COOKIE, true).build();

    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    private static final NetworkStack STACK = NetworkStack.system(Thread.ofVirtual().name("stun-hooks-", 0).factory());

    @Test
    @DisplayName("adds the customizer's attributes to checks and answers, refuses what it refuses, routes other STUN")
    void hooks() throws Exception {
        var delivered = new LinkedBlockingQueue<StunMessage>();
        var customizer = new IceCheckCustomizer() {
            @Override
            public List<StunAttribute> requestAttributes(IceCandidatePair pair, boolean useCandidate) {
                return List.of(new StunAttribute.Unknown(TOKEN, ByteBuffer.wrap(new byte[]{1, 2, 3, 4})), new Tag(1));
            }

            @Override
            public boolean acceptRequest(StunMessage request, InetSocketAddress source) {
                return request.attribute(StunAttribute.Software.class).map(software -> !software.value().equals("refuse"))
                        .orElse(true);
            }

            @Override
            public List<StunAttribute> responseAttributes(StunMessage request, InetSocketAddress source) {
                return List.of(new Tag(77));
            }
        };
        // methods 0x100 to 0x3FF have first bytes 4 to 15, outside the bytes RFC 7983 gives STUN
        var classifier = PacketClassifier.builder(PacketClassifier.RFC7983).route(4, 15, PacketClassifier.STUN).build();
        var peerParameters = IceParameters.generate(false);
        try (var peer = new Peer(DIALECT);
             var stranger = new Peer(DIALECT);
             var agent = loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLED)
                     .stunDialect(DIALECT)
                     .classifier(classifier)
                     .checkCustomizer(customizer)
                     .stunReceiver((message, source, arrival) -> delivered.add(message.copy()))
                     .build()) {
            var target = connectPeer(agent, peer, peerParameters);
            var local = agent.localParameters();

            // the agent's check carries the customizer's attributes, then MESSAGE-INTEGRITY and FINGERPRINT
            var check = peer.await(message -> message.messageClass() == StunClass.REQUEST);
            assertNotNull(check, "the agent sent no check");
            assertTrue(check.verifyIntegrity(peerParameters.key()));
            assertEquals(new Tag(1), check.attribute(Tag.class).orElseThrow());
            assertEquals(TOKEN, check.attribute(StunAttribute.Unknown.class).orElseThrow().type());
            assertIntegrityLast(check);
            peer.send(check.successResponse(List.of(new StunAttribute.XorMappedAddress(peer.address())))
                    .encode(peerParameters.key(), StunIntegrity.HMAC_SHA1, true), target);

            // the answer to the peer's check carries XOR-MAPPED-ADDRESS, the customizer's attribute, then the trailer
            var request = peerCheck(local, peerParameters, List.of());
            peer.send(request.encode(local.key(), StunIntegrity.HMAC_SHA1, true), target);
            var answer = peer.await(message -> message.transactionId().equals(request.transactionId()));
            assertNotNull(answer, "the agent did not answer the peer's check");
            assertEquals(StunClass.SUCCESS_RESPONSE, answer.messageClass());
            assertInstanceOf(StunAttribute.XorMappedAddress.class, answer.attributes().getFirst());
            assertEquals(new Tag(77), answer.attributes().get(1));
            assertTrue(answer.verifyIntegrity(local.key()));
            assertIntegrityLast(answer);

            // a check the customizer refuses is not answered
            var refused = peerCheck(local, peerParameters, List.of(new StunAttribute.Software("refuse")));
            peer.send(refused.encode(local.key(), StunIntegrity.HMAC_SHA1, true), target);
            assertNull(peer.await(message -> message.transactionId().equals(refused.transactionId()),
                    Duration.ofSeconds(1)), "the agent answered a check its customizer refused");

            // the STUN the agent does not handle reaches the receiver, decoded in the agent's dialect
            var open = StunMessage.request(StunMethod.of(0x0C1), List.of(new Tag(5))).withDialect(DIALECT);
            peer.send(open.encode(true), target);
            var ping = StunMessage.indication(StunMethod.of(0x1C5), List.of());
            peer.send(ping.encode(true), target);
            var bindingIndication = StunMessage.indication(StunMethod.BINDING, List.of());
            peer.send(bindingIndication.encode(true), target);
            var stray = StunMessage.of(StunClass.SUCCESS_RESPONSE, StunMethod.BINDING, new StunTransactionId(3, 3),
                    List.of());
            peer.send(stray.encode(true), target);
            var received = new ArrayList<StunMessage>();
            for (var index = 0; index < 4; index++) {
                var message = delivered.poll(5, TimeUnit.SECONDS);
                assertNotNull(message, "the receiver got " + received);
                received.add(message);
            }
            assertEquals(open.transactionId(), received.get(0).transactionId());
            assertEquals("OPEN", DIALECT.methodName(received.get(0).method()));
            assertEquals(new Tag(5), received.get(0).attribute(Tag.class).orElseThrow());
            assertEquals(ping.transactionId(), received.get(1).transactionId());
            assertEquals(StunMethod.of(0x1C5), received.get(1).method());
            assertEquals(bindingIndication.transactionId(), received.get(2).transactionId());
            assertEquals(stray.transactionId(), received.get(3).transactionId());

            // nothing from an address no pair has
            stranger.send(open.encode(true), target);
            assertNull(delivered.poll(1, TimeUnit.SECONDS), "a stranger's STUN reached the receiver");
        }
    }

    /// The ways a customizer's attributes can fail to encode.
    enum Unencodable {
        /// A custom attribute the agent's dialect has no codec for.
        NO_CODEC(StunDialect.RFC8489),
        /// A codec that throws while it encodes.
        THROWING_CODEC(StunDialect.builder(StunDialect.RFC8489).codec(TAG, new BrokenTagCodec(-1)).build()),
        /// A codec that writes fewer bytes than it reports.
        SHORT_CODEC(StunDialect.builder(StunDialect.RFC8489).codec(TAG, new BrokenTagCodec(2)).build());

        private final StunDialect dialect;

        Unencodable(StunDialect dialect) {
            this.dialect = dialect;
        }
    }

    @ParameterizedTest
    @EnumSource(Unencodable.class)
    @DisplayName("sends its checks and answers without the customizer's attributes when they cannot be encoded")
    void unencodableCustomizerAttributes(Unencodable failure) throws Exception {
        var customizer = new IceCheckCustomizer() {
            @Override
            public List<StunAttribute> requestAttributes(IceCandidatePair pair, boolean useCandidate) {
                return List.of(new Tag(1));
            }

            @Override
            public List<StunAttribute> responseAttributes(StunMessage request, InetSocketAddress source) {
                return List.of(new Tag(2));
            }
        };
        var defaults = IceTimers.DEFAULT;
        var timers = new IceTimers(defaults.pacing(), defaults.checkRetransmission(), defaults.reliableCheckTimeout(),
                defaults.nominationDelay(), Duration.ofMillis(100), defaults.disconnectedAfter(),
                defaults.consentExpiry(), defaults.gatherTimeout(), defaults.resolveTimeout());
        try (var peers = new IceTestPeers(
                loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING).timers(timers)
                        .stunDialect(failure.dialect).checkCustomizer(customizer),
                loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLED).timers(timers)
                        .stunDialect(failure.dialect).checkCustomizer(customizer),
                _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            // consent checks keep going out on both sides, every 100 ms on average
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (consentRequests(peers.first) < 5 || consentRequests(peers.second) < 5) {
                assertTrue(System.nanoTime() < deadline, "consent stopped: " + peers.first.statistics() + " / "
                        + peers.second.statistics());
                Thread.sleep(20);
            }
            for (var agent : List.of(peers.first, peers.second)) {
                var state = agent.statistics().state();
                assertTrue(state == IceTransportState.CONNECTED || state == IceTransportState.COMPLETED,
                        "the agent is " + state);
            }
        }
    }

    @Test
    @DisplayName("drops a message a codec of its dialect fails on, and keeps reading its socket")
    void brokenDecoders() throws Exception {
        var underflowing = 0x7F31;
        var wrongType = 0x7F32;
        var broken = StunDialect.builder(StunDialect.RFC8489)
                .codec(underflowing, new BrokenTagCodec(-1))
                .codec(wrongType, new TagCodec())
                .build();
        var peerParameters = IceParameters.generate(false);
        try (var peer = new Peer(DIALECT);
             var agent = loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLED).stunDialect(broken)
                     .build()) {
            var target = connectPeer(agent, peer, peerParameters);
            var local = agent.localParameters();
            for (var type : List.of(underflowing, wrongType)) {
                var poison = peerCheck(local, peerParameters, List.of(
                        new StunAttribute.Unknown(type, ByteBuffer.wrap(new byte[]{1, 2, 3, 4}))));
                peer.send(poison.encode(local.key(), StunIntegrity.HMAC_SHA1, true), target);
            }
            var request = peerCheck(local, peerParameters, List.of());
            peer.send(request.encode(local.key(), StunIntegrity.HMAC_SHA1, true), target);
            var answer = peer.await(message -> message.transactionId().equals(request.transactionId()));
            assertNotNull(answer, "the agent stopped reading its socket");
            assertEquals(StunClass.SUCCESS_RESPONSE, answer.messageClass());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"cookie", "codec"})
    @DisplayName("gathers a server-reflexive candidate in RFC 8489 whatever its dialect")
    void gathersInRfc8489(String variant) throws Exception {
        var dialect = variant.equals("cookie")
                ? COOKIE_DIALECT
                : StunDialect.builder(StunDialect.RFC8489)
                .codec(StunAttribute.XorMappedAddress.TYPE, new OpaqueCodec())
                .build();
        var network = new MemoryNetworkStack.Network();
        try (var server = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                InetAddress.ofLiteral("203.0.113.1"))) {
            var stun = List.of(new IceServer(List.of(URI.create(server.stunUri())), Optional.empty(), Optional.empty()));
            var stack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.PORT_RESTRICTED_CONE, false));
            try (var agent = IceAgent.builder().networkStack(stack).iceServers(stun).tcpCandidates(false)
                    .stunDialect(dialect).role(IceRole.CONTROLLING).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(TIMEOUT));
                assertTrue(agent.localCandidates().stream()
                                .anyMatch(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE
                                        && candidate.address().equals("198.51.100.1")),
                        () -> "no server-reflexive candidate: " + agent.localCandidates());
            }
        }
    }

    @Test
    @DisplayName("connects through a UDP mux with a dialect of its own cookie")
    void udpMuxWithCookie() throws Exception {
        Predicate<IceCandidate> udp = candidate -> candidate.protocol() == IceProtocol.UDP;
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0));
             var peers = new IceTestPeers(
                     loopbackBuilder().tcpCandidates(false).stunDialect(COOKIE_DIALECT).role(IceRole.CONTROLLING),
                     loopbackBuilder().tcpCandidates(false).udpMuxes(List.of(mux)).stunDialect(COOKIE_DIALECT)
                             .role(IceRole.CONTROLLED),
                     udp, udp)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            assertEquals(mux.localAddress().getPort(), peers.second.statistics().selectedPair().orElseThrow()
                    .local().port());
        }
    }

    @Test
    @DisplayName("connects through an ICE-TCP mux with a dialect of its own cookie")
    void tcpMuxWithCookie() throws Exception {
        Predicate<IceCandidate> tcp = candidate -> candidate.protocol() == IceProtocol.TCP;
        try (var mux = IceTcpMux.open(STACK, new InetSocketAddress(loopback(), 0));
             var peers = new IceTestPeers(
                     loopbackBuilder().stunDialect(COOKIE_DIALECT).role(IceRole.CONTROLLING),
                     loopbackBuilder().tcpMuxes(List.of(mux)).stunDialect(COOKIE_DIALECT).role(IceRole.CONTROLLED),
                     tcp, tcp)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            assertFalse(peers.second.statistics().selectedPair().isEmpty());
        }
    }

    /// Gathers the agent's candidates and gives it the peer as its only remote candidate; {@return the agent's
    /// address}
    private static InetSocketAddress connectPeer(IceAgent agent, Peer peer, IceParameters peerParameters)
            throws InterruptedException {
        agent.gather();
        assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)));
        agent.setRemoteParameters(peerParameters);
        agent.addRemoteCandidate(new IceCandidate("p", 1, IceProtocol.UDP,
                IceCandidate.computePriority(126, 65535, 1), "127.0.0.1", peer.address().getPort(),
                IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty()));
        agent.endOfRemoteCandidates();
        return agent.localCandidates().getFirst().socketAddress().orElseThrow();
    }

    /// {@return the consent checks the agent sent on its selected pair}
    private static long consentRequests(IceAgent agent) {
        return agent.statistics().pairs().stream().filter(IceCandidatePairStatistics::selected)
                .mapToLong(IceCandidatePairStatistics::consentRequestsSent).sum();
    }

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    /// {@return a check from the peer to the agent, signed later with the agent's key}
    private static StunMessage peerCheck(IceParameters local, IceParameters peer, List<StunAttribute> extra) {
        var attributes = new ArrayList<StunAttribute>(List.of(
                new StunAttribute.Username(local.usernameFragment() + ":" + peer.usernameFragment()),
                new StunAttribute.Priority(IceCandidate.computePriority(110, 65535, 1)),
                new StunAttribute.IceControlling(Long.MAX_VALUE)));
        attributes.addAll(extra);
        return StunMessage.request(StunMethod.BINDING, attributes);
    }

    /// Checks that `MESSAGE-INTEGRITY` and `FINGERPRINT` are the last two attributes.
    private static void assertIntegrityLast(StunMessage message) {
        var attributes = message.attributes();
        assertInstanceOf(StunAttribute.MessageIntegrity.class, attributes.get(attributes.size() - 2));
        assertInstanceOf(StunAttribute.Fingerprint.class, attributes.getLast());
    }

    /// A peer on a raw UDP socket that decodes in a dialect every STUN message it receives.
    private static final class Peer implements AutoCloseable {
        private final DatagramSocket socket = new DatagramSocket(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
        private final LinkedBlockingQueue<StunMessage> received = new LinkedBlockingQueue<>();
        private final StunDialect dialect;

        Peer(StunDialect dialect) throws Exception {
            this.dialect = dialect;
            Thread.ofVirtual().start(this::read);
        }

        InetSocketAddress address() {
            return (InetSocketAddress) socket.getLocalSocketAddress();
        }

        void send(ByteBuffer encoded, InetSocketAddress target) throws Exception {
            var bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            socket.send(new DatagramPacket(bytes, bytes.length, target));
        }

        StunMessage await(Predicate<StunMessage> filter) throws InterruptedException {
            return await(filter, Duration.ofSeconds(5));
        }

        /// {@return the first message received from now on that passes `filter`, or `null` after `timeout`}
        StunMessage await(Predicate<StunMessage> filter, Duration timeout) throws InterruptedException {
            var deadline = System.nanoTime() + timeout.toNanos();
            while (true) {
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    return null;
                }
                var message = received.poll(left, TimeUnit.NANOSECONDS);
                if (message != null && filter.test(message)) {
                    return message;
                }
            }
        }

        private void read() {
            var buffer = new byte[2048];
            while (!socket.isClosed()) {
                try {
                    var packet = new DatagramPacket(buffer, buffer.length);
                    socket.receive(packet);
                    var data = ByteBuffer.wrap(Arrays.copyOf(packet.getData(), packet.getLength()));
                    if (StunMessage.isStun(data, dialect)) {
                        received.add(StunMessage.decode(data, dialect));
                    }
                } catch (StunFormatException exception) {
                    // not for the test
                } catch (Exception exception) {
                    return;
                }
            }
        }

        @Override
        public void close() {
            socket.close();
        }
    }

    /// The custom attribute of the dialect: one 32-bit value.
    record Tag(int value) implements StunAttribute.Custom {
        @Override
        public int type() {
            return TAG;
        }
    }

    /// Decodes and encodes [Tag].
    static final class TagCodec implements StunAttributeCodec<Tag> {
        @Override
        public Tag decode(int type, ByteBuffer value, StunTransactionId transactionId)
                throws StunFormatException {
            if (value.remaining() != 4) {
                throw new StunFormatException("tag of " + value.remaining() + " bytes");
            }
            return new Tag(value.getInt(value.position()));
        }

        @Override
        public int encodedLength(Tag attribute) {
            return 4;
        }

        @Override
        public void encode(Tag attribute, ByteBuffer destination,
                           StunTransactionId transactionId) {
            destination.putInt(attribute.value());
        }
    }

    /// A [Tag] codec that breaks its contract: it reads eight bytes out of four, and either throws while it encodes
    /// (`written` negative) or writes `written` bytes of the four it reports.
    ///
    /// @param written the bytes it writes, or a negative value to throw
    record BrokenTagCodec(int written) implements StunAttributeCodec<Tag> {
        @Override
        public Tag decode(int type, ByteBuffer value, StunTransactionId transactionId) {
            return new Tag((int) value.getLong());
        }

        @Override
        public int encodedLength(Tag attribute) {
            return 4;
        }

        @Override
        public void encode(Tag attribute, ByteBuffer destination, StunTransactionId transactionId) {
            if (written < 0) {
                throw new IllegalStateException("broken codec");
            }
            destination.put(new byte[written]);
        }
    }

    /// An attribute kept as its length only, which a dialect reads in place of a standard one.
    ///
    /// @param type   the attribute type
    /// @param length the value's length
    record Opaque(int type, int length) implements StunAttribute.Custom {
    }

    /// Reads any value as an [Opaque].
    static final class OpaqueCodec implements StunAttributeCodec<Opaque> {
        @Override
        public Opaque decode(int type, ByteBuffer value, StunTransactionId transactionId) {
            return new Opaque(type, value.remaining());
        }

        @Override
        public int encodedLength(Opaque attribute) {
            return attribute.length();
        }

        @Override
        public void encode(Opaque attribute, ByteBuffer destination, StunTransactionId transactionId) {
            destination.put(new byte[attribute.length()]);
        }
    }
}
