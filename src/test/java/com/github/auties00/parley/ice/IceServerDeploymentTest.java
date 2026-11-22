package com.github.auties00.parley.ice;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PortRange;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import static com.github.auties00.parley.ice.IceTestPeers.ipv6Loopback;
import static com.github.auties00.parley.ice.IceTestPeers.loopback;
import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// The settings a server deployment gathers with, over real loopback sockets: agents sharing one UDP or ICE-TCP
/// port through a mux, an announced one-to-one NAT address, and a port range.
@DisplayName("ICE server deployments")
@Timeout(60)
class IceServerDeploymentTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    private static final NetworkStack STACK = NetworkStack.system(Thread.ofVirtual().name("mux-test-", 0).factory());

    private static final Predicate<IceCandidate> UDP_ONLY = candidate -> candidate.protocol() == IceProtocol.UDP;

    private static final Predicate<IceCandidate> TCP_ONLY = candidate -> candidate.protocol() == IceProtocol.TCP;

    /// Sends a datagram from one agent until the other receives it.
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

    /// Restarts both agents of a pair with fresh credentials and trickles their candidates again.
    private static void restart(IceTestPeers peers, Predicate<IceCandidate> filter) throws Exception {
        var changes = peers.first.statistics().selectedCandidatePairChanges();
        var firstNew = IceParameters.generate();
        var secondNew = IceParameters.generate();
        peers.first.restart(firstNew);
        peers.second.restart(secondNew);
        peers.first.setRemoteParameters(secondNew);
        peers.second.setRemoteParameters(firstNew);
        peers.first.localCandidates().stream().filter(filter).forEach(peers.second::addRemoteCandidate);
        peers.second.localCandidates().stream().filter(filter).forEach(peers.first::addRemoteCandidate);
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (peers.first.statistics().selectedCandidatePairChanges() <= changes) {
            assertTrue(System.nanoTime() < deadline, "no pair of the new generation");
            Thread.sleep(10);
        }
    }

    @Test
    @DisplayName("two agents answer on one UDP mux port, keep their routes across an ICE restart and close apart")
    void udpMux() throws Exception {
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0));
             var one = new IceTestPeers(loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING),
                     loopbackBuilder().tcpCandidates(false).udpMuxes(List.of(mux)).role(IceRole.CONTROLLED),
                     UDP_ONLY, UDP_ONLY);
             var two = new IceTestPeers(loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING),
                     loopbackBuilder().tcpCandidates(false).udpMuxes(List.of(mux)).role(IceRole.CONTROLLED),
                     UDP_ONLY, UDP_ONLY)) {
            one.gather();
            two.gather();
            one.awaitConnected(TIMEOUT);
            two.awaitConnected(TIMEOUT);
            var port = mux.localAddress().getPort();
            for (var server : List.of(one.second, two.second)) {
                var hosts = server.localCandidates().stream().filter(UDP_ONLY).toList();
                assertFalse(hosts.isEmpty());
                assertTrue(hosts.stream().allMatch(candidate -> candidate.port() == port),
                        "every UDP candidate is on the mux's port: " + hosts);
            }
            exchange(one.first, one.second);
            exchange(one.second, one.first);
            exchange(two.first, two.second);
            exchange(two.second, two.first);
            restart(one, UDP_ONLY);
            exchange(one.first, one.second);
            exchange(one.second, one.first);
            one.close();
            exchange(two.first, two.second);
            exchange(two.second, two.first);
        }
    }

    @Test
    @DisplayName("two agents accept ICE-TCP on one mux port, each connection handed to the agent its check names")
    void tcpMux() throws Exception {
        try (var mux = IceTcpMux.open(STACK, new InetSocketAddress(loopback(), 0));
             var one = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING),
                     loopbackBuilder().tcpMuxes(List.of(mux)).role(IceRole.CONTROLLED), TCP_ONLY, TCP_ONLY);
             var two = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING),
                     loopbackBuilder().tcpMuxes(List.of(mux)).role(IceRole.CONTROLLED), TCP_ONLY, TCP_ONLY)) {
            one.gather();
            two.gather();
            one.awaitConnected(TIMEOUT);
            two.awaitConnected(TIMEOUT);
            var port = mux.localAddress().getPort();
            for (var server : List.of(one.second, two.second)) {
                var passive = server.localCandidates().stream()
                        .filter(candidate -> candidate.tcpType().orElse(null) == IceTcpType.PASSIVE).toList();
                assertFalse(passive.isEmpty());
                assertTrue(passive.stream().allMatch(candidate -> candidate.port() == port), passive.toString());
            }
            assertEquals(IceProtocol.TCP, one.second.selectedPair().orElseThrow().local().protocol());
            exchange(one.first, one.second);
            exchange(one.second, one.first);
            exchange(two.first, two.second);
            exchange(two.second, two.first);
        }
    }

    /// {@return the host candidates of `agent` that `filter` accepts, by socket address}
    private static Set<InetSocketAddress> hostAddresses(IceAgent agent, Predicate<IceCandidate> filter) {
        return agent.localCandidates().stream()
                .filter(candidate -> candidate.type() == IceCandidateType.HOST && filter.test(candidate))
                .map(candidate -> candidate.socketAddress().orElseThrow())
                .collect(Collectors.toSet());
    }

    /// {@return the loopback host addresses a mux bound to `wildcard` covers, at `port`: `127.0.0.1`, and `::1` too
    /// for `::` where the host has it}
    private static Set<InetSocketAddress> coveredLoopbacks(String wildcard, int port) {
        var ipv6 = wildcard.equals("::") && ipv6Loopback();
        return ipv6
                ? Set.of(new InetSocketAddress(loopback(), port), new InetSocketAddress(InetAddress.ofLiteral("::1"), port))
                : Set.of(new InetSocketAddress(loopback(), port));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"0.0.0.0", "::"})
    @DisplayName("a UDP mux bound to a wildcard gathers a host candidate for each family it covers and connects an IPv4 peer")
    void wildcardUdpMux(String wildcard) throws Exception {
        assumeTrue(wildcard.equals("0.0.0.0") || ipv6Loopback(), "no IPv6 on this host");
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(InetAddress.ofLiteral(wildcard), 0));
             var peers = new IceTestPeers(loopbackBuilder().tcpCandidates(false).role(IceRole.CONTROLLING),
                     loopbackBuilder(true, true).tcpCandidates(false).udpMuxes(List.of(mux)).role(IceRole.CONTROLLED),
                     UDP_ONLY, UDP_ONLY)) {
            assertEquals(InetAddress.ofLiteral(wildcard), mux.localAddress().getAddress());
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            assertEquals(coveredLoopbacks(wildcard, mux.localAddress().getPort()), hostAddresses(peers.second, UDP_ONLY));
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"0.0.0.0", "::"})
    @DisplayName("an ICE-TCP mux bound to a wildcard gathers a passive candidate for each family it covers and connects an IPv4 peer")
    void wildcardTcpMux(String wildcard) throws Exception {
        assumeTrue(wildcard.equals("0.0.0.0") || ipv6Loopback(), "no IPv6 on this host");
        Predicate<IceCandidate> passive = candidate -> candidate.tcpType().orElse(null) == IceTcpType.PASSIVE;
        try (var mux = IceTcpMux.open(STACK, new InetSocketAddress(InetAddress.ofLiteral(wildcard), 0));
             var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING),
                     loopbackBuilder(true, true).tcpMuxes(List.of(mux)).role(IceRole.CONTROLLED), TCP_ONLY, TCP_ONLY)) {
            assertEquals(InetAddress.ofLiteral(wildcard), mux.localAddress().getAddress());
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            assertEquals(coveredLoopbacks(wildcard, mux.localAddress().getPort()), hostAddresses(peers.second, passive));
            exchange(peers.first, peers.second);
            exchange(peers.second, peers.first);
        }
    }

    @Test
    @DisplayName("an announced address adds a server-reflexive candidate on the host's port, related to the host")
    void announcedAddress() throws Exception {
        var announced = InetAddress.ofLiteral("203.0.113.7");
        try (var peers = new IceTestPeers(loopbackBuilder().role(IceRole.CONTROLLING),
                loopbackBuilder().role(IceRole.CONTROLLED)
                        .announcedAddresses(Map.of(InetAddress.ofLiteral("0.0.0.0"), announced)),
                candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            var locals = peers.second.localCandidates();
            for (var protocol : List.of(IceProtocol.UDP, IceProtocol.TCP)) {
                var host = locals.stream().filter(candidate -> candidate.type() == IceCandidateType.HOST
                        && candidate.protocol() == protocol
                        && candidate.tcpType().orElse(IceTcpType.PASSIVE) == IceTcpType.PASSIVE).findFirst()
                        .orElseThrow();
                var reflexive = locals.stream().filter(candidate -> candidate.type()
                        == IceCandidateType.SERVER_REFLEXIVE && candidate.protocol() == protocol).findFirst()
                        .orElseThrow(() -> new AssertionError("no announced " + protocol + " candidate: " + locals));
                assertEquals(announced.getHostAddress(), reflexive.address());
                assertEquals(host.port(), reflexive.port());
                assertEquals(new InetSocketAddress(loopback(), host.port()), reflexive.relatedAddress().orElseThrow());
                assertEquals(host.tcpType(), reflexive.tcpType());
            }
            exchange(peers.first, peers.second);
        }
    }

    @Test
    @DisplayName("a stack with a port range gathers host candidates on ports of the range only")
    void portRange() throws Exception {
        var range = new PortRange(46100, 46139);
        var stack = STACK.withPortRange(range);
        try (var peers = new IceTestPeers(loopbackBuilder().networkStack(stack).role(IceRole.CONTROLLING),
                loopbackBuilder().networkStack(stack).role(IceRole.CONTROLLED), candidate -> true,
                candidate -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            for (var agent : List.of(peers.first, peers.second)) {
                var hosts = agent.localCandidates().stream().filter(candidate -> candidate.type()
                        == IceCandidateType.HOST && candidate.tcpType().orElse(null) != IceTcpType.ACTIVE).toList();
                assertFalse(hosts.isEmpty());
                assertTrue(hosts.stream().allMatch(candidate -> range.contains(candidate.port())), hosts.toString());
            }
            exchange(peers.first, peers.second);
        }
    }

    @Test
    @DisplayName("the mux reads the username fragment of any mutated request without throwing")
    void usernameFuzz() {
        var request = com.github.auties00.parley.stun.StunMessage.request(com.github.auties00.parley.stun.StunMethod.BINDING,
                List.of(new com.github.auties00.parley.stun.StunAttribute.Username("localfrag:remotefrag"))).encode(true);
        var bytes = new byte[request.remaining()];
        request.get(bytes);
        assertEquals("localfrag", IceUdpMux.localUfrag(ByteBuffer.wrap(bytes)));
        var random = FuzzInputs.random(8445);
        for (var round = 0; round < FuzzInputs.iterations(50_000); round++) {
            var mutated = java.util.Arrays.copyOf(bytes, 20 + random.nextInt(bytes.length + 8));
            for (var mutation = 1 + random.nextInt(4); mutation > 0; mutation--) {
                mutated[random.nextInt(mutated.length)] = (byte) random.nextInt(256);
            }
            var ufrag = IceUdpMux.localUfrag(ByteBuffer.wrap(mutated));
            assertTrue(ufrag == null || ufrag.indexOf(':') < 0, ufrag);
        }
    }
}
