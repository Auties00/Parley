package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunTransactionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The rules connectivity and consent checks follow at their edges, over an in-memory network: the consent deadline
/// of RFC 7675, the address symmetry of a response (RFC 8445 section 7.2.5.2.1), which remote addresses are checked
/// at all, and the replay record of a long call.
@DisplayName("IceAgent checks at their edges")
@Timeout(60)
class IceChecksTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out");
            }
            Thread.sleep(5);
        }
    }

    private static boolean isSuccessResponse(byte[] datagram) {
        try {
            return StunMessage.decode(ByteBuffer.wrap(datagram)).messageClass() == StunClass.SUCCESS_RESPONSE;
        } catch (StunFormatException exception) {
            return false;
        }
    }

    @Test
    @DisplayName("stops sending 30 s after the last consent response, whenever the next consent check falls")
    void consentDeadline() throws Exception {
        var defaults = IceTimers.DEFAULT;
        // consent checks 20 to 30 s apart: the check after the last answered one comes before the deadline and the
        // one after it well past, so only the deadline itself can stop the media on time
        var timers = new IceTimers(defaults.pacing(), defaults.checkRetransmission(), defaults.reliableCheckTimeout(),
                defaults.nominationDelay(), Duration.ofSeconds(25), defaults.disconnectedAfter(),
                defaults.consentExpiry(), defaults.gatherTimeout(), defaults.resolveTimeout());
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var lastResponse = new AtomicLong();
        network.drop(sent -> {
            if (sent.from().getAddress().getHostAddress().equals("10.0.0.2") && isSuccessResponse(sent.bytes())) {
                lastResponse.set(time.nanos());
            }
            return false;
        });
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING).timers(timers);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.2"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLED).timers(timers);
        try (var peers = new IceTestPeers(first, second, candidate -> true, candidate -> true)) {
            peers.gather();
            await(() -> !peers.first.remoteCandidates().isEmpty() && !peers.second.remoteCandidates().isEmpty());
            for (var step = 0; step < 400 && peers.first.state() != IceTransportState.COMPLETED; step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(10));
            }
            assertEquals(IceTransportState.COMPLETED, peers.first.state());
            time.advanceSlowly(Duration.ofSeconds(35), Duration.ofMillis(100));
            network.drop(sent -> sent.from().getAddress().getHostAddress().equals("10.0.0.2"));
            var deadline = lastResponse.get() + Duration.ofSeconds(30).toNanos();
            var payload = new byte[]{1, 2, 3};
            while (time.nanos() < deadline - Duration.ofMillis(500).toNanos()) {
                assertDoesNotThrow(() -> peers.first.send(ByteBuffer.wrap(payload)), "consent still holds");
                time.advanceSlowly(Duration.ofMillis(100), Duration.ofMillis(100));
            }
            time.advanceSlowly(Duration.ofSeconds(1), Duration.ofMillis(100));
            assertThrows(IceException.class, () -> peers.first.send(ByteBuffer.wrap(payload)),
                    "half a second past the deadline nothing is sent");
        }
    }

    @Test
    @DisplayName("counts consent checks in requestsSent, so responsesReceived never exceeds it over a long call")
    void consentCountedInRequests() throws Exception {
        var defaults = IceTimers.DEFAULT;
        // a consent check about every second, so a minute of call time sends dozens of them
        var timers = new IceTimers(defaults.pacing(), defaults.checkRetransmission(), defaults.reliableCheckTimeout(),
                defaults.nominationDelay(), Duration.ofSeconds(1), defaults.disconnectedAfter(),
                defaults.consentExpiry(), defaults.gatherTimeout(), defaults.resolveTimeout());
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING).timers(timers);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.2"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLED).timers(timers);
        try (var peers = new IceTestPeers(first, second, candidate -> true, candidate -> true)) {
            peers.gather();
            await(() -> !peers.first.remoteCandidates().isEmpty() && !peers.second.remoteCandidates().isEmpty());
            for (var step = 0; step < 400 && peers.first.state() != IceTransportState.COMPLETED; step++) {
                time.advanceSlowly(Duration.ofMillis(10), Duration.ofMillis(10));
            }
            assertEquals(IceTransportState.COMPLETED, peers.first.state());
            time.advanceSlowly(Duration.ofSeconds(60), Duration.ofMillis(100));
            var consentSent = 0L;
            for (var pair : peers.first.statistics().pairs()) {
                assertTrue(pair.consentRequestsSent() <= pair.requestsSent(),
                        "consent checks are a subset of the requests: " + pair);
                assertTrue(pair.responsesReceived() <= pair.requestsSent(),
                        "every response answers a counted request: " + pair);
                consentSent += pair.consentRequestsSent();
            }
            assertTrue(consentSent >= 20, "consent checks ran: " + consentSent);
        }
    }

    @Test
    @DisplayName("a response arriving on another socket than its check left from proves nothing (RFC 8445 7.2.5.2.1)")
    void responseOnAnotherSocket() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var remoteParameters = IceParameters.generate();
        var peer = new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.2")))
                .bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000));
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"),
                        address("eth1", "10.0.1.1"))))
                .tcpCandidates(false).role(IceRole.CONTROLLING).build()) {
            agent.setRemoteParameters(remoteParameters);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.gather();
            Map<String, StunMessage> requests = new HashMap<>();
            Map<String, InetSocketAddress> sources = new HashMap<>();
            var buffer = ByteBuffer.allocate(2048);
            while (requests.size() < 2) {
                buffer.clear();
                var source = peer.receive(buffer);
                var request = StunMessage.decode(buffer.flip());
                if (request.messageClass() == StunClass.REQUEST) {
                    requests.putIfAbsent(source.getAddress().getHostAddress(), request);
                    sources.putIfAbsent(source.getAddress().getHostAddress(), source);
                }
            }
            var wrong = requests.get("10.0.0.1");
            var right = requests.get("10.0.1.1");
            // the answer to the check from 10.0.0.1 comes back on the socket of 10.0.1.1
            peer.send(wrong.successResponse(List.of(new StunAttribute.XorMappedAddress(sources.get("10.0.0.1"))))
                    .encode(remoteParameters.key(), StunIntegrity.HMAC_SHA1, true), sources.get("10.0.1.1"));
            peer.send(right.successResponse(List.of(new StunAttribute.XorMappedAddress(sources.get("10.0.1.1"))))
                    .encode(remoteParameters.key(), StunIntegrity.HMAC_SHA1, true), sources.get("10.0.1.1"));
            await(() -> stateOf(agent, "10.0.1.1") == IceCandidatePairState.SUCCEEDED);
            Thread.sleep(200);
            assertNotEquals(IceCandidatePairState.SUCCEEDED, stateOf(agent, "10.0.0.1"),
                    () -> "a misrouted response validated its pair: " + agent.statistics());
            peer.close();
        }
    }

    private static IceCandidatePairState stateOf(IceAgent agent, String local) {
        return agent.statistics().pairs().stream()
                .filter(pair -> pair.pair().local().address().equals(local))
                .map(IceCandidatePairStatistics::state)
                .findFirst().orElse(null);
    }

    @Test
    @DisplayName("checks only the remote addresses the filter passes, and no privileged TCP port but 80 and 443")
    void remoteAddressPolicy() throws Exception {
        var network = new MemoryNetworkStack.Network();
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"))))
                .remoteAddressFilter(RemoteAddresses.publicOnly()).build()) {
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.5 6379 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706431 169.254.169.254 80 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:3 1 udp 2130706431 8.8.8.8 9000 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:4 1 tcp 2130706431 8.8.4.4 22 typ host tcptype passive"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:5 1 tcp 2130706431 8.8.4.4 443 typ host tcptype passive"));
            var kept = agent.remoteCandidates().stream().map(candidate -> candidate.address() + ":" + candidate.port())
                    .toList();
            assertEquals(List.of("8.8.8.8:9000", "8.8.4.4:443"), kept);
            assertEquals(3, agent.statistics().remoteCandidatesDropped());
        }
        Predicate<java.net.InetSocketAddress> publicOnly = RemoteAddresses.publicOnly();
        for (var refused : List.of("10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
                "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.1", "::1", "fe80::1", "fd00:ec2::254", "fc00::1",
                "64:ff9b::a00:1", "2001:db8::1")) {
            assertFalse(publicOnly.test(new InetSocketAddress(InetAddress.ofLiteral(refused), 9)), refused);
        }
        for (var allowed : List.of("8.8.8.8", "1.1.1.1", "2606:4700::1111", "64:ff9b::808:808")) {
            assertTrue(publicOnly.test(new InetSocketAddress(InetAddress.ofLiteral(allowed), 9)), allowed);
        }
    }

    @Test
    @DisplayName("a request seen before stays a replay after more than 1024 newer ones wrapped the record")
    void replayAfterWrap() {
        var cache = new RequestReplayCache();
        var local = new Object();
        var source = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 9000);
        var captured = StunTransactionId.random();
        assertEquals(RequestReplayCache.Verdict.FRESH, cache.classify(captured, local, source, 0));
        var time = 0L;
        for (var index = 0; index < 3 * RequestReplayCache.CAPACITY; index++) {
            time += Duration.ofSeconds(5).toNanos();
            assertEquals(RequestReplayCache.Verdict.FRESH, cache.classify(StunTransactionId.random(), local, source, time));
        }
        assertEquals(RequestReplayCache.Verdict.REPLAY, cache.classify(captured, local, source, time + 1),
                "an old capture sent again from the peer's own address keeps no pair alive");
        assertEquals(RequestReplayCache.Verdict.REPLAY, cache.classify(captured, new Object(),
                new InetSocketAddress(InetAddress.ofLiteral("192.0.2.2"), 9000), time + 1));
        assertEquals(RequestReplayCache.Verdict.FRESH, cache.classify(StunTransactionId.random(), local, source, time + 2));
    }

    @Test
    @DisplayName("settings too long to count in nanoseconds mean never, instead of overflowing")
    void foreverSettings() throws Exception {
        var network = new MemoryNetworkStack.Network();
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"))))
                .networkPollInterval(ChronoUnit.FOREVER.getDuration()).build()) {
            assertDoesNotThrow(agent::gather);
        }
    }

    @Test
    @DisplayName("filters take predicates of any supertype")
    void contravariantFilters() {
        Predicate<Object> everything = _ -> true;
        assertDoesNotThrow(() -> IceAgent.builder().addressFilter(everything).remoteAddressFilter(everything));
        assertDoesNotThrow(() -> com.github.auties00.parley.peer.Configuration.builder().addressFilter(everything)
                .remoteAddressFilter(everything).build());
    }

    @Test
    @DisplayName("never checks a remote candidate on a Fetch bad port, signalled or peer-reflexive, and drops it silently")
    void badPorts() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var remoteParameters = IceParameters.generate();
        var peer = new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.2")));
        // the peer's NAT could map it to 6667: its check is answered, but the agent never checks the address back
        var irc = peer.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 6667));
        var prohibited = Set.of(25, 5060, 5061, 6667, 10080);
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"))))
                .role(IceRole.CONTROLLING).build()) {
            agent.setRemoteParameters(remoteParameters);
            for (var line : List.of("candidate:1 1 udp 2130706431 10.0.0.2 25 typ host",
                    "candidate:2 1 udp 2130706431 10.0.0.2 5060 typ host",
                    "candidate:3 1 udp 2130706431 10.0.0.2 10080 typ host",
                    "candidate:4 1 tcp 2130706431 10.0.0.2 5061 typ host tcptype passive",
                    "candidate:5 1 udp 2130706431 10.0.0.2 9000 typ host",
                    "candidate:6 1 tcp 2130706431 10.0.0.2 9 typ host tcptype active")) {
                assertDoesNotThrow(() -> agent.addRemoteCandidate(IceCandidate.parse(line)));
            }
            var kept = agent.remoteCandidates().stream().map(candidate -> candidate.address() + ":" + candidate.port())
                    .toList();
            assertEquals(List.of("10.0.0.2:9000", "10.0.0.2:9"), kept,
                    "an active TCP candidate's port is never sent to, so 9 stays");
            assertEquals(4, agent.statistics().remoteCandidatesDropped());
            agent.gather();
            await(() -> network.sent().stream().anyMatch(sent -> sent.to().getPort() == 9000 && isRequest(sent.bytes())));
            var host = agent.localCandidates().stream()
                    .filter(candidate -> candidate.protocol() == IceProtocol.UDP && candidate.type() == IceCandidateType.HOST)
                    .findFirst().orElseThrow();
            var check = StunMessage.request(StunMethod.BINDING, List.of(
                            new StunAttribute.Username(agent.localParameters().usernameFragment() + ":"
                                    + remoteParameters.usernameFragment()),
                            new StunAttribute.Priority(1_845_501_695L),
                            new StunAttribute.IceControlled(42L)))
                    .encode(agent.localParameters().key(), StunIntegrity.HMAC_SHA1, true);
            irc.send(check, new InetSocketAddress(InetAddress.ofLiteral(host.address()), host.port()));
            await(() -> network.sent().stream().anyMatch(sent -> sent.to().getPort() == 6667 && isSuccessResponse(sent.bytes())));
            Thread.sleep(500);
            assertEquals(kept, agent.remoteCandidates().stream()
                    .map(candidate -> candidate.address() + ":" + candidate.port()).toList(),
                    "no peer-reflexive candidate on 6667");
            assertEquals(5, agent.statistics().remoteCandidatesDropped());
            var aimed = network.sent().stream()
                    .filter(sent -> prohibited.contains(sent.to().getPort()) && isRequest(sent.bytes()))
                    .toList();
            assertTrue(aimed.isEmpty(), () -> aimed.size() + " checks went to a bad port");
            irc.close();
        }
    }

    private static boolean isRequest(byte[] datagram) {
        try {
            return StunMessage.decode(ByteBuffer.wrap(datagram)).messageClass() == StunClass.REQUEST;
        } catch (StunFormatException exception) {
            return false;
        }
    }
}
