package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunTransactionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Sends signed Binding requests to a connected agent from sockets of the test, as someone who captured one of the
/// peer's checks could: a request answered once is not answered again from another address, so it neither moves the
/// selection nor fills the remote candidate table, and checks from many unknown addresses never crowd out the
/// candidates the peer signals.
@DisplayName("ICE replayed and unknown-source checks")
class IceReplayTest {
    private static final Duration CONNECT = Duration.ofSeconds(10);

    /// How long a check, sent again every 500 ms, may wait for its answer.
    private static final Duration ANSWER = Duration.ofSeconds(8);

    /// {@return a Binding request to `agent` signed with its key, from `peer`, as `peer` would send it}
    private static byte[] request(IceAgent agent, IceAgent peer, long priority, boolean useCandidate) {
        var attributes = new ArrayList<StunAttribute>(List.of(
                new StunAttribute.Username(agent.localParameters().usernameFragment() + ":"
                        + peer.localParameters().usernameFragment()),
                new StunAttribute.Priority(priority),
                new StunAttribute.IceControlling(1234567L)));
        if (useCandidate) {
            attributes.add(new StunAttribute.UseCandidate());
        }
        var encoded = StunMessage.request(StunMethod.BINDING, attributes)
                .encode(agent.localParameters().key(), StunIntegrity.HMAC_SHA1, true);
        var bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        return bytes;
    }

    /// {@return the first datagram `socket` receives within `timeout`, or `null`}
    private static byte[] receive(DatagramSocket socket, Duration timeout) throws Exception {
        socket.setSoTimeout((int) timeout.toMillis());
        var packet = new DatagramPacket(new byte[2048], 2048);
        try {
            socket.receive(packet);
        } catch (SocketTimeoutException exception) {
            return null;
        }
        return java.util.Arrays.copyOf(packet.getData(), packet.getLength());
    }

    /// Sends fresh nominating checks to `lite` from `socket` until one is answered and returns that check.
    ///
    /// A loopback datagram, or the agent's answer, can be lost on a loaded host (Windows refuses sends with
    /// `WSAENOBUFS` under a full suite), and a real peer covers that by retransmitting: one check and one wait would
    /// fail the test on a lost datagram the protocol tolerates. Each try is a new transaction, so a late answer to an
    /// earlier one is told apart by its transaction id.
    private static byte[] answeredCheck(IceAgent lite, IceAgent peer, DatagramSocket socket,
                                        InetSocketAddress target) throws Exception {
        var sent = new HashMap<StunTransactionId, byte[]>();
        var deadline = System.nanoTime() + ANSWER.toNanos();
        while (System.nanoTime() < deadline) {
            var check = request(lite, peer, 2_130_706_431L, true);
            sent.put(StunMessage.decode(ByteBuffer.wrap(check)).transactionId(), check);
            socket.send(new DatagramPacket(check, check.length, target));
            var answered = awaitAnswer(socket, sent.keySet(), Duration.ofMillis(500));
            if (answered != null) {
                return sent.get(answered);
            }
        }
        return fail("no check of " + sent.size() + " got an answer; " + describe(lite));
    }

    /// Sends `check` again from `socket` until it is answered, as the peer retransmits a request.
    private static void awaitRetransmissionAnswer(IceAgent lite, DatagramSocket socket, byte[] check,
                                                  InetSocketAddress target) throws Exception {
        var id = Set.of(StunMessage.decode(ByteBuffer.wrap(check)).transactionId());
        var deadline = System.nanoTime() + ANSWER.toNanos();
        while (System.nanoTime() < deadline) {
            socket.send(new DatagramPacket(check, check.length, target));
            if (awaitAnswer(socket, id, Duration.ofMillis(500)) != null) {
                return;
            }
        }
        fail("the retransmission got no answer; " + describe(lite));
    }

    /// {@return the transaction id of the first datagram `socket` receives within `timeout` that answers one of
    /// `ids`, or `null`}
    private static StunTransactionId awaitAnswer(DatagramSocket socket, Set<StunTransactionId> ids, Duration timeout)
            throws Exception {
        var deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            var remaining = Duration.ofNanos(deadline - System.nanoTime());
            if (remaining.toMillis() < 1) {
                return null;
            }
            var datagram = receive(socket, remaining);
            if (datagram == null) {
                return null;
            }
            var buffer = ByteBuffer.wrap(datagram);
            if (StunMessage.isStun(buffer)) {
                var id = StunMessage.decode(buffer).transactionId();
                if (ids.contains(id)) {
                    return id;
                }
            }
        }
    }

    /// {@return the state of `agent` a failed wait for an answer reports, to name its cause}
    private static String describe(IceAgent agent) {
        return "state " + agent.state() + ", selected " + agent.selectedPair() + ", replays "
                + agent.replayedRequestCount() + ", local candidates " + agent.localCandidates() + ", statistics "
                + agent.statistics();
    }

    private static DatagramSocket loopbackSocket() throws Exception {
        return new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
    }

    @Test
    @DisplayName("a lite agent ignores a nominating check replayed from another address and keeps its selection")
    void liteReplay() throws Exception {
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder(), IceTestPeers.loopbackBuilder().lite(true),
                candidate -> false, candidate -> true);
             var genuine = loopbackSocket();
             var attacker = loopbackSocket()) {
            peers.gather();
            peers.awaitConnected(CONNECT);
            var lite = peers.second;
            var local = lite.selectedPair().orElseThrow().local();
            var target = new InetSocketAddress(local.address(), local.port());
            // the peer moves to a new address with a nominating check, which the lite agent follows...
            var check = answeredCheck(lite, peers.first, genuine, target);
            var deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
            while (lite.selectedPair().orElseThrow().remote().port() != genuine.getLocalPort()
                    && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(genuine.getLocalPort(), lite.selectedPair().orElseThrow().remote().port());
            // ...and its retransmission is answered again
            awaitRetransmissionAnswer(lite, genuine, check, target);
            // the same bytes from anywhere else are a replay
            attacker.send(new DatagramPacket(check, check.length, target));
            assertNull(receive(attacker, Duration.ofMillis(500)), "the replay was answered");
            assertEquals(genuine.getLocalPort(), lite.selectedPair().orElseThrow().remote().port(),
                    "the replay moved the selection");
            assertEquals(1, lite.replayedRequestCount());
        }
    }

    @Test
    @DisplayName("a lite agent lets consent expire while one captured check is sent again and again from its source")
    void liteRepeatedCheckIsNoConsent() throws Exception {
        var timers = new IceTimers(Duration.ofMillis(50), com.github.auties00.parley.stun.StunRetransmission.UDP,
                Duration.ofMillis(39_500), Duration.ofMillis(500), Duration.ofSeconds(5), Duration.ofSeconds(1),
                Duration.ofSeconds(3), Duration.ofSeconds(5), Duration.ofSeconds(5));
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder(),
                IceTestPeers.loopbackBuilder().lite(true).timers(timers), candidate -> false, candidate -> true);
             var peer = loopbackSocket()) {
            peers.gather();
            peers.awaitConnected(CONNECT);
            var lite = peers.second;
            var local = lite.selectedPair().orElseThrow().local();
            var target = new InetSocketAddress(local.address(), local.port());
            // the peer moves to this socket with a nominating check, then leaves; its full agent stops checking
            var check = answeredCheck(lite, peers.first, peer, target);
            peers.first.close();
            // whoever holds the peer's address now sends the captured check again and again
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            var expired = false;
            while (System.nanoTime() < deadline) {
                peer.send(new DatagramPacket(check, check.length, target));
                var selected = lite.selectedPair();
                if (selected.isEmpty() || selected.get().remote().port() != peer.getLocalPort()) {
                    expired = true;
                    break;
                }
                Thread.sleep(250);
            }
            assertTrue(expired, "repeats of one old check kept the pair's consent alive");
        }
    }

    @Test
    @DisplayName("tells a retransmission from a replay by source, candidate and the life of a STUN transaction")
    void replayWindow() {
        var cache = new RequestReplayCache();
        var id = com.github.auties00.parley.stun.StunTransactionId.random();
        var local = new Object();
        var source = new InetSocketAddress(InetAddress.getLoopbackAddress(), 4000);
        assertEquals(RequestReplayCache.Verdict.FRESH, cache.classify(id, local, source, 0));
        assertEquals(RequestReplayCache.Verdict.REPLAY, cache.classify(id, local, source,
                RequestReplayCache.RETRANSMISSION_WINDOW_NANOS + 1));
        assertEquals(RequestReplayCache.Verdict.REPLAY, cache.classify(id, new Object(), source, 1));
        assertEquals(RequestReplayCache.Verdict.REPLAY, cache.classify(id, local,
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 4001), 1));
        // a first retransmission one second after the first copy shows an RTO of one second, so the transaction
        // lives 79 seconds
        var second = com.github.auties00.parley.stun.StunTransactionId.random();
        var rto = 1_000_000_000L;
        assertEquals(RequestReplayCache.Verdict.FRESH, cache.classify(second, local, source, 0));
        assertEquals(RequestReplayCache.Verdict.RETRANSMISSION, cache.classify(second, local, source, rto));
        assertEquals(RequestReplayCache.Verdict.RETRANSMISSION, cache.classify(second, local, source, 63 * rto));
        assertEquals(RequestReplayCache.Verdict.REPLAY, cache.classify(second, local, source,
                RequestReplayCache.TRANSACTION_RTOS * rto + 1));
        assertEquals(2, cache.size());
    }

    @Test
    @DisplayName("one check replayed from 110 addresses adds one peer-reflexive candidate, and a late candidate is kept")
    void replayFromManySources() throws Exception {
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING),
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLED), candidate -> false, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(CONNECT);
            var agent = peers.second;
            var selected = agent.selectedPair().orElseThrow();
            var target = new InetSocketAddress(selected.local().address(), selected.local().port());
            var check = request(agent, peers.first, selected.remote().priority(), false);
            var before = agent.remoteCandidateCount();
            var sockets = new ArrayList<DatagramSocket>();
            try {
                for (var index = 0; index < 110; index++) {
                    var socket = loopbackSocket();
                    sockets.add(socket);
                    socket.send(new DatagramPacket(check, check.length, target));
                }
                var deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
                while (agent.replayedRequestCount() < 109 && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                assertEquals(109, agent.replayedRequestCount());
                assertEquals(before + 1, agent.remoteCandidateCount());
                var answered = 0;
                for (var socket : sockets.subList(1, sockets.size())) {
                    if (receive(socket, Duration.ofMillis(5)) != null) {
                        answered++;
                    }
                }
                assertEquals(0, answered, "datagrams went to the replay sources");
            } finally {
                sockets.forEach(DatagramSocket::close);
            }
            var late = new IceCandidate("9", 1, IceProtocol.UDP, 2_130_706_431L, "127.0.0.1", 40000,
                    IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
            agent.addRemoteCandidate(late);
            assertTrue(agent.statistics().remoteCandidates().stream().anyMatch(candidate -> candidate.port() == 40000),
                    "the late signalled candidate was dropped");
        }
    }

    @Test
    @DisplayName("checks from 110 unknown addresses keep at most 16 peer-reflexive candidates and every signalled one")
    void peerReflexiveBudget() throws Exception {
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING),
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLED), candidate -> false, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(CONNECT);
            var agent = peers.second;
            var selected = agent.selectedPair().orElseThrow();
            var target = new InetSocketAddress(selected.local().address(), selected.local().port());
            var signalled = agent.statistics().remoteCandidates().stream()
                    .filter(candidate -> candidate.type() != IceCandidateType.PEER_REFLEXIVE).count();
            var sockets = new ArrayList<DatagramSocket>();
            try {
                for (var index = 0; index < 110; index++) {
                    var socket = loopbackSocket();
                    sockets.add(socket);
                    var check = request(agent, peers.first, selected.remote().priority(), false);
                    socket.send(new DatagramPacket(check, check.length, target));
                }
                // every check is answered, so the last answer marks the end of the burst
                assertNotNull(receive(sockets.getLast(), Duration.ofSeconds(5)), "the last check got no answer");
            } finally {
                sockets.forEach(DatagramSocket::close);
            }
            var reflexive = agent.statistics().remoteCandidates().stream()
                    .filter(candidate -> candidate.type() == IceCandidateType.PEER_REFLEXIVE).count();
            assertTrue(reflexive <= IceAgent.MAX_PEER_REFLEXIVE_CANDIDATES + 1,
                    reflexive + " peer-reflexive candidates kept");
            assertTrue(agent.selectedPair().isPresent(), "the selected pair was evicted");
            for (var index = 0; index < 20; index++) {
                agent.addRemoteCandidate(new IceCandidate("s" + index, 1, IceProtocol.UDP, 2_000_000_000L, "127.0.0.1",
                        41000 + index, IceCandidateType.HOST, Optional.empty(), Optional.empty(),
                                Optional.empty(), Optional.empty()));
            }
            var kept = agent.statistics().remoteCandidates().stream()
                    .filter(candidate -> candidate.type() != IceCandidateType.PEER_REFLEXIVE).count();
            assertEquals(signalled + 20, kept, "signalled candidates were dropped");
        }
    }
}
