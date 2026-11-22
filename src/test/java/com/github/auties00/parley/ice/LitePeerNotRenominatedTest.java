package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.MemoryNetworkStack.NatType;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A full controlling agent and a lite agent, a client and the server it calls, whose selected pair moves to a new
/// transport address on the full agent's side while the call goes on: a NAT rebinding gives the full agent's UDP
/// datagrams a new mapping, or the ICE-TCP connection of the pair is lost and the full agent reopens it from a new
/// port. The full agent keeps checking the pair, its checks reach the lite agent from the new address and are
/// answered, so the full agent stays connected; the lite agent selects only the pair a nominating check arrives on,
/// so it can follow only if the full agent nominates the pair again.
@DisplayName("A lite peer after the full controlling agent's side of the selected pair moved")
@Timeout(180)
class LitePeerNotRenominatedTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("sends to the full agent's new mapping after a NAT rebinding")
    void liteSideFollowsTheNewMapping() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var nat = network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.FULL_CONE, false);
        var atFull = new IceTestPeers.Inbox();
        var atLite = new IceTestPeers.Inbox();
        var defaults = IceTimers.DEFAULT;
        // consent checks every second, consent gone after eight seconds, so the test need not wait for the 30 s
        var timers = new IceTimers(defaults.pacing(), defaults.checkRetransmission(), defaults.reliableCheckTimeout(),
                defaults.nominationDelay(), Duration.ofSeconds(1), Duration.ofSeconds(3), Duration.ofSeconds(8),
                defaults.gatherTimeout(), defaults.resolveTimeout());
        var full = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1")), nat))
                .tcpCandidates(false).role(IceRole.CONTROLLING).timers(timers).receiver(atFull);
        var lite = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("198.51.100.9"))))
                .tcpCandidates(false).lite(true).timers(timers).receiver(atLite);
        try (var peers = new IceTestPeers(full, lite, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(20));
            assertTrue(crosses(peers.first, atLite, (byte) 1, Duration.ofSeconds(10)), "full -> lite before the rebinding");
            assertTrue(crosses(peers.second, atFull, (byte) 1, Duration.ofSeconds(10)), "lite -> full before the rebinding");
            var before = peers.second.selectedPair().orElseThrow();

            nat.rebind();

            assertTrue(crosses(peers.first, atLite, (byte) 2, Duration.ofSeconds(20)), "full -> lite from the new mapping");
            var back = crosses(peers.second, atFull, (byte) 2, Duration.ofSeconds(30));
            assertTrue(back, "the full agent is " + peers.first.state() + " and its checks and data reach the lite agent from"
                    + " its new mapping, but nothing comes back for 30 s: the lite agent is " + peers.second.state()
                    + ", selected " + before + " before the rebinding and " + peers.second.selectedPair()
                    + " now, and holds the pairs " + peers.second.statistics().pairs().stream().map(pair -> pair.pair()
                    + " " + pair.state() + (pair.nominated() ? " nominated" : "") + " requests received "
                    + pair.requestsReceived()).toList());
        }
    }

    /// The system stack, remembering the TCP connections it opened so the test can cut them.
    private static final class Recording implements NetworkStack {
        private final NetworkStack system = NetworkStack.system(Thread.ofVirtual().factory());
        private final List<StreamConnection> opened = new CopyOnWriteArrayList<>();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return system.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            var connection = system.connectTcp(remote, timeout);
            opened.add(connection);
            return connection;
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout, InetSocketAddress local) throws IOException {
            var connection = system.connectTcp(remote, timeout, local);
            opened.add(connection);
            return connection;
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
            return system.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return system.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return system.interfaceAddresses();
        }

        @Override
        public ThreadFactory threadFactory() {
            return system.threadFactory();
        }
    }

    @Test
    @DisplayName("sends on the ICE-TCP connection the full agent reopened")
    void liteSideUsesTheReopenedConnection() throws Exception {
        var stack = new Recording();
        Predicate<IceCandidate> tcpOnly = candidate -> candidate.protocol() == IceProtocol.TCP;
        var atFull = new IceTestPeers.Inbox();
        var atLite = new IceTestPeers.Inbox();
        var defaults = IceTimers.DEFAULT;
        // consent checks every half second, consent gone after six seconds, so the test need not wait for the 30 s
        var timers = new IceTimers(defaults.pacing(), defaults.checkRetransmission(), defaults.reliableCheckTimeout(),
                defaults.nominationDelay(), Duration.ofMillis(500), Duration.ofSeconds(2), Duration.ofSeconds(6),
                defaults.gatherTimeout(), defaults.resolveTimeout());
        var full = IceTestPeers.loopbackBuilder().networkStack(stack).role(IceRole.CONTROLLING).timers(timers).receiver(atFull);
        var lite = IceTestPeers.loopbackBuilder().lite(true).timers(timers).receiver(atLite);
        try (var peers = new IceTestPeers(full, lite, tcpOnly, tcpOnly)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(20));
            assertTrue(crosses(peers.first, atLite, (byte) 1, Duration.ofSeconds(10)), "full -> lite before the loss");
            assertTrue(crosses(peers.second, atFull, (byte) 1, Duration.ofSeconds(10)), "lite -> full before the loss");

            // the connection is lost, as when a NAT forgets it
            for (var connection : stack.opened) {
                connection.close();
            }

            // the active side reopens the connection and checks it; then both directions must carry data again
            assertTrue(crosses(peers.first, atLite, (byte) 2, Duration.ofSeconds(20)), "full -> lite over the reopened connection");
            var back = crosses(peers.second, atFull, (byte) 2, Duration.ofSeconds(20));
            assertTrue(back, "the full agent is " + peers.first.state() + ", reopened the connection and sends on it, but"
                    + " nothing comes back for 20 s: the lite agent is "
                    + peers.second.state() + " with the selected pair " + peers.second.selectedPair() + " and the pairs "
                    + peers.second.statistics().pairs().stream().map(pair -> pair.pair() + " " + pair.state()
                    + (pair.nominated() ? " nominated" : "")).toList());
        }
    }

    /// {@return whether a datagram tagged `tag` sent by `sender` reaches `inbox` within `timeout`}
    private static boolean crosses(IceAgent sender, IceTestPeers.Inbox inbox, byte tag, Duration timeout) throws Exception {
        var deadline = System.nanoTime() + timeout.toNanos();
        do {
            try {
                sender.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, tag, 1, 2}));
            } catch (IOException notConnected) {
                // no selected pair, or its connection is not open
            }
            byte[] received;
            while ((received = inbox.next(Duration.ofMillis(20))) != null) {
                if (received[1] == tag) {
                    return true;
                }
            }
        } while (System.nanoTime() < deadline);
        return false;
    }
}
