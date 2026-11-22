package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// An active ICE-TCP host candidate is gathered on one host address (`TcpActivePath`: "the local address active TCP
/// host candidates connect from"), and the address filter promises to keep the agent on the interfaces it passes;
/// the connections of its pairs must leave from that address, not from whatever source the OS routes them through.
@DisplayName("ICE-TCP active connections leave from the candidate's address")
class ActiveTcpSourceAddressTest {
    /// A system stack that reports a single interface address.
    private record OneAddressStack(NetworkStack delegate, InetAddress address) implements NetworkStack {
        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return delegate.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout, InetSocketAddress local)
                throws IOException {
            return delegate.connectTcp(remote, timeout, local);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
            return delegate.listenTcp(local, shared);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            return List.of(new NetworkInterfaceAddress("lo", address, 8, true, false, false));
        }

        @Override
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }

    @Test
    @DisplayName("the peer sees the active candidate's address as the connection's source")
    void connectsFromCandidateAddress() throws Exception {
        Assumptions.assumeTrue(IceTestPeers.loopbackAliases(), "needs 127.0.0.2");
        var alias = InetAddress.ofLiteral("127.0.0.2");
        var stack = new OneAddressStack(NetworkStack.system(Thread.ofVirtual().factory()), alias);
        var tcpOnly = (java.util.function.Predicate<IceCandidate>) candidate -> candidate.protocol() == IceProtocol.TCP;
        try (var peers = new IceTestPeers(
                IceAgent.builder().networkStack(stack).loopbackCandidates(true).role(IceRole.CONTROLLING),
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLED), tcpOnly, tcpOnly)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(15));
            var local = peers.first.selectedPair().orElseThrow().local();
            assertEquals("127.0.0.2", local.address(), "A's selected pair: " + local);
            var seenByB = peers.second.selectedPair().orElseThrow().remote();
            assertEquals("127.0.0.2", seenByB.address(),
                    "A's active candidate is on 127.0.0.2, but B accepted its connection from " + seenByB);
        }
    }
}
