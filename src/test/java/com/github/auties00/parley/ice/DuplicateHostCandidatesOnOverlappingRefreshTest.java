package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;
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
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Host refreshes that overlap (two restarts in a row, a restart during a network poll's refresh or during the
/// initial gathering) open one host candidate on an address that appeared, not one each; the stack's interface listing
/// is slowed down so that the refreshes of two back-to-back restarts overlap.
@DisplayName("IceAgent overlapping host refreshes")
@Timeout(60)
class DuplicateHostCandidatesOnOverlappingRefreshTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    /// A stack whose interface listing takes 100 ms.
    private record SlowListing(MemoryNetworkStack delegate) implements NetworkStack {
        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return delegate.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            try {
                Thread.sleep(100);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
            return delegate.interfaceAddresses();
        }

        @Override
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }

    @Test
    @DisplayName("gathers one host candidate on an address that appeared, however many restarts follow it")
    void oneCandidatePerNewAddress() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var memory = new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1")));
        try (var agent = IceAgent.builder().networkStack(new SlowListing(memory)).tcpCandidates(false)
                .role(IceRole.CONTROLLING).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
            memory.setInterfaces(List.of(address("eth0", "10.0.0.1"), address("eth1", "10.0.1.1")));
            agent.restart(IceParameters.generate());
            agent.restart(IceParameters.generate());
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (System.nanoTime() < deadline
                    && agent.localCandidates().stream().noneMatch(candidate -> candidate.address().equals("10.0.1.1"))) {
                Thread.sleep(10);
            }
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
            var onNewAddress = agent.localCandidates().stream()
                    .filter(candidate -> candidate.address().equals("10.0.1.1")).toList();
            assertEquals(1, onNewAddress.size(), () -> "host candidates on the new address: " + onNewAddress);
        }
    }
}
