package com.github.auties00.parley.it;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.function.BiPredicate;

/// The JDK stack offering two interfaces, `127.0.0.1` and `127.0.0.2` (loopback aliases, which Windows and Linux
/// bind), as two network routes, with a filter that drops outgoing UDP datagrams by local and remote address, so a
/// test can take one route down and bring the other up.
final class TwoRouteStack implements NetworkStack {
    private final NetworkStack delegate = NetworkStack.system(Thread.ofVirtual().name("it-two-", 0).factory());
    private final List<NetworkInterfaceAddress> interfaces;
    private volatile BiPredicate<InetSocketAddress, InetSocketAddress> drop = (from, to) -> false;

    TwoRouteStack() {
        // macOS gives the loopback interface 127.0.0.1 only, unless an alias adds 127.0.0.2 (the CI job adds it)
        try (var probe = new java.net.DatagramSocket(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.2"), 0))) {
            org.junit.jupiter.api.Assumptions.assumeTrue(probe.getLocalPort() > 0);
        } catch (java.net.SocketException exception) {
            org.junit.jupiter.api.Assumptions.assumeTrue(false, "127.0.0.2 cannot be bound on this host: " + exception);
        }
        interfaces = List.of(
                new NetworkInterfaceAddress("route1", InetAddress.ofLiteral("127.0.0.1"), 8, false, false, false),
                new NetworkInterfaceAddress("route2", InetAddress.ofLiteral("127.0.0.2"), 8, false, false, false));
    }

    /// Drops outgoing datagrams from a local to a remote address that `drop` accepts, as from now.
    void drop(BiPredicate<InetSocketAddress, InetSocketAddress> drop) {
        this.drop = drop;
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        var endpoint = delegate.bindUdp(local);
        return new DatagramEndpoint() {
            @Override
            public InetSocketAddress localAddress() {
                return endpoint.localAddress();
            }

            @Override
            public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                if (drop.test(endpoint.localAddress(), remote)) {
                    datagram.position(datagram.limit());
                    return;
                }
                endpoint.send(datagram, remote);
            }

            @Override
            public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                return endpoint.receive(destination);
            }

            @Override
            public void close() {
                endpoint.close();
            }
        };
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
        return interfaces;
    }

    @Override
    public ThreadFactory threadFactory() {
        return delegate.threadFactory();
    }

    @Override
    public List<InetAddress> resolve(String hostName) throws IOException {
        return delegate.resolve(hostName);
    }
}
