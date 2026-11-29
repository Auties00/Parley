package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;

/// The JDK network stack restricted to the IPv4 loopback interface, so ICE-mode transports in one JVM pair on
/// 127.0.0.1 only.
final class IceLoopbackStack implements NetworkStack {
    private final NetworkStack delegate = NetworkStack.system(Thread.ofVirtual().name("transport-ice-net-", 0).factory());

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        return delegate.bindUdp(local);
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return delegate.connectTcp(remote, timeout);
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
    public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
        return delegate.interfaceAddresses().stream()
                .filter(address -> address.loopback() && address.address() instanceof Inet4Address)
                .toList();
    }

    @Override
    public List<InetAddress> resolve(String hostName) throws IOException {
        return delegate.resolve(hostName);
    }

    @Override
    public ThreadFactory threadFactory() {
        return delegate.threadFactory();
    }
}
