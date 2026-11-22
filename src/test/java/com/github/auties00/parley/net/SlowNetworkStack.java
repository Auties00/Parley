package com.github.auties00.parley.net;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;

/// The system stack with a resolver that takes a fixed time to answer every name with the loopback address, a thread
/// factory of the test's choosing, and a record of whether each UDP endpoint it bound was closed.
public final class SlowNetworkStack implements NetworkStack {
    /// Counted down when a lookup is interrupted before it answers.
    public final CountDownLatch lookupInterrupted = new CountDownLatch(1);

    /// One flag per bound endpoint, set once it is closed.
    public final List<AtomicBoolean> endpointsClosed = new CopyOnWriteArrayList<>();

    private final NetworkStack system;
    private final Duration lookupTime;

    /// Creates the stack.
    ///
    /// @param threads    the factory of every thread
    /// @param lookupTime how long each lookup takes
    public SlowNetworkStack(ThreadFactory threads, Duration lookupTime) {
        this.system = NetworkStack.system(threads);
        this.lookupTime = lookupTime;
    }

    @Override
    public List<InetAddress> resolve(String hostName) throws IOException {
        try {
            Thread.sleep(lookupTime);
        } catch (InterruptedException exception) {
            lookupInterrupted.countDown();
            throw new InterruptedIOException("interrupted");
        }
        return List.of(InetAddress.getLoopbackAddress());
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        var endpoint = system.bindUdp(local);
        var closed = new AtomicBoolean();
        endpointsClosed.add(closed);
        return new DatagramEndpoint() {
            @Override
            public InetSocketAddress localAddress() {
                return endpoint.localAddress();
            }

            @Override
            public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                endpoint.send(datagram, remote);
            }

            @Override
            public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                return endpoint.receive(destination);
            }

            @Override
            public void close() {
                closed.set(true);
                endpoint.close();
            }
        };
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return system.connectTcp(remote, timeout);
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
            throws IOException {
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
