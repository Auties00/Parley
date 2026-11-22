package com.github.auties00.parley.net;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadLocalRandom;

/// A [NetworkStack] that binds each UDP socket and TCP listener asked for on port `0` to a free port of a
/// [PortRange], and passes every other call to the stack it wraps.
///
/// A bind starts at a random port of the range and walks it in order, so concurrent binds rarely race for one port,
/// and moves to the next port only when the stack reports the port taken with a [BindException]; any other failure
/// ends the bind. Outgoing TCP connections keep their ephemeral source ports, which a stateful firewall lets back in.
///
/// @param delegate the wrapped stack
/// @param range    the ports to bind in
record PortRangeNetworkStack(NetworkStack delegate, PortRange range) implements NetworkStack {
    /// Checks the arguments.
    PortRangeNetworkStack {
        Objects.requireNonNull(delegate, "delegate cannot be null");
        Objects.requireNonNull(range, "range cannot be null");
    }

    /// One bind on a given port.
    @FunctionalInterface
    private interface Binder<T> {
        /// {@return what binding `local` opened}
        T bind(InetSocketAddress local) throws IOException;
    }

    /// {@return what `binder` opens on `local`, on a free port of the range when `local` asks for port `0`}
    private <T> T inRange(InetSocketAddress local, Binder<T> binder) throws IOException {
        if (local.getPort() != 0) {
            return binder.bind(local);
        }
        var size = range.size();
        var offset = ThreadLocalRandom.current().nextInt(size);
        BindException last = null;
        for (var attempt = 0; attempt < size; attempt++) {
            var port = range.min() + (offset + attempt) % size;
            try {
                return binder.bind(new InetSocketAddress(local.getAddress(), port));
            } catch (BindException exception) {
                last = exception;
            }
        }
        var exception = new BindException("no free port in " + range.min() + "-" + range.max() + " on "
                + local.getAddress());
        exception.initCause(last);
        throw exception;
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        Objects.requireNonNull(local, "local cannot be null");
        return inRange(local, delegate::bindUdp);
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local) throws IOException {
        Objects.requireNonNull(local, "local cannot be null");
        return inRange(local, delegate::listenTcp);
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
        Objects.requireNonNull(local, "local cannot be null");
        return inRange(local, address -> delegate.listenTcp(address, shared));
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
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout,
                                       InetSocketAddress local) throws IOException {
        return delegate.connectTls(remote, serverName, timeout, local);
    }

    @Override
    public DatagramEndpoint bindMulticast(InetSocketAddress group) throws IOException {
        return delegate.bindMulticast(group);
    }

    @Override
    public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
        return delegate.interfaceAddresses();
    }

    @Override
    public ThreadFactory threadFactory() {
        return delegate.threadFactory();
    }

    @Override
    public List<InetAddress> resolve(String hostName) throws IOException {
        return delegate.resolve(hostName);
    }

    @Override
    public List<InetAddress> resolve(String hostName, Duration timeout) throws IOException {
        return delegate.resolve(hostName, timeout);
    }

    /// {@return the wrapped stack with `newRange` in place of this range, rather than a second range nested in this
    /// one}
    @Override
    public NetworkStack withPortRange(PortRange newRange) {
        Objects.requireNonNull(newRange, "newRange cannot be null");
        return new PortRangeNetworkStack(delegate, newRange);
    }
}
