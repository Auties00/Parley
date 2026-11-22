package com.github.auties00.parley.net;

import com.github.auties00.parley.timeout.Timeouts;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.DatagramChannel;
import java.nio.channels.NetworkChannel;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.ThreadFactory;
import java.util.regex.Pattern;

/// The [NetworkStack] backed by the JDK's blocking NIO channels.
final class SystemNetworkStack implements NetworkStack {
    /// The receive buffer size asked for each UDP socket, large enough to absorb a burst of video packets.
    private static final int RECEIVE_BUFFER = 1 << 20;

    /// Interface names that denote tunnels and virtual adapters on Linux, macOS, BSD and Windows.
    private static final Pattern VIRTUAL_NAME = Pattern.compile("^(tun|tap|utun|ppp|wg|ipsec|zt|gif|stf|vboxnet|vmnet|docker|br-|veth|virbr).*");

    /// The factory of every thread this stack starts.
    private final ThreadFactory threadFactory;

    /// The TLS context of [#connectTls(InetSocketAddress,String,Duration)].
    private final SSLContext context;

    /// Creates the stack.
    SystemNetworkStack(ThreadFactory threadFactory, SSLContext context) {
        this.threadFactory = threadFactory;
        this.context = context;
    }

    /// {@return whether `other` is a JDK stack with the same thread factory and TLS context, which behaves the same
    /// since this stack holds no other state}
    ///
    /// @param other the object to compare with
    @Override
    public boolean equals(Object other) {
        return other instanceof SystemNetworkStack that && threadFactory == that.threadFactory
                && context == that.context;
    }

    /// {@return a hash code consistent with [#equals(Object)]}
    @Override
    public int hashCode() {
        return 31 * System.identityHashCode(threadFactory) + System.identityHashCode(context);
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        var channel = openUdp(local);
        try {
            var port = ((InetSocketAddress) channel.getLocalAddress()).getPort();
            // the same address and port when the channel must be opened again
            var bound = new InetSocketAddress(local.getAddress(), port);
            return new ChannelDatagramEndpoint(channel, () -> openUdp(bound));
        } catch (IOException | RuntimeException exception) {
            channel.close();
            throw exception;
        }
    }

    /// Opens a UDP channel bound to `local`: in the family of its address, except for `::` (and an unresolved address),
    /// which binds the JDK's default dual-stack socket, so `0.0.0.0` is an IPv4 socket that reports `0.0.0.0` as its
    /// local address rather than the dual-stack `::` the JDK would open.
    private static DatagramChannel openUdp(InetSocketAddress local) throws IOException {
        var address = local.getAddress();
        var channel = address == null || address instanceof Inet6Address && address.isAnyLocalAddress()
                ? DatagramChannel.open()
                : DatagramChannel.open(address instanceof Inet6Address ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET);
        try {
            channel.setOption(StandardSocketOptions.SO_RCVBUF, RECEIVE_BUFFER);
            channel.bind(local);
            return channel;
        } catch (IOException | RuntimeException exception) {
            channel.close();
            throw exception;
        }
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return connect(remote, timeout, null, System.nanoTime());
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout, InetSocketAddress local)
            throws IOException {
        Objects.requireNonNull(local, "local cannot be null");
        return connect(remote, timeout, local, System.nanoTime());
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException {
        Objects.requireNonNull(serverName, "serverName cannot be null");
        var start = System.nanoTime();
        var plain = connect(remote, timeout, null, start);
        return handshake(plain, serverName, timeout, start);
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout,
                                       InetSocketAddress local) throws IOException {
        Objects.requireNonNull(serverName, "serverName cannot be null");
        Objects.requireNonNull(local, "local cannot be null");
        var start = System.nanoTime();
        var plain = connect(remote, timeout, local, start);
        return handshake(plain, serverName, timeout, start);
    }

    /// Runs the TLS handshake over a connection whose attempt started at `start`, within what is left of `timeout`.
    ///
    /// @throws SocketTimeoutException if nothing is left of `timeout`; `plain` is then closed
    private StreamConnection handshake(StreamConnection plain, String serverName, Duration timeout, long start)
            throws IOException {
        long left;
        try {
            left = remaining(remoteName(plain), timeout, start);
        } catch (SocketTimeoutException exception) {
            plain.close();
            throw exception;
        }
        return TlsStreamConnection.handshake(plain, context, serverName, Duration.ofNanos(left), threadFactory);
    }

    /// {@return the peer of `connection`, for a timeout message}
    private static String remoteName(StreamConnection connection) {
        return String.valueOf(connection.remoteAddress());
    }

    /// {@return the nanoseconds left of `timeout` for an attempt that started at `start`}
    ///
    /// @throws SocketTimeoutException if nothing is left
    private static long remaining(String target, Duration timeout, long start) throws SocketTimeoutException {
        var left = Timeouts.nanos(timeout) - (System.nanoTime() - start);
        if (left <= 0) {
            throw new SocketTimeoutException("connection to " + target + " timed out");
        }
        return left;
    }

    /// Opens a TCP connection, first bound to `local` with its port shared when one is given; resolving an
    /// unresolved `remote` counts against `timeout`, measured from `start`.
    ///
    /// @param local the local address and port, or `null` to let the system choose
    private StreamConnection connect(InetSocketAddress remote, Duration timeout, InetSocketAddress local, long start)
            throws IOException {
        Objects.requireNonNull(remote, "remote cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var resolved = remote.isUnresolved()
                ? new InetSocketAddress(resolve(remote.getHostString(), timeout).getFirst(), remote.getPort())
                : remote;
        var left = remaining(String.valueOf(resolved), timeout, start);
        var bindAddress = local == null ? null : local.getAddress();
        var channel = bindAddress == null || bindAddress.isAnyLocalAddress()
                ? SocketChannel.open()
                : SocketChannel.open(bindAddress instanceof Inet6Address ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET);
        try {
            channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
            if (local != null) {
                share(channel);
                channel.bind(local);
            }
            var millis = (int) Math.max(1, Math.min(Integer.MAX_VALUE, left / 1_000_000));
            channel.socket().connect(resolved, millis);
            return new ChannelStreamConnection(channel);
        } catch (SocketTimeoutException exception) {
            channel.close();
            throw new SocketTimeoutException("connection to " + resolved + " timed out");
        } catch (IOException | RuntimeException exception) {
            channel.close();
            throw exception;
        }
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local) throws IOException {
        return listen(local, false);
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
        return listen(local, shared);
    }

    /// Opens a listener, its port shared with connections bound to it when `shared` is set: in the family of its
    /// address, except for `::` (and an unresolved address), which listens on the JDK's default dual-stack socket.
    private StreamListener listen(InetSocketAddress local, boolean shared) throws IOException {
        Objects.requireNonNull(local, "local cannot be null");
        var address = local.getAddress();
        var channel = address == null || address instanceof Inet6Address
                ? ServerSocketChannel.open()
                : ServerSocketChannel.open(StandardProtocolFamily.INET);
        try {
            if (shared) {
                share(channel);
            }
            channel.bind(local);
            return new ChannelStreamListener(channel);
        } catch (IOException | RuntimeException exception) {
            channel.close();
            throw exception;
        }
    }

    /// Lets another socket bind the port of `channel`: `SO_REUSEADDR`, and `SO_REUSEPORT` where the platform has it.
    ///
    /// Both sockets of a shared port set these options before they bind; see [NetworkStack#system(ThreadFactory)]
    /// for what each platform allows.
    private static void share(NetworkChannel channel) throws IOException {
        channel.setOption(StandardSocketOptions.SO_REUSEADDR, true);
        if (channel.supportedOptions().contains(StandardSocketOptions.SO_REUSEPORT)) {
            channel.setOption(StandardSocketOptions.SO_REUSEPORT, true);
        }
    }

    /// Binds a UDP socket to the port of a multicast group and joins the group on every multicast-capable interface
    /// that is up and has an address of the group's family; see [NetworkStack#bindMulticast(InetSocketAddress)].
    ///
    /// @throws IllegalArgumentException if `group` is not a multicast address
    static DatagramEndpoint bindMulticastGroup(InetSocketAddress group) throws IOException {
        return new ChannelDatagramEndpoint(openMulticast(group), () -> openMulticast(group));
    }

    /// Opens a UDP channel on the port of a multicast group, joined on every interface that can carry it.
    private static DatagramChannel openMulticast(InetSocketAddress group) throws IOException {
        var address = group.getAddress();
        if (address == null || !address.isMulticastAddress()) {
            throw new IllegalArgumentException("not a multicast group: " + group);
        }
        var ipv4 = address instanceof Inet4Address;
        var channel = DatagramChannel.open(ipv4 ? StandardProtocolFamily.INET : StandardProtocolFamily.INET6);
        try {
            channel.setOption(StandardSocketOptions.SO_REUSEADDR, true);
            channel.bind(new InetSocketAddress(ipv4 ? InetAddress.ofLiteral("0.0.0.0") : InetAddress.ofLiteral("::"), group.getPort()));
            channel.setOption(StandardSocketOptions.IP_MULTICAST_TTL, 255);
            channel.setOption(StandardSocketOptions.IP_MULTICAST_LOOP, true);
            var joined = 0;
            for (var networkInterface : NetworkInterface.networkInterfaces().toList()) {
                if (!networkInterface.isUp() || !networkInterface.supportsMulticast()) {
                    continue;
                }
                var hasAddress = networkInterface.inetAddresses()
                        .anyMatch(candidate -> (candidate instanceof Inet4Address) == ipv4);
                if (!hasAddress) {
                    continue;
                }
                try {
                    channel.join(address, networkInterface);
                    joined++;
                } catch (IOException | UnsupportedOperationException _) {
                    // Some adapters refuse membership; the others still carry the group.
                }
            }
            if (joined == 0) {
                throw new IOException("no interface could join the multicast group " + group);
            }
            return channel;
        } catch (IOException | RuntimeException exception) {
            channel.close();
            throw exception;
        }
    }

    @Override
    public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
        var result = new ArrayList<NetworkInterfaceAddress>();
        var interfaces = NetworkInterface.networkInterfaces().toList();
        for (var networkInterface : interfaces) {
            if (!networkInterface.isUp()) {
                continue;
            }
            var name = networkInterface.getName();
            var display = networkInterface.getDisplayName() == null ? "" : networkInterface.getDisplayName().toLowerCase(Locale.ROOT);
            var virtual = networkInterface.isVirtual()
                    || networkInterface.isPointToPoint()
                    || VIRTUAL_NAME.matcher(name.toLowerCase(Locale.ROOT)).matches()
                    || display.contains("vpn")
                    || display.contains("virtual")
                    || display.contains("tunnel");
            for (var interfaceAddress : networkInterface.getInterfaceAddresses()) {
                var address = interfaceAddress.getAddress();
                if (address == null) {
                    continue;
                }
                var prefix = prefixLength(interfaceAddress.getNetworkPrefixLength(), address.getAddress().length * 8);
                result.add(new NetworkInterfaceAddress(name, address, prefix, address.isLoopbackAddress(),
                        address.isLinkLocalAddress(), virtual));
            }
        }
        return List.copyOf(result);
    }

    /// {@return the prefix length of an interface address, `0..bits`, from the one the JDK reported}
    ///
    /// The JDK reports `-1` when the system gave no prefix; nothing is then known of the link but the address
    /// itself, so the prefix is the full address length rather than `0`, which would make every address of the family
    /// part of the interface's subnet.
    ///
    /// @param reported the length [java.net.InterfaceAddress#getNetworkPrefixLength()] returned
    /// @param bits     the length of the address in bits, `32` or `128`
    static int prefixLength(int reported, int bits) {
        return reported < 0 || reported > bits ? bits : reported;
    }

    @Override
    public ThreadFactory threadFactory() {
        return threadFactory;
    }

    /// A UDP endpoint over a blocking [DatagramChannel].
    ///
    /// A blocking channel is an interruptible channel: an I/O call on a thread whose interrupt status is set, or that
    /// is interrupted while in the call, closes the channel for every user. Senders are application threads that may
    /// be cancelled with an interrupt (`Future.cancel(true)`, `ExecutorService.shutdownNow()`, a structured task
    /// scope), so a send runs with the caller's interrupt status cleared and restored afterwards, and a channel an
    /// interrupt closed all the same is opened again on the same address and port, by the first sender or reader that
    /// finds it closed. Only [#close()] ends the endpoint; an interrupted reader fails with an
    /// [InterruptedIOException] and its interrupt status set.
    ///
    /// The channel stays in blocking mode so that a virtual thread reading from it parks without holding a carrier
    /// thread, which a selector would hold.
    private static final class ChannelDatagramEndpoint implements DatagramEndpoint {
        /// Opens the channel again, bound and configured as the first one.
        @FunctionalInterface
        private interface Opener {
            /// {@return a new channel}
            DatagramChannel open() throws IOException;
        }

        /// Opens the channel again after an interrupt closed it.
        private final Opener opener;

        /// The local address, kept across reopenings.
        private final InetSocketAddress localAddress;

        /// The lock that serializes reopening and closing.
        private final Object lifecycleLock = new Object();

        /// The current channel; replaced under [#lifecycleLock].
        private volatile DatagramChannel channel;

        /// The DSCP value the channel is marked with, or `-1`; reapplied to a reopened channel.
        private volatile int dscp = -1;

        /// Whether [#close()] ran.
        private volatile boolean closed;

        /// Creates an endpoint over a bound channel.
        ChannelDatagramEndpoint(DatagramChannel channel, Opener opener) throws IOException {
            this.channel = channel;
            this.opener = opener;
            this.localAddress = (InetSocketAddress) channel.getLocalAddress();
        }

        @Override
        public InetSocketAddress localAddress() {
            return localAddress;
        }

        /// {@inheritDoc}
        ///
        /// Interrupting the calling thread never closes the endpoint; the interrupt status is kept for the caller.
        @Override
        public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
            var interrupted = Thread.interrupted();
            try {
                var position = datagram.position();
                while (true) {
                    var current = channel;
                    try {
                        current.send(datagram, remote);
                        return;
                    } catch (ClosedChannelException exception) {
                        // an interrupt of this or another thread closed the channel during a call
                        interrupted |= Thread.interrupted();
                        datagram.position(position);
                        reopen(current, exception);
                    }
                }
            } finally {
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        @Override
        public boolean setTrafficClass(int dscp) {
            if (dscp < 0 || dscp > 63) {
                throw new IllegalArgumentException("dscp must be in 0..63: " + dscp);
            }
            try {
                channel.setOption(StandardSocketOptions.IP_TOS, dscp << 2);
                this.dscp = dscp;
                return true;
            } catch (IOException | UnsupportedOperationException exception) {
                return false;
            }
        }

        /// {@inheritDoc}
        ///
        /// Interrupting the reading thread never closes the endpoint: a thread interrupted while it waits fails with an
        /// [InterruptedIOException] and its interrupt status set.
        @Override
        public InetSocketAddress receive(ByteBuffer destination) throws IOException {
            while (true) {
                var current = channel;
                if (Thread.currentThread().isInterrupted()) {
                    throw new InterruptedIOException("interrupted before receiving");
                }
                try {
                    var source = current.receive(destination);
                    if (source == null) {
                        throw new IOException("the channel returned no datagram");
                    }
                    return (InetSocketAddress) source;
                } catch (ClosedChannelException exception) {
                    var interrupted = Thread.interrupted();
                    reopen(current, exception);
                    if (interrupted) {
                        Thread.currentThread().interrupt();
                        throw new InterruptedIOException("interrupted while waiting for a datagram");
                    }
                }
            }
        }

        /// Replaces a channel an interrupt closed with a new one on the same address and port, unless another thread
        /// already did or the endpoint is closed.
        ///
        /// @param failed the channel the caller found closed
        /// @param cause  what the caller got from it, rethrown when the endpoint is closed
        private void reopen(DatagramChannel failed, ClosedChannelException cause) throws IOException {
            synchronized (lifecycleLock) {
                if (closed) {
                    throw cause;
                }
                if (channel != failed) {
                    return;
                }
                var fresh = opener.open();
                var marking = dscp;
                if (marking >= 0) {
                    try {
                        fresh.setOption(StandardSocketOptions.IP_TOS, marking << 2);
                    } catch (IOException | UnsupportedOperationException _) {
                        // the marking is best effort, as it was on the first channel
                    }
                }
                channel = fresh;
            }
        }

        @Override
        public void close() {
            synchronized (lifecycleLock) {
                closed = true;
                try {
                    channel.close();
                } catch (IOException _) {
                    // A failed close leaves nothing to release.
                }
            }
        }
    }

    /// A TCP connection over a blocking [SocketChannel].
    private record ChannelStreamConnection(SocketChannel channel) implements StreamConnection {
        @Override
        public InetSocketAddress localAddress() {
            try {
                return (InetSocketAddress) channel.getLocalAddress();
            } catch (IOException exception) {
                return new InetSocketAddress(0);
            }
        }

        @Override
        public InetSocketAddress remoteAddress() {
            try {
                return (InetSocketAddress) channel.getRemoteAddress();
            } catch (IOException exception) {
                return new InetSocketAddress(0);
            }
        }

        @Override
        public int read(ByteBuffer destination) throws IOException {
            return channel.read(destination);
        }

        @Override
        public int write(ByteBuffer source) throws IOException {
            var written = 0;
            while (source.hasRemaining()) {
                written += channel.write(source);
            }
            return written;
        }

        @Override
        public void shutdownOutput() throws IOException {
            channel.shutdownOutput();
        }

        @Override
        public boolean isOpen() {
            return channel.isOpen();
        }

        @Override
        public void close() throws IOException {
            channel.close();
        }
    }

    /// A TCP listener over a blocking [ServerSocketChannel].
    private record ChannelStreamListener(ServerSocketChannel channel) implements StreamListener {
        @Override
        public InetSocketAddress localAddress() {
            try {
                return (InetSocketAddress) channel.getLocalAddress();
            } catch (IOException exception) {
                return new InetSocketAddress(0);
            }
        }

        @Override
        public StreamConnection accept() throws IOException {
            var accepted = channel.accept();
            try {
                // fails on some systems for a connection the peer already reset
                accepted.setOption(StandardSocketOptions.TCP_NODELAY, true);
            } catch (IOException | RuntimeException exception) {
                accepted.close();
                throw exception;
            }
            return new ChannelStreamConnection(accepted);
        }

        @Override
        public void close() {
            try {
                channel.close();
            } catch (IOException _) {
                // A failed close leaves nothing to release.
            }
        }
    }
}
