package com.github.auties00.parley.it;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/// Forwards UDP datagrams between a port on one of the machine's own non-loopback addresses and a server on
/// loopback, one upstream socket per client, so a browser that never uses the loopback interface (Chrome) reaches
/// the test TURN server, which listens on 127.0.0.1.
///
/// The server sees the forwarder's upstream sockets as its clients; TURN keeps working because the relayed address
/// it allocates, and the data relayed through it, do not depend on the client's address.
final class UdpForwarder implements AutoCloseable {
    /// The largest datagram forwarded.
    private static final int MAX_DATAGRAM = 65_535;

    private final DatagramSocket front;
    private final InetSocketAddress target;
    private final Map<InetSocketAddress, DatagramSocket> upstreams = new ConcurrentHashMap<>();
    private final AtomicLong forwarded = new AtomicLong();
    private final AtomicLong returned = new AtomicLong();
    /// The first datagrams each way, as direction, length and the first 20 bytes (a STUN header), for diagnostics.
    private final List<String> trace = new CopyOnWriteArrayList<>();
    private volatile boolean closed;

    private UdpForwarder(DatagramSocket front, InetSocketAddress target) {
        this.front = front;
        this.target = target;
        Thread.ofVirtual().name("it-forward-front").start(this::frontLoop);
    }

    /// {@return a forwarder to `target` listening on an ephemeral port of `address`}
    static UdpForwarder start(InetAddress address, InetSocketAddress target) throws SocketException {
        return new UdpForwarder(new DatagramSocket(new InetSocketAddress(address, 0)), target);
    }

    /// {@return the address clients send to}
    InetSocketAddress address() {
        return (InetSocketAddress) front.getLocalSocketAddress();
    }

    /// {@return the IPv4 address of the interface with the default route, else of an interface that is up and not
    /// loopback, preferring a site-local one}
    ///
    /// The default route's address is what connecting a UDP socket to a public address selects; connecting sends
    /// nothing. A browser may skip other interfaces, such as a virtual switch's.
    static Optional<InetAddress> hostAddress() throws SocketException {
        try (var probe = new DatagramSocket()) {
            probe.connect(new InetSocketAddress(InetAddress.ofLiteral("8.8.8.8"), 53));
            var local = probe.getLocalAddress();
            if (local instanceof Inet4Address && !local.isAnyLocalAddress() && !local.isLoopbackAddress()) {
                return Optional.of(local);
            }
        } catch (SocketException | java.io.UncheckedIOException exception) {
            // no default route: fall back to the interfaces
        }
        InetAddress fallback = null;
        for (var network : NetworkInterface.networkInterfaces().toList()) {
            if (!network.isUp() || network.isLoopback() || network.isVirtual()) {
                continue;
            }
            for (var address : network.inetAddresses().toList()) {
                if (address instanceof Inet4Address && !address.isLinkLocalAddress()) {
                    if (address.isSiteLocalAddress()) {
                        return Optional.of(address);
                    }
                    if (fallback == null) {
                        fallback = address;
                    }
                }
            }
        }
        return Optional.ofNullable(fallback);
    }

    private void frontLoop() {
        var buffer = new byte[MAX_DATAGRAM];
        while (!closed) {
            try {
                var packet = new DatagramPacket(buffer, buffer.length);
                front.receive(packet);
                var client = (InetSocketAddress) packet.getSocketAddress();
                var upstream = upstreams.computeIfAbsent(client, this::openUpstream);
                upstream.send(new DatagramPacket(packet.getData(), packet.getOffset(), packet.getLength(), target));
                forwarded.incrementAndGet();
                record(">", packet);
            } catch (IOException | RuntimeException exception) {
                if (closed) {
                    return;
                }
            }
        }
    }

    private DatagramSocket openUpstream(InetSocketAddress client) {
        try {
            var upstream = new DatagramSocket(new InetSocketAddress(target.getAddress(), 0));
            Thread.ofVirtual().name("it-forward-back").start(() -> backLoop(upstream, client));
            return upstream;
        } catch (SocketException exception) {
            throw new IllegalStateException(exception);
        }
    }

    private void backLoop(DatagramSocket upstream, InetSocketAddress client) {
        var buffer = new byte[MAX_DATAGRAM];
        while (!closed) {
            try {
                var packet = new DatagramPacket(buffer, buffer.length);
                upstream.receive(packet);
                front.send(new DatagramPacket(packet.getData(), packet.getOffset(), packet.getLength(), client));
                returned.incrementAndGet();
                record("<", packet);
            } catch (IOException exception) {
                if (closed) {
                    return;
                }
            }
        }
    }

    private void record(String direction, DatagramPacket packet) {
        if (trace.size() < 32) {
            trace.add(direction + packet.getLength() + ":" + HexFormat.of().formatHex(packet.getData(),
                    packet.getOffset(), packet.getOffset() + Math.min(20, packet.getLength())));
        }
    }

    @Override
    public String toString() {
        return "UdpForwarder[" + address() + " -> " + target + ", clients " + upstreams.keySet() + ", forwarded "
                + forwarded.get() + ", returned " + returned.get() + ", first datagrams " + trace + "]";
    }

    @Override
    public void close() {
        closed = true;
        front.close();
        upstreams.values().forEach(DatagramSocket::close);
    }
}
