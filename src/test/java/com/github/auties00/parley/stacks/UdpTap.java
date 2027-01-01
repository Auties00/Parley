package com.github.auties00.parley.stacks;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/// A UDP relay between Parley and a server that keeps a copy of every datagram, so a test reads what went over the
/// wire with [StunReading] instead of asking either end.
///
/// Clients send to [#address()]; each client gets an upstream socket of its own towards the target, whose answers
/// go back to it. The server sees the upstream socket as the client.
final class UdpTap implements AutoCloseable {
    /// One datagram that crossed the tap.
    ///
    /// @param toServer whether it went from the client to the server
    /// @param nanos    the [System#nanoTime()] at which the tap received it
    /// @param client   the client's address, the sender of a datagram to the server and the receiver of one from it
    /// @param data     its bytes
    record Datagram(boolean toServer, long nanos, InetSocketAddress client, byte[] data) {
    }

    private static final int MAX_DATAGRAM = 65_535;

    private final DatagramSocket front;
    private final InetSocketAddress target;
    private final Map<InetSocketAddress, DatagramSocket> upstreams = new ConcurrentHashMap<>();
    private final List<Datagram> datagrams = new CopyOnWriteArrayList<>();
    private volatile boolean closed;

    private UdpTap(DatagramSocket front, InetSocketAddress target) {
        this.front = front;
        this.target = target;
        Thread.ofPlatform().daemon(true).name("stacks-tap-front").start(this::frontLoop);
    }

    /// {@return a tap to `target` listening on an ephemeral port of the target's address}
    static UdpTap start(InetSocketAddress target) throws SocketException {
        return new UdpTap(new DatagramSocket(new InetSocketAddress(target.getAddress(), 0)), target);
    }

    /// {@return the address clients send to}
    InetSocketAddress address() {
        return (InetSocketAddress) front.getLocalSocketAddress();
    }

    /// {@return every datagram so far, in arrival order}
    List<Datagram> datagrams() {
        return List.copyOf(datagrams);
    }

    /// {@return the STUN messages so far, in arrival order, with their direction}
    List<Seen> messages() {
        var result = new java.util.ArrayList<Seen>();
        for (var datagram : datagrams) {
            StunReading.parse(datagram.data()).ifPresent(message -> result.add(new Seen(datagram.toServer(),
                    datagram.nanos(), datagram.client(), message)));
        }
        return result;
    }

    /// A STUN message the tap saw.
    ///
    /// @param toServer whether it went from the client to the server
    /// @param nanos    when the tap received it
    /// @param client   the client's address
    /// @param message  the message
    record Seen(boolean toServer, long nanos, InetSocketAddress client, StunReading.Message message) {
    }

    private void frontLoop() {
        var buffer = new byte[MAX_DATAGRAM];
        while (!closed) {
            try {
                var packet = new DatagramPacket(buffer, buffer.length);
                front.receive(packet);
                var client = (InetSocketAddress) packet.getSocketAddress();
                var data = Arrays.copyOfRange(packet.getData(), packet.getOffset(),
                        packet.getOffset() + packet.getLength());
                datagrams.add(new Datagram(true, System.nanoTime(), client, data));
                upstreams.computeIfAbsent(client, this::openUpstream).send(new DatagramPacket(data, data.length,
                        target));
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
            Thread.ofPlatform().daemon(true).name("stacks-tap-back").start(() -> backLoop(upstream, client));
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
                var data = Arrays.copyOfRange(packet.getData(), packet.getOffset(),
                        packet.getOffset() + packet.getLength());
                datagrams.add(new Datagram(false, System.nanoTime(), client, data));
                front.send(new DatagramPacket(data, data.length, client));
            } catch (IOException exception) {
                if (closed) {
                    return;
                }
            }
        }
    }

    @Override
    public void close() {
        closed = true;
        front.close();
        upstreams.values().forEach(DatagramSocket::close);
    }
}
