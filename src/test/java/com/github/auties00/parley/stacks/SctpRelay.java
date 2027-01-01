package com.github.auties00.parley.stacks;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/// A UDP relay between Parley's plain SCTP association and a peer's, which keeps a copy of every datagram and drops
/// the ones a [Rule] names, so a test makes loss it chooses and reads with [SctpReading] what each end put on the wire.
///
/// Parley sends to [#parleyFacing()] and the peer to [#peerFacing()]; each side sees the relay's other socket as the
/// other end. Nothing is dropped, delayed or reordered unless the rule says so.
final class SctpRelay implements AutoCloseable {
    /// One datagram that reached the relay.
    ///
    /// @param fromParley whether Parley sent it
    /// @param nanos      the [System#nanoTime()] at which the relay received it
    /// @param data       its bytes
    /// @param dropped    whether the relay dropped it instead of forwarding it
    record Datagram(boolean fromParley, long nanos, byte[] data, boolean dropped) {
    }

    /// Decides which datagrams are lost. It is called on the relay's threads, one direction each, in arrival order.
    @FunctionalInterface
    interface Rule {
        /// {@return whether to drop `packet`, which Parley sent when `fromParley`, the peer otherwise}
        boolean drop(boolean fromParley, byte[] packet);
    }

    private static final int MAX_DATAGRAM = 65_535;

    private final DatagramSocket parleySide;
    private final DatagramSocket peerSide;
    private final InetSocketAddress parley;
    private final List<Datagram> datagrams = new CopyOnWriteArrayList<>();
    private volatile InetSocketAddress peer;
    private volatile Rule rule = (fromParley, packet) -> false;
    private volatile boolean closed;

    private SctpRelay(DatagramSocket parleySide, DatagramSocket peerSide, InetSocketAddress parley) {
        this.parleySide = parleySide;
        this.peerSide = peerSide;
        this.parley = parley;
        Thread.ofPlatform().daemon(true).name("stacks-relay-parley").start(() -> loop(true));
        Thread.ofPlatform().daemon(true).name("stacks-relay-peer").start(() -> loop(false));
    }

    /// {@return a relay towards Parley's socket at `parley`, on two ephemeral ports of its address}
    static SctpRelay open(InetSocketAddress parley) throws SocketException {
        var parleySide = new DatagramSocket(new InetSocketAddress(parley.getAddress(), 0));
        try {
            return new SctpRelay(parleySide, new DatagramSocket(new InetSocketAddress(parley.getAddress(), 0)), parley);
        } catch (SocketException | RuntimeException failure) {
            parleySide.close();
            throw failure;
        }
    }

    /// {@return the address Parley sends to}
    InetSocketAddress parleyFacing() {
        return (InetSocketAddress) parleySide.getLocalSocketAddress();
    }

    /// {@return the address the peer sends to}
    InetSocketAddress peerFacing() {
        return (InetSocketAddress) peerSide.getLocalSocketAddress();
    }

    /// Sets the peer's address; Parley's datagrams that arrive before it is set are dropped.
    void peer(InetSocketAddress address) {
        peer = address;
    }

    /// Replaces the rule that decides which datagrams are lost.
    void rule(Rule rule) {
        this.rule = rule;
    }

    /// {@return every datagram so far, in arrival order}
    List<Datagram> datagrams() {
        return List.copyOf(datagrams);
    }

    private void loop(boolean fromParley) {
        var in = fromParley ? parleySide : peerSide;
        var out = fromParley ? peerSide : parleySide;
        var buffer = new byte[MAX_DATAGRAM];
        while (!closed) {
            try {
                var packet = new DatagramPacket(buffer, buffer.length);
                in.receive(packet);
                var data = Arrays.copyOfRange(packet.getData(), packet.getOffset(),
                        packet.getOffset() + packet.getLength());
                var target = fromParley ? peer : parley;
                var drop = target == null || rule.drop(fromParley, data);
                datagrams.add(new Datagram(fromParley, System.nanoTime(), data, drop));
                if (!drop) {
                    out.send(new DatagramPacket(data, data.length, target));
                }
            } catch (IOException | RuntimeException exception) {
                if (closed) {
                    return;
                }
            }
        }
    }

    @Override
    public void close() {
        closed = true;
        parleySide.close();
        peerSide.close();
    }
}
