package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/// A [DatagramTransport] that records every datagram sent on it and, while it has a peer and is not holding, hands each
/// one to the peer's receiver on the sending thread, so a test controls exactly which datagrams arrive, when and in
/// which order.
final class SyncWire implements DatagramTransport {
    /// Every datagram sent, copied, in order.
    final List<byte[]> sent = Collections.synchronizedList(new ArrayList<>());

    /// The wire whose receiver gets what this one sends, or `null` to only record.
    volatile SyncWire peer;

    /// Whether sent datagrams are only recorded.
    volatile boolean hold;

    /// Whether [#deliver(byte[])] hands the receiver a read-only buffer.
    volatile boolean readOnly;

    /// The receiver of what arrives.
    private volatile PacketReceiver receiver = (_, _) -> {
    };

    /// Connects `left` and `right` both ways.
    static void connect(SyncWire left, SyncWire right) {
        left.peer = right;
        right.peer = left;
    }

    @Override
    public void send(ByteBuffer datagram) {
        var bytes = new byte[datagram.remaining()];
        datagram.get(datagram.position(), bytes);
        sent.add(bytes);
        var target = peer;
        if (target != null && !hold) {
            target.deliver(bytes);
        }
    }

    /// Hands `datagram` to this wire's receiver, in a buffer of its own with spare room after it.
    void deliver(byte[] datagram) {
        var buffer = ByteBuffer.allocate(datagram.length + 32).put(datagram).flip();
        receiver.receive(readOnly ? buffer.asReadOnlyBuffer() : buffer, System.nanoTime());
    }

    /// Hands `datagram` to this wire's receiver at index `offset` of a larger buffer, whose position and limit bound
    /// it, so a receiver that reads relative to index 0 reads the wrong bytes.
    void deliverAt(byte[] datagram, int offset) {
        var buffer = ByteBuffer.allocate(offset + datagram.length + 32);
        buffer.position(offset);
        buffer.put(datagram).flip().position(offset);
        receiver.receive(readOnly ? buffer.asReadOnlyBuffer() : buffer, System.nanoTime());
    }

    /// {@return the last datagram sent}
    byte[] last() {
        return sent.getLast();
    }

    @Override
    public void setReceiver(PacketReceiver receiver) {
        this.receiver = receiver;
    }

    @Override
    public int maxDatagramSize() {
        return 1500;
    }

    @Override
    public void close() {
    }
}
