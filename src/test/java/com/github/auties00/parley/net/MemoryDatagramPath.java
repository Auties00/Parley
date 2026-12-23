package com.github.auties00.parley.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;

/// One end of an in-memory datagram path: what one end sends, the other end's receiver gets synchronously on the
/// sending thread, as a fresh heap buffer, unless the drop filter loses it.
public final class MemoryDatagramPath implements DatagramTransport {
    private volatile PacketReceiver receiver = (_, _) -> {
    };
    private volatile MemoryDatagramPath peer;
    private volatile boolean closed;
    private volatile Predicate<ByteBuffer> drop = _ -> false;
    private final AtomicLong sent = new AtomicLong();
    private final AtomicLong delivered = new AtomicLong();
    private final String name;

    private MemoryDatagramPath(String name) {
        this.name = name;
    }

    /// {@return two connected ends}
    public static MemoryDatagramPath[] pair(String name) {
        var left = new MemoryDatagramPath(name + "-left");
        var right = new MemoryDatagramPath(name + "-right");
        left.peer = right;
        right.peer = left;
        return new MemoryDatagramPath[]{left, right};
    }

    /// Loses the datagrams this end sends that `drop` selects.
    public void setDrop(Predicate<ByteBuffer> drop) {
        this.drop = drop;
    }

    @Override
    public void send(ByteBuffer datagram) throws IOException {
        if (closed) {
            throw new ClosedChannelException();
        }
        var copy = ByteBuffer.allocate(datagram.remaining()).put(datagram).flip();
        sent.incrementAndGet();
        if (drop.test(copy.asReadOnlyBuffer())) {
            return;
        }
        var other = peer;
        if (other != null && !other.closed) {
            other.delivered.incrementAndGet();
            other.receiver.receive(copy, System.nanoTime());
        }
    }

    @Override
    public void setReceiver(PacketReceiver receiver) {
        this.receiver = receiver;
    }

    @Override
    public int maxDatagramSize() {
        return 1200;
    }

    @Override
    public void close() {
        closed = true;
    }

    /// {@return the datagrams this end sent, lost ones included}
    public long sent() {
        return sent.get();
    }

    /// {@return the datagrams this end delivered to its receiver}
    public long delivered() {
        return delivered.get();
    }

    /// {@return whether this end is closed}
    public boolean isClosed() {
        return closed;
    }

    @Override
    public String toString() {
        return name;
    }
}
