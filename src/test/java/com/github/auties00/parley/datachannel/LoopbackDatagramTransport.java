package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongPredicate;

/// One end of an in-memory datagram pipe standing in for the DTLS application data of a real transport: what one
/// end sends, the other end's receiver gets synchronously on the sending thread, in order after a fixed delay on
/// a delivery thread once [#setDelay(Duration)] sets one, or on a thread of its own once [#setThreadPerDatagram()]
/// is called, unless the drop predicate (asked with the datagram's index, and the datagram for
/// [#setDatagramDrop(DatagramDrop)]) says to lose it.
final class LoopbackDatagramTransport implements DatagramTransport {
    /// Decides whether a sent datagram is lost.
    @FunctionalInterface
    interface DatagramDrop {
        /// {@return whether the datagram is lost}
        ///
        /// @param index    the datagram's send index on this end
        /// @param datagram the datagram, read-only
        boolean drop(long index, ByteBuffer datagram);
    }

    /// A datagram waiting for its delivery time.
    private record Delayed(long deliverAt, ByteBuffer datagram) {
    }

    private final AtomicReference<PacketReceiver> receiver;
    private final AtomicLong sent;
    private final int maxDatagramSize;
    private final LinkedBlockingQueue<Delayed> delayed;
    private volatile LoopbackDatagramTransport peer;
    private volatile DatagramDrop drop;
    private volatile DatagramDrop failure;
    private volatile long delayNanos;
    private volatile boolean threadPerDatagram;
    private volatile boolean closed;

    private LoopbackDatagramTransport(int maxDatagramSize) {
        this.receiver = new AtomicReference<>((_, _) -> {
        });
        this.sent = new AtomicLong();
        this.maxDatagramSize = maxDatagramSize;
        this.delayed = new LinkedBlockingQueue<>();
        this.drop = (_, _) -> false;
        this.failure = (_, _) -> false;
    }

    /// {@return two connected ends}
    static LoopbackDatagramTransport[] pair() {
        return pair(1200);
    }

    /// {@return two connected ends with the given path budget}
    static LoopbackDatagramTransport[] pair(int maxDatagramSize) {
        var a = new LoopbackDatagramTransport(maxDatagramSize);
        var b = new LoopbackDatagramTransport(maxDatagramSize);
        a.peer = b;
        b.peer = a;
        return new LoopbackDatagramTransport[]{a, b};
    }

    /// Makes this end lose the datagrams whose send index matches.
    void setDrop(LongPredicate drop) {
        this.drop = (index, _) -> drop.test(index);
    }

    /// Makes this end fail the sends `failure` selects with an [IOException], as a UDP socket short of buffer space or
    /// a route that changed under it fails them, without closing.
    void setSendFailure(DatagramDrop failure) {
        this.failure = failure;
    }

    /// Makes this end lose the datagrams `drop` selects.
    void setDatagramDrop(DatagramDrop drop) {
        this.drop = drop;
    }

    /// Makes this end deliver every datagram it sends from now on `delay` after sending it, in order, on a delivery
    /// thread, as a path with that one-way latency would.
    void setDelay(Duration delay) {
        if (delayNanos == 0) {
            Thread.ofVirtual().start(this::deliverDelayed);
        }
        delayNanos = Math.max(1, delay.toNanos());
    }

    private void deliverDelayed() {
        try {
            while (!closed) {
                var next = delayed.poll(100, TimeUnit.MILLISECONDS);
                if (next == null) {
                    continue;
                }
                var wait = next.deliverAt() - System.nanoTime();
                if (wait > 0) {
                    TimeUnit.NANOSECONDS.sleep(wait);
                }
                var target = peer;
                if (target != null && !target.closed) {
                    target.receiver.get().receive(next.datagram(), System.nanoTime());
                }
            }
        } catch (InterruptedException _) {
            // the pipe is discarded
        }
    }

    /// Makes this end deliver every datagram it sends from now on, without a delay, on a new thread of its own, so a
    /// receiver that blocks on one holds up neither the sender nor the datagrams after it; they may arrive out of
    /// order, as on a network.
    void setThreadPerDatagram() {
        threadPerDatagram = true;
    }

    /// {@return the datagrams sent from this end}
    long sentDatagrams() {
        return sent.get();
    }

    @Override
    public void send(ByteBuffer datagram) throws IOException {
        if (closed) {
            throw new ClosedChannelException();
        }
        var index = sent.getAndIncrement();
        if (failure.drop(index, datagram.asReadOnlyBuffer())) {
            throw new IOException("No buffer space available (simulated)");
        }
        if (drop.drop(index, datagram.asReadOnlyBuffer())) {
            return;
        }
        var target = peer;
        if (target == null || target.closed) {
            return;
        }
        var copy = ByteBuffer.allocate(datagram.remaining()).put(datagram.duplicate()).flip();
        var delay = delayNanos;
        if (delay != 0) {
            delayed.add(new Delayed(System.nanoTime() + delay, copy));
            return;
        }
        if (threadPerDatagram) {
            Thread.ofVirtual().start(() -> {
                if (!target.closed) {
                    target.receiver.get().receive(copy, System.nanoTime());
                }
            });
            return;
        }
        target.receiver.get().receive(copy, System.nanoTime());
    }

    @Override
    public void setReceiver(PacketReceiver receiver) {
        this.receiver.set(receiver);
    }

    @Override
    public int maxDatagramSize() {
        return maxDatagramSize;
    }

    @Override
    public void close() {
        closed = true;
    }
}
