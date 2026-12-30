package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/// An in-memory path between Parley and an in-process peer, delivered on a thread of its own in each direction as a
/// network would, never on the sender's thread.
///
/// The peer side reads DTLS records (first octet 20 to 63, RFC 7983 section 7) and SRTP (128 to 191) from separate
/// queues, so a test can run the peer's DTLS stack and read Parley's protected media apart. A loss plan drops DTLS
/// datagrams by their position in each direction, counted from 0; media is never dropped.
final class MatrixLink implements AutoCloseable {
    /// The DTLS datagrams each direction drops, by position.
    ///
    /// @param toPeer   the positions of the datagrams Parley sends that are lost
    /// @param toParley the positions of the datagrams the peer sends that are lost
    record Loss(Set<Integer> toPeer, Set<Integer> toParley) {
        /// No loss.
        static final Loss NONE = new Loss(Set.of(), Set.of());
    }

    private static final byte[] STOP = new byte[0];

    private final Loss loss;
    private final BlockingQueue<byte[]> peerDtls = new LinkedBlockingQueue<>();
    private final BlockingQueue<byte[]> peerMedia = new LinkedBlockingQueue<>();
    private final BlockingQueue<byte[]> toParley = new LinkedBlockingQueue<>();
    private final AtomicInteger sentByParley = new AtomicInteger();
    private final AtomicInteger sentByPeer = new AtomicInteger();
    private final Thread deliverer;
    private volatile PacketReceiver parleyReceiver;
    private volatile boolean closed;

    /// The side Parley's DTLS transport runs over.
    final DatagramTransport parley = new DatagramTransport() {
        @Override
        public void send(ByteBuffer datagram) throws IOException {
            if (closed) {
                throw new ClosedChannelException();
            }
            var bytes = MatrixPackets.bytes(datagram);
            if (isDtls(bytes)) {
                if (!loss.toPeer().contains(sentByParley.getAndIncrement())) {
                    peerDtls.add(bytes);
                }
            } else {
                peerMedia.add(bytes);
            }
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            parleyReceiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    };

    MatrixLink(Loss loss) {
        this.loss = loss;
        this.deliverer = Thread.ofVirtual().name("matrix-link").start(this::deliver);
    }

    /// {@return whether a datagram is a DTLS record, by its first octet (RFC 7983 section 7)}
    static boolean isDtls(byte[] datagram) {
        return datagram.length > 0 && (datagram[0] & 0xFF) >= 20 && (datagram[0] & 0xFF) <= 63;
    }

    /// Delivers what the peer sent to Parley's receiver, one datagram at a time.
    private void deliver() {
        try {
            while (true) {
                var datagram = toParley.take();
                if (datagram == STOP) {
                    return;
                }
                var receiver = parleyReceiver;
                if (receiver != null) {
                    receiver.receive(ByteBuffer.wrap(datagram), System.nanoTime());
                }
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    /// Sends a datagram from the peer to Parley; a DTLS one may be lost by the plan.
    void peerSend(byte[] datagram) {
        if (closed) {
            return;
        }
        if (isDtls(datagram) && loss.toParley().contains(sentByPeer.getAndIncrement())) {
            return;
        }
        toParley.add(datagram.clone());
    }

    /// {@return the next DTLS datagram Parley sent, or `null` after `millis` milliseconds}
    byte[] peerReceiveDtls(int millis) throws InterruptedException {
        return peerDtls.poll(millis, TimeUnit.MILLISECONDS);
    }

    /// {@return the next media datagram Parley sent, or `null` after `millis` milliseconds}
    byte[] peerReceiveMedia(int millis) throws InterruptedException {
        return peerMedia.poll(millis, TimeUnit.MILLISECONDS);
    }

    @Override
    public void close() {
        closed = true;
        toParley.add(STOP);
        try {
            deliverer.join();
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }
}
