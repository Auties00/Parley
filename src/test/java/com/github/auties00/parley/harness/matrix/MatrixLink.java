package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/// An in-memory path between Parley and an in-process peer, delivered on a thread of its own in each direction as a
/// network would, never on the sender's thread.
///
/// The peer side reads DTLS records (first octet 20 to 63, RFC 7983 section 7) and SRTP (128 to 191) from separate
/// queues, so a test can run the peer's DTLS stack and read Parley's protected media apart. Each direction carries
/// DTLS through a [DtlsPath]: by position, dropping the datagrams a [Loss] names counted from 0, or by content, as
/// [DtlsFlights.Losing] loses a flight, or duplicating every datagram. Media is never dropped; a link may deliver
/// every media datagram the peer sends to Parley twice. The link counts the DTLS datagrams Parley sends and the
/// records among them that repeat one it sent before ([DtlsFlights.Repeats]), and traces every DTLS datagram with
/// its records and fate, which a failing case prints.
final class MatrixLink implements AutoCloseable {
    /// What one direction of the link does to a DTLS datagram.
    @FunctionalInterface
    interface DtlsPath {
        /// {@return the datagrams delivered for `datagram`: none when it is lost, two when it is duplicated}
        List<byte[]> carry(byte[] datagram);

        /// {@return a path that delivers every datagram once}
        static DtlsPath clean() {
            return datagram -> List.of(datagram);
        }

        /// {@return a path that delivers every datagram twice, as a network may (RFC 6347 section 4.1.2.6)}
        static DtlsPath duplicating() {
            return datagram -> List.of(datagram, datagram.clone());
        }

        /// {@return a path that drops the datagrams at `positions`, counted from 0}
        static DtlsPath losing(Set<Integer> positions) {
            var counter = new AtomicInteger();
            return datagram -> positions.contains(counter.getAndIncrement()) ? List.of() : List.of(datagram);
        }
    }

    /// The DTLS datagrams each direction drops, by position.
    ///
    /// @param toPeer   the positions of the datagrams Parley sends that are lost
    /// @param toParley the positions of the datagrams the peer sends that are lost
    record Loss(Set<Integer> toPeer, Set<Integer> toParley) {
        /// No loss.
        static final Loss NONE = new Loss(Set.of(), Set.of());
    }

    private static final byte[] STOP = new byte[0];

    private final DtlsPath toPeerPath;
    private final DtlsPath toParleyPath;
    private final boolean duplicateMedia;
    private final DtlsFlights.Repeats parleyRepeats = new DtlsFlights.Repeats();
    private final long start = System.nanoTime();

    /// One line per DTLS datagram sent either way: when, by whom, its records and what the path delivered.
    private final List<String> trace = new java.util.concurrent.CopyOnWriteArrayList<>();

    /// The handshake types Parley sent, before its path.
    private final Set<Integer> parleyTypes = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /// The handshake types the peer sent, before its path.
    private final Set<Integer> peerTypes = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /// The epoch-0 handshake messages Parley sent, before its path.
    private final DtlsFlights.Messages parleyMessages = new DtlsFlights.Messages();

    /// The epoch-0 handshake messages the peer sent, before its path.
    private final DtlsFlights.Messages peerMessages = new DtlsFlights.Messages();

    /// Every DTLS datagram Parley sent, in order, before its path.
    private final List<byte[]> parleySent = new java.util.concurrent.CopyOnWriteArrayList<>();
    private final BlockingQueue<byte[]> peerDtls = new LinkedBlockingQueue<>();
    private final BlockingQueue<byte[]> peerMedia = new LinkedBlockingQueue<>();
    private final BlockingQueue<byte[]> toParley = new LinkedBlockingQueue<>();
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
                synchronized (parleyRepeats) {
                    parleyRepeats.observe(bytes);
                    parleySent.add(bytes.clone());
                    var carried = toPeerPath.carry(bytes);
                    note("parley", bytes, carried, parleyTypes, parleyMessages);
                    peerDtls.addAll(carried);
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

    /// Creates a link that loses DTLS datagrams by position.
    MatrixLink(Loss loss) {
        this(DtlsPath.losing(loss.toPeer()), DtlsPath.losing(loss.toParley()), false);
    }

    /// Creates a link.
    ///
    /// @param toPeer         the path of the DTLS datagrams Parley sends
    /// @param toParley       the path of the DTLS datagrams the peer sends
    /// @param duplicateMedia whether every media datagram the peer sends reaches Parley twice
    MatrixLink(DtlsPath toPeer, DtlsPath toParley, boolean duplicateMedia) {
        this.toPeerPath = toPeer;
        this.toParleyPath = toParley;
        this.duplicateMedia = duplicateMedia;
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

    /// Sends a datagram from the peer to Parley through its path.
    void peerSend(byte[] datagram) {
        if (closed) {
            return;
        }
        if (isDtls(datagram)) {
            synchronized (toParleyPath) {
                var carried = toParleyPath.carry(datagram.clone());
                note("peer", datagram, carried, peerTypes, peerMessages);
                toParley.addAll(carried);
            }
        } else {
            toParley.add(datagram.clone());
            if (duplicateMedia) {
                toParley.add(datagram.clone());
            }
        }
    }

    /// Notes a DTLS datagram in the trace and its handshake types in `types`.
    private void note(String sender, byte[] sent, List<byte[]> carried, Set<Integer> types,
                      DtlsFlights.Messages messages) {
        messages.observe(sent);
        DtlsFlights.records(sent).ifPresent(records -> records.forEach(record -> record.fragments()
                .forEach(fragment -> types.add(fragment.type()))));
        String fate;
        if (carried.isEmpty()) {
            fate = "lost";
        } else if (carried.size() > 1) {
            fate = "delivered " + carried.size() + " times";
        } else if (carried.getFirst().length != sent.length) {
            fate = "delivered as " + DtlsFlights.describe(carried.getFirst());
        } else {
            fate = "delivered";
        }
        trace.add(String.format("%6d ms %-6s %s: %s", (System.nanoTime() - start) / 1_000_000, sender,
                DtlsFlights.describe(sent), fate));
    }

    /// {@return the trace of the DTLS datagrams sent either way, one per line}
    String trace() {
        return String.join("\n", trace);
    }

    /// {@return the handshake types of the messages Parley sent}
    Set<Integer> parleyHandshakeTypes() {
        return Set.copyOf(parleyTypes);
    }

    /// {@return the handshake types of the messages the peer sent}
    Set<Integer> peerHandshakeTypes() {
        return Set.copyOf(peerTypes);
    }

    /// {@return the epoch-0 handshake messages Parley sent}
    DtlsFlights.Messages parleyMessages() {
        return parleyMessages;
    }

    /// {@return the epoch-0 handshake messages the peer sent}
    DtlsFlights.Messages peerMessages() {
        return peerMessages;
    }

    /// {@return every DTLS datagram Parley sent so far, in order, as it sent them}
    List<byte[]> parleySent() {
        return List.copyOf(parleySent);
    }

    /// {@return the DTLS datagrams Parley sent so far}
    int parleyDtlsDatagrams() {
        synchronized (parleyRepeats) {
            return parleyRepeats.datagrams();
        }
    }

    /// {@return the handshake and `ChangeCipherSpec` records Parley sent again so far}
    int parleyRepeatedRecords() {
        synchronized (parleyRepeats) {
            return parleyRepeats.repeated();
        }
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
