package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/// Two connected [DatagramTransport]s whose datagrams cross a trace's links: what [#a()] sends travels the forward
/// link to [#b()]'s receiver, what [#b()] sends the backward link to [#a()]'s, each as the scenario's impairment and
/// delivery say. It stands in for the application data of a DTLS association (SCTP over it), or for the selected
/// pair of an ICE agent (DTLS over it).
///
/// The receiver of an end is called on the thread its link delivers on, with a buffer of its own. An exception the
/// receiver throws is caught, as the [PacketReceiver] contract says a transport does, recorded in the log and kept
/// in [#receiverFailures()], which fails the trace: a receive path must handle what the network carries without
/// throwing.
public final class TraceDatagramPair implements AutoCloseable {
    private final End a;
    private final End b;
    private final TraceLog log;
    private final java.util.function.LongSupplier clock;
    private final List<Throwable> receiverFailures = new CopyOnWriteArrayList<>();

    /// Creates a pair over two links.
    ///
    /// @param forward  the link from `a` to `b`
    /// @param backward the link from `b` to `a`
    /// @param maxDatagramSize the size [DatagramTransport#maxDatagramSize()] reports
    /// @param log      the trace's log
    /// @param clock    the trace's virtual clock, which stamps each arrival
    TraceDatagramPair(TraceLink forward, TraceLink backward, int maxDatagramSize, TraceLog log,
                      java.util.function.LongSupplier clock) {
        this.log = log;
        this.clock = clock;
        this.a = new End("a", forward, maxDatagramSize);
        this.b = new End("b", backward, maxDatagramSize);
        a.peer = b;
        b.peer = a;
    }

    /// {@return the end on side A}
    public DatagramTransport a() {
        return a;
    }

    /// {@return the end on side B}
    public DatagramTransport b() {
        return b;
    }

    /// {@return the end of a side}
    ///
    /// @param side the side
    public DatagramTransport end(Side side) {
        return side == Side.A ? a : b;
    }

    /// Makes an end tap what it sends: `tap` receives a copy of each datagram before its link decides its fate,
    /// such as a [com.github.auties00.parley.harness.wire.Capture] that writes it to a pcap.
    ///
    /// @param side the sending side
    /// @param tap  the tap, or `null` for none
    public void tap(Side side, Consumer<byte[]> tap) {
        (side == Side.A ? a : b).tap = tap;
    }

    /// {@return the exceptions the receivers threw, in order}
    public List<Throwable> receiverFailures() {
        return List.copyOf(receiverFailures);
    }

    /// Closes both ends.
    @Override
    public void close() {
        a.close();
        b.close();
    }

    /// One end.
    private final class End implements DatagramTransport {
        private final String name;
        private final TraceLink link;
        private final int maxDatagramSize;
        private volatile End peer;
        private volatile PacketReceiver receiver = (_, _) -> {
        };
        private volatile Consumer<byte[]> tap;
        private volatile boolean closed;

        End(String name, TraceLink link, int maxDatagramSize) {
            this.name = name;
            this.link = link;
            this.maxDatagramSize = maxDatagramSize;
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            if (closed) {
                throw new ClosedChannelException();
            }
            var bytes = new byte[datagram.remaining()];
            datagram.get(bytes);
            var tapped = tap;
            if (tapped != null) {
                tapped.accept(bytes.clone());
            }
            link.transmit(bytes, copy -> {
                var target = peer;
                if (target == null || target.closed) {
                    return;
                }
                try {
                    target.receiver.receive(ByteBuffer.wrap(copy), clock.getAsLong());
                } catch (RuntimeException | Error failure) {
                    receiverFailures.add(failure);
                    log.record("throw", target.name + " receiver: " + failure);
                }
            });
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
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
}
