package com.github.auties00.parley.net;

import com.github.auties00.parley.bytes.OwnedPacketReceiver;
import com.github.auties00.parley.diagnostics.ContextLogger;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/// Splits one [DatagramTransport] into routed sub-transports, one per class of a [PacketClassifier], so that
/// several protocols sharing one path each see only their own datagrams.
///
/// The demultiplexer installs itself as the receiver of the transport below, classifies every datagram by its first
/// byte and hands it to the receiver of its class's [route][#route(int)]. A route is a [DatagramTransport] of its own:
/// its `send` writes through to the transport below, its `maxDatagramSize` is that transport's, and its receiver gets
/// the datagrams of its class only, so an SRTP transport, a STUN client and a handler of an application's own protocol
/// can each run over the one path unaware of the others:
///
/// {@snippet lang = java :
/// int CONTROL = PacketClassifier.CUSTOM_BASE;
/// var classifier = PacketClassifier.builder(PacketClassifier.RFC7983).route(0x09, 0x09, CONTROL).build();
/// var demux = DatagramDemux.over(carrier, classifier);
/// DatagramTransport media = demux.route(PacketClassifier.RTP_RTCP); // the lower transport of an SRTP transport
/// demux.route(CONTROL).setReceiver((packet, arrivalNanos) -> control.handle(packet));
/// }
///
/// Every class the classifier maps a first byte to has its route, made when the demultiplexer is built, so routing a
/// datagram costs one table load and one array load and allocates nothing. A datagram whose class is
/// [PacketClassifier#UNMATCHED] goes to the [unmatched receiver][#setUnmatchedReceiver(PacketReceiver)], which drops it
/// and counts it in [#unmatchedPackets()] until one is set; a datagram whose route has no receiver yet, or is closed,
/// and every datagram once the demultiplexer is closed, is dropped and counted in [#droppedPackets()]. A route or a
/// demultiplexer closed while a datagram is being handed over may still deliver that one.
///
/// # Threading
///
/// The demultiplexer and its routes are safe for use by several threads at once. Each datagram is handed to its
/// route's receiver on the thread the transport below delivered it on, with nothing queued in between, so a receiver
/// must not block: it holds up every datagram of every route behind it. A receiver that throws a [RuntimeException]
/// loses that datagram only; the exception is logged.
public final class DatagramDemux implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(DatagramDemux.class);

    /// The receiver of unmatched datagrams until the application sets one: it drops them, counted.
    private static final PacketReceiver COUNT_AND_DROP = (_, _) -> {
    };

    private final DatagramTransport lower;
    private final PacketClassifier classifier;

    /// The classifier's table, read once per datagram.
    private final int[] table;

    /// The route of each class id, `null` for an id no first byte maps to.
    private final Route[] routes;

    /// The receiver of unmatched datagrams; [#COUNT_AND_DROP] until one is set.
    private volatile PacketReceiver unmatchedReceiver;

    private final AtomicLong unmatchedPackets;
    private final AtomicLong droppedPackets;
    private volatile boolean closed;

    private DatagramDemux(DatagramTransport lower, PacketClassifier classifier) {
        this.lower = lower;
        this.classifier = classifier;
        this.table = classifier.table;
        this.routes = new Route[classifier.maxClassId() + 1];
        for (var classId : table) {
            if (classId != PacketClassifier.UNMATCHED && routes[classId] == null) {
                routes[classId] = new Route(classId);
            }
        }
        this.unmatchedReceiver = COUNT_AND_DROP;
        this.unmatchedPackets = new AtomicLong();
        this.droppedPackets = new AtomicLong();
    }

    /// Creates a demultiplexer over `lower`, replacing the receiver `lower` had.
    ///
    /// @param lower      the transport to split, owned by the demultiplexer from now on
    /// @param classifier the classes to split it into
    /// @return the demultiplexer, whose routes have no receiver yet
    public static DatagramDemux over(DatagramTransport lower, PacketClassifier classifier) {
        Objects.requireNonNull(lower, "lower");
        Objects.requireNonNull(classifier, "classifier");
        var demux = new DatagramDemux(lower, classifier);
        lower.setReceiver(demux.new Dispatcher());
        return demux;
    }

    /// {@return the route of `classId`: the same transport on every call}
    ///
    /// @param classId a class the classifier maps some first byte to
    /// @throws IllegalArgumentException if no first byte maps to `classId`
    public DatagramTransport route(int classId) {
        if (classId < 0 || classId >= routes.length || routes[classId] == null) {
            throw new IllegalArgumentException("no first byte maps to class " + classId + " in " + classifier);
        }
        return routes[classId];
    }

    /// Sets the receiver of the datagrams whose class is [PacketClassifier#UNMATCHED], replacing the previous one.
    ///
    /// @param receiver the receiver, called on the transport's receiving thread; it must not block
    public void setUnmatchedReceiver(PacketReceiver receiver) {
        this.unmatchedReceiver = Objects.requireNonNull(receiver, "receiver");
    }

    /// {@return the classifier the demultiplexer routes by}
    public PacketClassifier classifier() {
        return classifier;
    }

    /// {@return the datagrams dropped because their class was [PacketClassifier#UNMATCHED] and no unmatched receiver
    /// was set}
    public long unmatchedPackets() {
        return unmatchedPackets.get();
    }

    /// {@return the datagrams dropped because their route had no receiver or was closed, or the demultiplexer was
    /// closed}
    public long droppedPackets() {
        return droppedPackets.get();
    }

    /// Closes the demultiplexer, every route and the transport below. Idempotent.
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        for (var route : routes) {
            if (route != null) {
                route.close();
            }
        }
        lower.close();
    }

    /// Classifies each datagram the transport below delivers and hands it to its route, passing on the ownership of a
    /// buffer the transport hands over to a route receiver that can take it.
    private final class Dispatcher implements OwnedPacketReceiver {
        @Override
        public void receive(ByteBuffer packet, long arrivalNanos) {
            dispatch(packet, arrivalNanos, false);
        }

        @Override
        public void receiveOwned(ByteBuffer packet, long arrivalNanos) {
            dispatch(packet, arrivalNanos, true);
        }

        private void dispatch(ByteBuffer packet, long arrivalNanos, boolean owned) {
            var position = packet.position();
            var classId = position < packet.limit() ? table[packet.get(position) & 0xFF] : PacketClassifier.UNMATCHED;
            PacketReceiver receiver;
            if (classId == PacketClassifier.UNMATCHED) {
                receiver = unmatchedReceiver;
                if (receiver == COUNT_AND_DROP) {
                    unmatchedPackets.incrementAndGet();
                    return;
                }
                if (closed) {
                    droppedPackets.incrementAndGet();
                    return;
                }
            } else {
                var route = routes[classId];
                receiver = route.receiver;
                if (receiver == null || closed || route.routeClosed) {
                    droppedPackets.incrementAndGet();
                    return;
                }
            }
            try {
                if (owned && receiver instanceof OwnedPacketReceiver taker) {
                    taker.receiveOwned(packet, arrivalNanos);
                } else {
                    receiver.receive(packet, arrivalNanos);
                }
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(System.Logger.Level.WARNING)) {
                    LOGGER.log(System.Logger.Level.WARNING, "a receiver of class " + classId + " failed", exception);
                }
            }
        }
    }

    /// The sub-transport of one class: sends through the transport below, receives the datagrams of its class.
    private final class Route implements DatagramTransport {
        private final int classId;

        /// The receiver of the class's datagrams, `null` before one is set and once the route is closed.
        private volatile PacketReceiver receiver;

        private volatile boolean routeClosed;

        private Route(int classId) {
            this.classId = classId;
        }

        /// {@inheritDoc}
        ///
        /// @throws ClosedChannelException if the route or the demultiplexer is closed
        @Override
        public void send(ByteBuffer datagram) throws IOException {
            if (routeClosed) {
                throw new ClosedChannelException();
            }
            lower.send(datagram);
        }

        /// {@inheritDoc} A closed route keeps no receiver and drops every datagram of its class.
        @Override
        public void setReceiver(PacketReceiver receiver) {
            Objects.requireNonNull(receiver, "receiver");
            this.receiver = receiver;
            // A close that ran meanwhile cleared the receiver before or after this write: checked after it, so the
            // receiver ends up cleared either way
            if (routeClosed) {
                this.receiver = null;
            }
        }

        @Override
        public int maxDatagramSize() {
            return lower.maxDatagramSize();
        }

        /// Stops delivering the class's datagrams and refuses sends; the transport below and the other routes stay
        /// open. Idempotent.
        @Override
        public void close() {
            routeClosed = true;
            receiver = null;
        }

        @Override
        public String toString() {
            return "DatagramDemux.Route[class=" + classId + "]";
        }
    }
}
