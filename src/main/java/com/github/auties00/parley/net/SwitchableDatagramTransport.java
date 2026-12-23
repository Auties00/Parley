package com.github.auties00.parley.net;

import com.github.auties00.parley.diagnostics.ContextLogger;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/// A [DatagramTransport] whose lower path can be replaced while the layers above it run: DTLS, SRTP, a
/// [DatagramDemux] or an RTP session built over it keep their state and never see the change.
///
/// [#switchTo(DatagramTransport)] makes another path the one datagrams are sent on, in one step: a send that starts
/// after it returns goes out on the new path, and each sending thread's datagrams reach the paths in the order it
/// sent them. The previous path is not closed: it stays [draining][#draining()], so a send that read it just before
/// the switch completes on it and a datagram already on the way over it is still delivered, until
/// [#retire(DatagramTransport)] closes it; a send that read it and reaches it only after it closed fails as a send on
/// that closed path fails. [PathMigration] does this make-before-break sequence with a grace period.
///
/// [#maxDatagramSize()] is the current path's, so a layer that reads it per datagram, as DTLS does, follows a switch
/// to a path of another size. A layer that reads it once, as SCTP does when its association starts, keeps the size of
/// the path it started on: such a stack moves only onto paths that carry datagrams at least that large.
///
/// {@snippet lang = java :
/// var path = SwitchableDatagramTransport.over(firstPath);
/// var srtp = SrtpTransport.keyed(path, keying, SrtpOptions.DEFAULT);
/// // ... later, a better path is up
/// var previous = path.switchTo(secondPath);
/// // ... once datagrams in flight on it have arrived
/// path.retire(previous);
/// }
///
/// # Receiving
///
/// Datagrams from the current path and from every draining one go to the one receiver, one at a time: the
/// transport serializes the deliveries of its paths, so the layer above sees a single stream of calls, as from one
/// reader thread, even while two paths deliver at once. A datagram is handed on as its path delivered it, on that
/// path's thread, with its arrival time. The receiver must not block.
///
/// # Ownership
///
/// The transport owns every path it was given: [#close()] closes the current one and the draining ones,
/// [#retire(DatagramTransport)] closes one draining path. A path passed to [#switchTo(DatagramTransport)] has its
/// receiver replaced at once. A retired path belongs to its closer from the moment it stops delivering until its
/// close returns, and the transport refuses to switch back to it in that time, so a path is never adopted again just
/// before its close takes it away.
///
/// # Threading
///
/// Safe for use by several threads at once. [#send(ByteBuffer)] reads the current path once, a volatile read, and
/// takes no lock; switching and retiring take a lock no send waits for.
public final class SwitchableDatagramTransport implements DatagramTransport {
    /// The logger of the transport.
    private static final System.Logger LOGGER = ContextLogger.of(SwitchableDatagramTransport.class);

    /// A receiver that drops everything.
    private static final PacketReceiver DISCARD = (packet, arrivalNanos) -> {
    };

    /// The path sends go to; `null` once closed.
    private volatile DatagramTransport current;

    /// The receiver every path delivers to.
    private volatile PacketReceiver receiver = DISCARD;

    /// Serializes the deliveries of every path and orders them against [#close()].
    private final Object deliveryLock = new Object();

    /// Guards [#draining] and the switching of [#current].
    private final Object switchLock = new Object();

    /// The lane of the current path; guarded by [#switchLock].
    private Lane currentLane;

    /// The lanes of the previous paths not yet retired, oldest first; guarded by [#switchLock].
    private final List<Lane> draining = new ArrayList<>();

    /// The switches made so far; guarded by [#switchLock].
    private long switches;

    /// The paths detached and not yet closed, which [#switchTo(DatagramTransport)] refuses; guarded by
    /// [#switchLock].
    private final Set<DatagramTransport> closing = Collections.newSetFromMap(new IdentityHashMap<>());

    /// Whether [#close()] ran; written under [#deliveryLock].
    private volatile boolean closed;

    /// Creates a transport over `initial`.
    private SwitchableDatagramTransport(DatagramTransport initial) {
        this.current = initial;
        this.currentLane = new Lane(initial);
        initial.setReceiver(currentLane);
    }

    /// {@return a transport over `initial`, which becomes its current path and hands it its datagrams}
    ///
    /// @param initial the first path; its receiver is replaced at once
    public static SwitchableDatagramTransport over(DatagramTransport initial) {
        return new SwitchableDatagramTransport(Objects.requireNonNull(initial, "initial cannot be null"));
    }

    /// {@inheritDoc}
    ///
    /// The datagram goes out on the current path; a send racing a [switch][#switchTo(DatagramTransport)] goes out
    /// on the path before or after it, whole, never on neither.
    ///
    /// @throws ClosedChannelException if the transport is closed
    @Override
    public void send(ByteBuffer datagram) throws IOException {
        var path = current;
        if (path == null) {
            throw new ClosedChannelException();
        }
        path.send(datagram);
    }

    @Override
    public void setReceiver(PacketReceiver receiver) {
        this.receiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    /// {@inheritDoc}
    ///
    /// It is the current path's, which a switch may change.
    @Override
    public int maxDatagramSize() {
        var path = current;
        return path == null ? 0 : path.maxDatagramSize();
    }

    /// {@return the path datagrams are sent on}
    ///
    /// @throws IllegalStateException if the transport is closed
    public DatagramTransport current() {
        var path = current;
        if (path == null) {
            throw new IllegalStateException("the transport is closed");
        }
        return path;
    }

    /// {@return the previous paths that still deliver, oldest first}
    public List<DatagramTransport> draining() {
        synchronized (switchLock) {
            var paths = new ArrayList<DatagramTransport>(draining.size());
            for (var lane : draining) {
                paths.add(lane.path);
            }
            return List.copyOf(paths);
        }
    }

    /// {@return the switches made so far}
    public long switches() {
        synchronized (switchLock) {
            return switches;
        }
    }

    /// Makes `next` the path datagrams are sent on and keeps the previous one delivering, draining, until it is
    /// [retired][#retire(DatagramTransport)].
    ///
    /// Switching to a draining path brings it back: it leaves the draining paths and the current one joins them, as
    /// a failover back to the previous path needs. Switching to the current path does nothing.
    ///
    /// @param next the new path; its receiver is replaced at once
    /// @return the previous path, now draining, or `next` itself when it was the current path already
    /// @throws IllegalStateException if the transport is closed, or `next` is a path it retired whose close has not
    ///                               returned yet, such as the old path of a [PathMigration] that completed; `next`
    ///                               is left as it was
    public DatagramTransport switchTo(DatagramTransport next) {
        Objects.requireNonNull(next, "next cannot be null");
        synchronized (switchLock) {
            var previous = current;
            if (closed || previous == null) {
                throw new IllegalStateException("the transport is closed");
            }
            if (closing.contains(next)) {
                throw new IllegalStateException("next was retired and is closing");
            }
            if (previous == next) {
                return previous;
            }
            var lane = removeDraining(next);
            if (lane == null) {
                lane = new Lane(next);
                next.setReceiver(lane);
            }
            makeCurrent(lane);
            return previous;
        }
    }

    /// Switches back to the draining path `target` only while `expected` is the current path, in one step, so no
    /// switch of another thread falls between the check and the switch.
    ///
    /// @param expected the path that must be current
    /// @param target   a draining path
    /// @return whether it switched: `false` when `expected` is not current or `target` is not draining
    /// @throws IllegalStateException if the transport is closed
    boolean switchBack(DatagramTransport expected, DatagramTransport target) {
        synchronized (switchLock) {
            if (closed || current == null) {
                throw new IllegalStateException("the transport is closed");
            }
            if (current != expected) {
                return false;
            }
            var lane = removeDraining(target);
            if (lane == null) {
                return false;
            }
            makeCurrent(lane);
            return true;
        }
    }

    /// Makes `lane` the current one and the current lane a draining one; the caller holds [#switchLock].
    private void makeCurrent(Lane lane) {
        draining.add(currentLane);
        currentLane = lane;
        current = lane.path;
        switches++;
    }

    /// Closes a draining path: it delivers nothing more once this method returns, unless a delivery of it is under
    /// way on another thread, which ends first.
    ///
    /// A send that read the path before it stopped being current and reaches it only now fails, with the path's own
    /// error for a send on a closed path.
    ///
    /// @param path a path [#draining()] lists
    /// @return whether `path` was draining; `false` for the current path or one that is not the transport's
    public boolean retire(DatagramTransport path) {
        if (!detach(path)) {
            return false;
        }
        closeDetached(path);
        return true;
    }

    /// Stops a draining path from delivering, as [#retire(DatagramTransport)] does, without closing it: the caller
    /// closes it through [#closeDetached(DatagramTransport)], on a thread where its close may block. Until then a
    /// switch to it is refused.
    ///
    /// The path's receiver is replaced in the same step that takes it off the draining paths, so a switch of another
    /// thread that follows it never has its receiver replaced.
    ///
    /// @param path a draining path
    /// @return whether `path` was draining
    boolean detach(DatagramTransport path) {
        Objects.requireNonNull(path, "path cannot be null");
        Lane lane;
        synchronized (switchLock) {
            lane = removeDraining(path);
            if (lane == null) {
                return false;
            }
            closing.add(path);
            path.setReceiver(DISCARD);
        }
        synchronized (deliveryLock) {
            lane.retired = true;
        }
        return true;
    }

    /// Closes a path [#detach(DatagramTransport)] detached, logging a failure, after which a switch to it is no
    /// longer refused.
    ///
    /// @param path the detached path
    void closeDetached(DatagramTransport path) {
        try {
            closeQuietly(path);
        } finally {
            synchronized (switchLock) {
                closing.remove(path);
            }
        }
    }

    /// Removes and returns the draining lane of `path`, or `null`; the caller holds [#switchLock].
    private Lane removeDraining(DatagramTransport path) {
        for (var iterator = draining.iterator(); iterator.hasNext(); ) {
            var lane = iterator.next();
            if (lane.path == path) {
                iterator.remove();
                return lane;
            }
        }
        return null;
    }

    /// Closes the current path and every draining one; no receiver call starts after this method returns. Calling it
    /// again has no effect.
    @Override
    public void close() {
        synchronized (deliveryLock) {
            if (closed) {
                return;
            }
            closed = true;
        }
        DatagramTransport last;
        List<Lane> previous;
        synchronized (switchLock) {
            last = current;
            current = null;
            currentLane = null;
            previous = List.copyOf(draining);
            draining.clear();
        }
        if (last != null) {
            closeQuietly(last);
        }
        for (var lane : previous) {
            closeQuietly(lane.path);
        }
    }

    /// Hands one datagram of `lane`'s path to the receiver, one delivery at a time, passing ownership of its buffer on
    /// when the path handed it over and the receiver takes it.
    private void deliver(Lane lane, ByteBuffer packet, long arrivalNanos, boolean owned) {
        synchronized (deliveryLock) {
            if (closed || lane.retired) {
                return;
            }
            try {
                var target = receiver;
                if (owned && target instanceof OwnedPacketReceiver taking) {
                    taking.receiveOwned(packet, arrivalNanos);
                } else {
                    target.receive(packet, arrivalNanos);
                }
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "a receiver of a switchable path failed", exception);
                }
            }
        }
    }

    /// Closes a path, logging a failure.
    ///
    /// @param path the path
    static void closeQuietly(DatagramTransport path) {
        try {
            path.close();
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "closing a switched path failed", exception);
            }
        }
    }

    @Override
    public String toString() {
        return "SwitchableDatagramTransport[current=" + current + "]";
    }

    /// The receiver one path delivers to, which stops delivering once its path is retired.
    private final class Lane implements OwnedPacketReceiver {
        /// The path.
        private final DatagramTransport path;

        /// Whether the path was retired; guarded by [#deliveryLock].
        private boolean retired;

        /// Creates the lane of `path`.
        private Lane(DatagramTransport path) {
            this.path = path;
        }

        @Override
        public void receive(ByteBuffer packet, long arrivalNanos) {
            deliver(this, packet, arrivalNanos, false);
        }

        @Override
        public void receiveOwned(ByteBuffer packet, long arrivalNanos) {
            deliver(this, packet, arrivalNanos, true);
        }
    }
}
