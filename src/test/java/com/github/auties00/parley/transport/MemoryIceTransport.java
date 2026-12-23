package com.github.auties00.parley.transport;

import com.github.auties00.parley.ice.CustomIceTransport;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidatePair;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceEvent;
import com.github.auties00.parley.ice.IceException;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.ice.IceTransportStatistics;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/// A [CustomIceTransport] whose connectivity the test drives: two linked instances carry datagrams to each other in
/// memory once both are [connected][#connect()], each delivering on a thread of its own, one datagram at a time, as
/// a socket reader would, and reporting its events on another.
final class MemoryIceTransport implements CustomIceTransport {
    private final ExecutorService deliveries = Executors.newSingleThreadExecutor(Thread.ofVirtual().factory());
    private final ExecutorService eventThread = Executors.newSingleThreadExecutor(Thread.ofVirtual().factory());
    private final List<Consumer<? super IceEvent>> listeners = new CopyOnWriteArrayList<>();
    private final AtomicLong packetsSent = new AtomicLong();
    private final AtomicLong bytesSent = new AtomicLong();
    private final AtomicLong packetsReceived = new AtomicLong();
    private final AtomicLong bytesReceived = new AtomicLong();
    private final IceCandidatePair pair;
    private final Object stateLock = new Object();
    private volatile MemoryIceTransport peer;
    private volatile PacketReceiver receiver;
    private volatile IceTransportState state = IceTransportState.NEW;

    private MemoryIceTransport(int localPort, int remotePort) {
        this.pair = new IceCandidatePair(host(localPort), host(remotePort));
    }

    /// {@return two transports linked to each other}
    static MemoryIceTransport[] linked() {
        var first = new MemoryIceTransport(4000, 5000);
        var second = new MemoryIceTransport(5000, 4000);
        first.peer = second;
        second.peer = first;
        return new MemoryIceTransport[]{first, second};
    }

    /// {@return an unlinked transport, whose datagrams go nowhere}
    static MemoryIceTransport alone() {
        return new MemoryIceTransport(4000, 5000);
    }

    private static IceCandidate host(int port) {
        return new IceCandidate("m" + port, 1, IceProtocol.UDP, IceCandidate.computePriority(126, 65535, 1),
                "192.0.2.1", port, IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty());
    }

    /// Selects the pair: the transport carries datagrams from now on.
    void connect() {
        if (changeState(IceTransportState.CONNECTED)) {
            emit(new IceEvent.SelectedPairChanged(pair));
        }
    }

    /// Fails the transport: it carries no more datagrams.
    void fail() {
        changeState(IceTransportState.FAILED);
    }

    /// {@return whether the transport is closed}
    boolean isClosed() {
        return state == IceTransportState.CLOSED;
    }

    private boolean changeState(IceTransportState next) {
        synchronized (stateLock) {
            if (state == IceTransportState.CLOSED || state == next) {
                return false;
            }
            state = next;
            emit(new IceEvent.StateChanged(next));
            return true;
        }
    }

    private void emit(IceEvent event) {
        try {
            eventThread.execute(() -> {
                for (var listener : listeners) {
                    listener.accept(event);
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException closed) {
            // the transport closed meanwhile
        }
    }

    private boolean carrying() {
        var current = state;
        return current == IceTransportState.CONNECTED || current == IceTransportState.COMPLETED;
    }

    @Override
    public void send(ByteBuffer datagram) throws IOException {
        if (!carrying()) {
            throw new IceException("no pair is selected");
        }
        var copy = new byte[datagram.remaining()];
        datagram.get(copy);
        packetsSent.incrementAndGet();
        bytesSent.addAndGet(copy.length);
        var target = peer;
        if (target != null) {
            target.deliver(copy);
        }
    }

    private void deliver(byte[] datagram) {
        if (!carrying()) {
            return;
        }
        try {
            deliveries.execute(() -> {
                var current = receiver;
                if (current != null && carrying()) {
                    packetsReceived.incrementAndGet();
                    bytesReceived.addAndGet(datagram.length);
                    current.receive(ByteBuffer.wrap(datagram), System.nanoTime());
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException closed) {
            // the transport closed meanwhile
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
    public IceTransportState state() {
        return state;
    }

    @Override
    public Optional<IceCandidatePair> selectedPair() {
        return carrying() ? Optional.of(pair) : Optional.empty();
    }

    @Override
    public IceTransportStatistics statistics() {
        return new IceTransportStatistics(IceRole.CONTROLLING, state, IceGatheringState.COMPLETE, selectedPair(),
                carrying() ? 1 : 0, packetsSent.get(), packetsReceived.get(), bytesSent.get(), bytesReceived.get(),
                List.of(pair.local()), List.of(pair.remote()), List.of(), 0);
    }

    @Override
    public void addEventListener(Consumer<? super IceEvent> listener) {
        synchronized (stateLock) {
            if (state == IceTransportState.CLOSED) {
                throw new IllegalStateException("the transport is closed");
            }
            listeners.add(listener);
        }
    }

    @Override
    public void removeEventListener(Consumer<? super IceEvent> listener) {
        listeners.remove(listener);
    }

    @Override
    public void close() {
        changeState(IceTransportState.CLOSED);
        deliveries.shutdown();
        eventThread.shutdown();
    }
}
