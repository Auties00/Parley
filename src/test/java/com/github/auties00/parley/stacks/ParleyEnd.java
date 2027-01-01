package com.github.auties00.parley.stacks;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.JsepType;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.TransportStats;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;

/// The Parley side of a stacks test: a peer connection with every event it raised recorded, and every data channel it
/// created or the peer announced read on a thread of its own into the list of [Payload]s it received.
final class ParleyEnd implements AutoCloseable {
    /// How long a step waits for a state or an event.
    static final Duration TIMEOUT = Duration.ofSeconds(30);

    final PeerConnection pc;
    private final List<PeerConnectionEvent> events = new CopyOnWriteArrayList<>();
    private final Map<String, DataChannel> channels = new ConcurrentHashMap<>();
    private final Map<String, ChannelReader> readers = new ConcurrentHashMap<>();
    private final Object monitor = new Object();

    private ParleyEnd(PeerConnection pc) {
        this.pc = pc;
        pc.addListener(event -> {
            if (event instanceof PeerConnectionEvent.RemoteDataChannel(var channel)) {
                watch(channel);
            }
            events.add(event);
            signal();
        });
    }

    /// {@return a connection with `configuration`}
    static ParleyEnd create(Configuration configuration) {
        return new ParleyEnd(PeerConnection.create(configuration));
    }

    private void signal() {
        synchronized (monitor) {
            monitor.notifyAll();
        }
    }

    /// Records a channel and starts the thread that reads it.
    private void watch(DataChannel channel) {
        readers.put(channel.label(), ChannelReader.start(channel));
        channels.put(channel.label(), channel);
        signal();
    }

    /// {@return a data channel this side creates, read like an announced one}
    DataChannel createDataChannel(String label, DataChannelInit init) {
        var channel = pc.createDataChannel(label, init);
        watch(channel);
        return channel;
    }

    /// Creates and applies an offer, then waits for gathering to complete.
    ///
    /// @return the offer with every candidate
    String offer() throws InterruptedException {
        pc.setLocalDescription(pc.createOffer());
        return gathered();
    }

    /// Applies `offer` and an answer, then waits for gathering to complete.
    ///
    /// @return the answer with every candidate
    String answer(String offer) throws InterruptedException {
        pc.setRemoteDescription(new JsepDescription(JsepType.OFFER, offer));
        pc.setLocalDescription(pc.createAnswer());
        return gathered();
    }

    /// Applies the peer's answer.
    void accept(String answer) {
        pc.setRemoteDescription(new JsepDescription(JsepType.ANSWER, answer));
    }

    /// {@return the local description once gathering completed}
    private String gathered() throws InterruptedException {
        if (!pc.awaitIceGatheringComplete(TIMEOUT) || pc.iceGatheringState() != IceGatheringState.COMPLETE) {
            throw new AssertionError("gathering did not complete in " + TIMEOUT + ": " + pc.iceGatheringState());
        }
        return pc.localDescription().orElseThrow().sdp();
    }

    /// {@return the first event of `type` matching `predicate`, waiting up to `timeout`}
    <E extends PeerConnectionEvent> E await(Class<E> type, Predicate<? super E> predicate, Duration timeout)
            throws InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        synchronized (monitor) {
            while (true) {
                for (var event : events) {
                    if (type.isInstance(event) && predicate.test(type.cast(event))) {
                        return type.cast(event);
                    }
                }
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    throw new AssertionError("no " + type.getSimpleName() + " event within " + timeout + "; events "
                            + events);
                }
                monitor.wait(Math.max(1, left / 1_000_000));
            }
        }
    }

    /// {@return whether an event of `type` matching `predicate` was raised so far}
    <E extends PeerConnectionEvent> boolean raised(Class<E> type, Predicate<? super E> predicate) {
        return events.stream().anyMatch(event -> type.isInstance(event) && predicate.test(type.cast(event)));
    }

    /// Waits until the connection is connected.
    void awaitConnected() throws InterruptedException {
        await(PeerConnectionEvent.ConnectionStateChanged.class,
                event -> event.state() == PeerConnectionState.CONNECTED, TIMEOUT);
    }

    /// {@return the channel created here or announced by the peer with `label`, once announced}
    DataChannel awaitChannel(String label) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        synchronized (monitor) {
            while (!channels.containsKey(label)) {
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    throw new AssertionError("Parley saw no channel " + label + " within " + TIMEOUT + "; channels "
                            + channels.keySet());
                }
                monitor.wait(Math.max(1, left / 1_000_000));
            }
            return channels.get(label);
        }
    }

    /// {@return the messages received on `label` once there are at least `count`, waiting up to `timeout`; the list
    /// may hold more}
    List<Payload> awaitMessages(String label, int count, Duration timeout) throws InterruptedException {
        awaitChannel(label);
        return readers.get(label).await(count, timeout);
    }

    /// {@return the messages received on `label` so far}
    List<Payload> messages(String label) {
        var reader = readers.get(label);
        return reader == null ? List.of() : reader.messages();
    }

    /// Sends a payload on `channel`, waiting up to the step timeout for room in the send buffer.
    static void send(DataChannel channel, Payload payload) throws IOException, InterruptedException {
        var message = payload.text()
                ? new DataChannelMessage.Text(new String(payload.data(), StandardCharsets.UTF_8))
                : new DataChannelMessage.Binary(ByteBuffer.wrap(payload.data()));
        if (!channel.send(message, TIMEOUT)) {
            throw new AssertionError("Parley found no room to send " + payload + " on " + channel.label() + " within "
                    + TIMEOUT);
        }
    }

    /// {@return the first transport's statistics}
    TransportStats transport() {
        return pc.getStats().all(TransportStats.class).getFirst();
    }

    /// {@return the local and remote candidates of the first transport's selected pair, or empty when it has none}
    Optional<List<IceCandidateStats>> selectedCandidates() {
        var stats = pc.getStats();
        var transport = stats.all(TransportStats.class).getFirst();
        return transport.selectedCandidatePairId()
                .flatMap(id -> stats.get(id, IceCandidatePairStats.class))
                .map(pair -> List.of(stats.get(pair.localCandidateId(), IceCandidateStats.class).orElseThrow(),
                        stats.get(pair.remoteCandidateId(), IceCandidateStats.class).orElseThrow()));
    }

    /// {@return the events raised so far, for a failure message}
    List<PeerConnectionEvent> events() {
        return new ArrayList<>(events);
    }

    @Override
    public void close() {
        pc.close();
    }
}
