package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.JsepType;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.RemoteTrack;
import com.github.auties00.parley.peer.RtpSender;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.TransportStats;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;

/// The Parley side of an interop test: a peer connection on the system's network stack (browsers ignore loopback
/// interfaces) with every event it raised and every data channel it saw recorded, and the non-trickle offer/answer
/// steps the tests use.
final class ParleyPeer implements AutoCloseable {
    /// How long a step waits for a state or an event.
    static final Duration TIMEOUT = Duration.ofSeconds(20);

    final PeerConnection pc;
    private final List<PeerConnectionEvent> events = new CopyOnWriteArrayList<>();
    private final List<DataChannel> channels = new CopyOnWriteArrayList<>();
    private final Object monitor = new Object();

    private ParleyPeer(PeerConnection pc) {
        this.pc = pc;
        pc.addListener(event -> {
            events.add(event);
            if (event instanceof PeerConnectionEvent.RemoteDataChannel(var channel)) {
                channels.add(channel);
            }
            synchronized (monitor) {
                monitor.notifyAll();
            }
        });
    }

    /// {@return a connection with `configuration`}
    static ParleyPeer create(Configuration configuration) {
        return new ParleyPeer(PeerConnection.create(configuration));
    }

    /// {@return a data channel this side creates, recorded for the diagnostics}
    DataChannel createDataChannel(String label, DataChannelInit init) {
        var channel = pc.createDataChannel(label, init);
        channels.add(channel);
        return channel;
    }

    /// {@return a reliable, ordered data channel this side creates}
    DataChannel createDataChannel(String label) {
        return createDataChannel(label, DataChannelInit.reliable());
    }

    /// {@return every data channel created here or announced by the peer}
    List<DataChannel> channels() {
        return List.copyOf(channels);
    }

    /// {@return the events raised so far}
    List<PeerConnectionEvent> events() {
        return List.copyOf(events);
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
    /// @param offer   the peer's offer
    /// @param prepare what to change between the two, such as tracks, directions and codec preferences
    /// @return the answer with every candidate
    String answer(String offer, Runnable prepare) throws InterruptedException {
        pc.setRemoteDescription(new JsepDescription(JsepType.OFFER, offer));
        prepare.run();
        pc.setLocalDescription(pc.createAnswer());
        return gathered();
    }

    /// Applies the peer's answer.
    void accept(String answer) {
        pc.setRemoteDescription(new JsepDescription(JsepType.ANSWER, answer));
    }

    /// {@return the local description once gathering completed and it holds a candidate of its own credentials}
    ///
    /// Right after an ICE restart `awaitIceGatheringComplete` can return while the description holds no candidate
    /// (the defect `IceRestartGatheringTest` pins), so the description is checked as well; the scenarios test the
    /// browser, not that defect.
    private String gathered() throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (true) {
            var left = Duration.ofNanos(Math.max(0, deadline - System.nanoTime()));
            if (!pc.awaitIceGatheringComplete(left)) {
                throw new AssertionError("gathering did not complete: " + pc.iceGatheringState());
            }
            var sdp = pc.localDescription().orElseThrow().sdp();
            if (pc.iceGatheringState() == IceGatheringState.COMPLETE && holdsOwnCandidate(sdp)) {
                return sdp;
            }
            if (left.isZero()) {
                throw new AssertionError("the local description holds no candidate of its credentials:\n" + sdp);
            }
            Thread.sleep(10);
        }
    }

    /// {@return whether a candidate of `sdp` carries the description's first `a=ice-ufrag`}
    private static boolean holdsOwnCandidate(String sdp) {
        var ufrag = sdp.lines().filter(line -> line.startsWith("a=ice-ufrag:")).findFirst()
                .map(line -> line.substring("a=ice-ufrag:".length()));
        return ufrag.isPresent() && sdp.lines().anyMatch(line -> line.startsWith("a=candidate:")
                && line.endsWith(" ufrag " + ufrag.get()));
    }

    /// Waits until an event of `type` matching `predicate` was raised, returning it.
    <E extends PeerConnectionEvent> E await(Class<E> type, Predicate<? super E> predicate)
            throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        synchronized (monitor) {
            while (true) {
                for (var event : events) {
                    if (type.isInstance(event) && predicate.test(type.cast(event))) {
                        return type.cast(event);
                    }
                }
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    throw new AssertionError("no " + type.getSimpleName() + " event; events " + events);
                }
                monitor.wait(Math.max(1, left / 1_000_000));
            }
        }
    }

    /// Waits until the connection is connected.
    void awaitConnected() throws InterruptedException {
        await(PeerConnectionEvent.ConnectionStateChanged.class,
                event -> event.state() == PeerConnectionState.CONNECTED);
    }

    /// {@return the data channel the peer announced with `label`, once announced}
    DataChannel awaitChannel(String label) throws InterruptedException {
        return await(PeerConnectionEvent.RemoteDataChannel.class, event -> event.channel().label().equals(label))
                .channel();
    }

    /// {@return the first remote track of `kind`, once its receiver fired}
    RemoteTrack awaitTrack(MediaKind kind) throws InterruptedException {
        return await(PeerConnectionEvent.Track.class, event -> event.receiver().track().kind() == kind)
                .receiver().track();
    }

    /// {@return the first transport's statistics}
    TransportStats transport() {
        return pc.getStats().all(TransportStats.class).getFirst();
    }

    /// {@return the local and remote candidates of the first transport's selected pair}
    List<IceCandidateStats> selectedCandidates() {
        var stats = pc.getStats();
        var transport = stats.all(TransportStats.class).getFirst();
        var pair = stats.get(transport.selectedCandidatePairId().orElseThrow(() -> new AssertionError(
                "no selected candidate pair: " + transport)), IceCandidatePairStats.class).orElseThrow();
        return List.of(stats.get(pair.localCandidateId(), IceCandidateStats.class).orElseThrow(),
                stats.get(pair.remoteCandidateId(), IceCandidateStats.class).orElseThrow());
    }

    /// Limits every transceiver of `kind` to the capabilities matching `codecs`, in that order.
    void preferCodecs(MediaKind kind, List<Predicate<Codec>> codecs) {
        var all = RtpSender.getCapabilities(kind).codecs();
        var preferred = new ArrayList<Codec>();
        for (var matcher : codecs) {
            all.stream().filter(matcher).filter(codec -> !preferred.contains(codec)).forEach(preferred::add);
        }
        for (var transceiver : pc.getTransceivers()) {
            if (transceiver.kind() == kind) {
                transceiver.setCodecPreferences(preferred);
            }
        }
    }

    /// {@return a matcher of the codecs with media type `mimeType`}
    static Predicate<Codec> mime(String mimeType) {
        return codec -> codec.mimeType().equalsIgnoreCase(mimeType);
    }

    /// {@return the statistics and data channels of the connection, for a failure dump}
    String describe() {
        var builder = new StringBuilder();
        try {
            builder.append("connection ").append(pc.connectionState()).append(", signaling ")
                    .append(pc.signalingState()).append('\n');
            for (var channel : channels) {
                builder.append("channel ").append(channel).append(' ').append(channel.statistics()).append('\n');
            }
            pc.getStats().forEach(stats -> builder.append(stats).append('\n'));
            builder.append("events:\n");
            events.forEach(event -> builder.append("  ").append(event).append('\n'));
            builder.append("local description:\n").append(pc.localDescription().map(JsepDescription::sdp)
                    .orElse("none")).append('\n');
            builder.append("remote description:\n").append(pc.remoteDescription().map(JsepDescription::sdp)
                    .orElse("none")).append('\n');
        } catch (RuntimeException exception) {
            builder.append("(could not describe the connection: ").append(exception).append(")\n");
        }
        return builder.toString();
    }

    /// {@return the description of a selected candidate, compact}
    static String describe(Optional<IceCandidateStats> candidate) {
        return candidate.map(value -> value.candidateType() + " " + value.protocol() + " "
                + value.address().orElse("?") + ":" + value.port()).orElse("none");
    }

    @Override
    public void close() {
        pc.close();
    }
}
