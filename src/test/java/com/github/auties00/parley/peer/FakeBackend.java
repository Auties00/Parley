package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.stats.RtcStats;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

/// A backend that records what the JSEP engine asks of the transports, so the signaling can be tested without
/// sockets.
final class FakeBackend implements PeerBackend {
    /// The fingerprint every fake backend presents.
    static final SdpAttribute.Fingerprint FINGERPRINT = SdpAttribute.Fingerprint.of("sha-256", new byte[32]);

    volatile Configuration configuration;
    final Listener listener;
    final List<Map.Entry<String, Negotiated.IceCredentials>> gathering = new CopyOnWriteArrayList<>();
    final List<Map.Entry<String, Negotiated.IceCredentials>> cancelledRestarts = new CopyOnWriteArrayList<>();
    final List<String> stoppedMedia = new CopyOnWriteArrayList<>();
    final List<Negotiated> applied = new CopyOnWriteArrayList<>();
    final List<Map.Entry<String, String>> remoteCandidates = new CopyOnWriteArrayList<>();
    final List<String> endedCandidates = new CopyOnWriteArrayList<>();
    final List<String> channels = new CopyOnWriteArrayList<>();
    final List<RtcStats> statistics = new ArrayList<>();
    final List<String> keyFrameRequests = new CopyOnWriteArrayList<>();
    volatile boolean closed;
    /// Whether [#close()] throws after recording, as a transport closed mid-handshake once did.
    volatile boolean failOnClose;

    FakeBackend(Configuration configuration, Listener listener) {
        this.configuration = configuration;
        this.listener = listener;
    }

    @Override
    public List<SdpAttribute.Fingerprint> fingerprints() {
        return List.of(FINGERPRINT);
    }

    @Override
    public boolean startGathering(String transportId, Negotiated.IceCredentials credentials) {
        gathering.add(Map.entry(transportId, credentials));
        return false;
    }

    @Override
    public void stopMedia(String mid) {
        stoppedMedia.add(mid);
    }

    /// How many times the engine asked to discard the candidate pool.
    volatile int poolDiscards;

    @Override
    public void discardCandidatePool() {
        poolDiscards++;
    }

    /// The transports the connection asked to discard after a rollback, in order.
    final List<String> discardedTransports = new CopyOnWriteArrayList<>();

    @Override
    public void discardTransport(String transportId) {
        discardedTransports.add(transportId);
    }

    @Override
    public void cancelIceRestart(String transportId, Negotiated.IceCredentials credentials) {
        cancelledRestarts.add(Map.entry(transportId, credentials));
    }

    @Override
    public void updateConfiguration(Configuration configuration) {
        this.configuration = configuration;
    }

    /// Runs inside every [#apply(Negotiated, boolean)], before it records the negotiation.
    volatile Runnable onApply = () -> {
    };

    @Override
    public void apply(Negotiated negotiated, boolean finalAnswer) {
        onApply.run();
        applied.add(negotiated);
    }

    @Override
    public void addRemoteCandidate(String transportId, String candidate) {
        remoteCandidates.add(Map.entry(transportId, candidate));
    }

    @Override
    public void endOfRemoteCandidates(String transportId) {
        endedCandidates.add(transportId);
    }

    @Override
    public DataChannel createDataChannel(String label, DataChannelInit init) {
        channels.add(label);
        return null;
    }

    @Override
    public List<RtcStats> statistics(Instant now, long nowNanos, ClockAnchor anchor,
                                     java.util.function.Function<LocalTrack, java.util.Optional<String>> mediaSources) {
        return List.copyOf(statistics);
    }

    @Override
    public void updateEncodings(RtpSender sender, List<Encoding> encodings) {
    }

    @Override
    public void updateJitterBufferTarget(RtpReceiver receiver, Optional<Duration> target) {
    }

    @Override
    public void requestKeyFrame(RtpReceiver receiver, Optional<String> rid) {
        keyFrameRequests.add(rid.orElse(""));
    }

    @Override
    public Optional<PeerDtlsTransport> dtlsTransport(String transportId) {
        return Optional.empty();
    }

    /// The local candidate of the pair each transport selected, set by a test.
    final Map<String, com.github.auties00.parley.ice.IceCandidate> selected = new java.util.concurrent.ConcurrentHashMap<>();

    @Override
    public Optional<com.github.auties00.parley.ice.IceCandidate> selectedLocalCandidate(String transportId) {
        return Optional.ofNullable(selected.get(transportId));
    }

    @Override
    public Optional<PeerSctpTransport> sctpTransport() {
        return Optional.empty();
    }

    @Override
    public void proposeDataTransport(Optional<String> transportId, boolean movesData, boolean answered) {
    }

    @Override
    public void close() {
        closed = true;
        if (failOnClose) {
            throw new IllegalStateException("the DTLS association is not connected");
        }
    }

    /// {@return the last negotiation applied}
    Negotiated last() {
        return applied.getLast();
    }
}
