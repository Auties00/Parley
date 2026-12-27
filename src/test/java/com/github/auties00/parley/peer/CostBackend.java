package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.harness.cost.CostWorkload;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.sdp.SdpAttribute;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/// A backend that does nothing and records nothing, so a [CostWorkload] over a peer connection measures the
/// connection's own cost and not the backend's: [FakeBackend] keeps every call in copy-on-write lists, whose copies
/// would add a cost quadratic in the calls.
final class CostBackend implements PeerBackend {
    private static final List<SdpAttribute.Fingerprint> FINGERPRINTS = List.of(FakeBackend.FINGERPRINT);

    /// {@return a connection over a backend that does nothing}
    static PeerConnection connection() {
        return PeerConnection.create(Configuration.builder().build(), (configuration, listener) -> new CostBackend());
    }

    @Override
    public List<SdpAttribute.Fingerprint> fingerprints() {
        return FINGERPRINTS;
    }

    @Override
    public boolean startGathering(String transportId, Negotiated.IceCredentials credentials) {
        return false;
    }

    @Override
    public void discardCandidatePool() {
    }

    @Override
    public void cancelIceRestart(String transportId, Negotiated.IceCredentials credentials) {
    }

    @Override
    public void discardTransport(String transportId) {
    }

    @Override
    public void updateConfiguration(Configuration configuration) {
    }

    @Override
    public void proposeDataTransport(Optional<String> transportId, boolean movesData, boolean answered) {
    }

    @Override
    public void apply(Negotiated negotiated, boolean finalAnswer) {
    }

    @Override
    public void stopMedia(String mid) {
    }

    @Override
    public void addRemoteCandidate(String transportId, String candidate) {
    }

    @Override
    public void endOfRemoteCandidates(String transportId) {
    }

    @Override
    public DataChannel createDataChannel(String label, DataChannelInit init) {
        return null;
    }

    @Override
    public List<RtcStats> statistics(Instant now, long nowNanos, ClockAnchor anchor,
                                     java.util.function.Function<LocalTrack, Optional<String>> mediaSources) {
        return List.of();
    }

    @Override
    public void updateEncodings(RtpSender sender, List<Encoding> encodings) {
    }

    @Override
    public void updateJitterBufferTarget(RtpReceiver receiver, Optional<Duration> target) {
    }

    @Override
    public void requestKeyFrame(RtpReceiver receiver, Optional<String> rid) {
    }

    @Override
    public Optional<PeerDtlsTransport> dtlsTransport(String transportId) {
        return Optional.empty();
    }

    @Override
    public Optional<PeerSctpTransport> sctpTransport() {
        return Optional.empty();
    }

    @Override
    public void close() {
    }
}
