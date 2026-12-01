package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.stats.RtcStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A candidate error an ICE agent reports while the connection closes, after [PeerConnection#close()] marked the
/// connection closed, must not reach the application: webrtc-pc fires `icecandidateerror` only while
/// `[[IsClosed]]` is false, and the connection's other transport events (candidates, gathering, ICE and DTLS
/// states, remote data channels) are all dropped once it is closed. The real backend delivers such an error when an
/// agent's dispatcher still holds one queued as the transports close, since the backend never waits for the
/// dispatchers; the backend here reports it from its `close()`, as that dispatcher would.
@DisplayName("ICE candidate error raised while the connection closes")
@Timeout(30)
class CandidateErrorAfterCloseTest {
    /// A [FakeBackend] whose transports report a candidate error while they close.
    private static final class ErrorOnCloseBackend implements PeerBackend {
        private final FakeBackend delegate;
        private final Listener listener;
        /// The connection state the error was reported in.
        volatile PeerConnectionState stateAtError;
        volatile PeerConnection connection;

        ErrorOnCloseBackend(Configuration configuration, Listener listener) {
            this.delegate = new FakeBackend(configuration, listener);
            this.listener = listener;
        }

        @Override
        public List<SdpAttribute.Fingerprint> fingerprints() {
            return delegate.fingerprints();
        }

        @Override
        public boolean startGathering(String transportId, Negotiated.IceCredentials credentials) {
            return delegate.startGathering(transportId, credentials);
        }

        @Override
        public void discardCandidatePool() {
            delegate.discardCandidatePool();
        }

        @Override
        public void cancelIceRestart(String transportId, Negotiated.IceCredentials credentials) {
            delegate.cancelIceRestart(transportId, credentials);
        }

        @Override
        public void discardTransport(String transportId) {
            delegate.discardTransport(transportId);
        }

        @Override
        public void updateConfiguration(Configuration configuration) {
            delegate.updateConfiguration(configuration);
        }

        @Override
        public void proposeDataTransport(Optional<String> transportId, boolean movesData, boolean answered) {
            delegate.proposeDataTransport(transportId, movesData, answered);
        }

        @Override
        public void apply(Negotiated negotiated, boolean finalAnswer) {
            delegate.apply(negotiated, finalAnswer);
        }

        @Override
        public void stopMedia(String mid) {
            delegate.stopMedia(mid);
        }

        @Override
        public void addRemoteCandidate(String transportId, String candidate) {
            delegate.addRemoteCandidate(transportId, candidate);
        }

        @Override
        public void endOfRemoteCandidates(String transportId) {
            delegate.endOfRemoteCandidates(transportId);
        }

        @Override
        public DataChannel createDataChannel(String label, DataChannelInit init) {
            return delegate.createDataChannel(label, init);
        }

        @Override
        public List<RtcStats> statistics(Instant now, long nowNanos, ClockAnchor anchor,
                                         Function<LocalTrack, Optional<String>> mediaSources) {
            return delegate.statistics(now, nowNanos, anchor, mediaSources);
        }

        @Override
        public void updateEncodings(RtpSender sender, List<Encoding> encodings) {
            delegate.updateEncodings(sender, encodings);
        }

        @Override
        public void updateJitterBufferTarget(RtpReceiver receiver, Optional<Duration> target) {
            delegate.updateJitterBufferTarget(receiver, target);
        }

        @Override
        public void requestKeyFrame(RtpReceiver receiver, Optional<String> rid) {
            delegate.requestKeyFrame(receiver, rid);
        }

        @Override
        public Optional<PeerDtlsTransport> dtlsTransport(String transportId) {
            return delegate.dtlsTransport(transportId);
        }

        @Override
        public Optional<PeerSctpTransport> sctpTransport() {
            return delegate.sctpTransport();
        }

        @Override
        public void close() {
            // the ICE agent's dispatcher delivers an error it queued before the agent closed: the transports close
            // after the connection marked itself closed, and nothing waits for the dispatcher
            stateAtError = connection.connectionState();
            listener.onCandidateError("0", Optional.of("192.0.2.1"), OptionalInt.of(5000),
                    URI.create("stun:stun.example.org:3478"), 701, "STUN binding request timed out");
            delegate.close();
        }
    }

    @Test
    @DisplayName("no IceCandidateError reaches the application once close() marked the connection closed")
    void noErrorAfterClose() throws Exception {
        var backends = new ArrayList<ErrorOnCloseBackend>();
        var pc = PeerConnection.create(Configuration.builder().build(), (configuration, listener) -> {
            var backend = new ErrorOnCloseBackend(configuration, listener);
            backends.add(backend);
            return backend;
        });
        var backend = backends.getFirst();
        backend.connection = pc;
        var events = pc.events();
        pc.addTransceiver(MediaKind.AUDIO);
        pc.setLocalDescription(pc.createOffer());
        pc.close();
        var raised = new ArrayList<PeerConnectionEvent>();
        for (var event : events) {
            raised.add(event);
        }
        assertEquals(PeerConnectionState.CLOSED, backend.stateAtError,
                "the error must be reported after close() marked the connection closed");
        var errors = raised.stream().filter(PeerConnectionEvent.IceCandidateError.class::isInstance).toList();
        assertTrue(errors.isEmpty(), "a closed connection raised " + errors + "; events: " + raised);
    }
}
