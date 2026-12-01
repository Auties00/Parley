package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteInboundRtpStreamStats;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The RFC 8888 loss counters of the RTP stream statistics a closed connection keeps reporting: they are documented
/// as empty only when that feedback was not negotiated, and the transport object keeps its feedback counters after
/// the close, but the stream objects lose theirs.
@DisplayName("RFC 8888 loss counters after close")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class ReportedLossAfterCloseTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("keeps packetsReportedAsLost on the stream objects a closed connection still reports")
    void keptAfterClose() throws Exception {
        try (var a = peer(); var b = peer()) {
            var microphone = LocalTrack.audio("mic");
            a.addTransceiver(microphone);
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            for (var index = 0; a.getStats().all(RemoteInboundRtpStreamStats.class).isEmpty(); index++) {
                assertTrue(System.nanoTime() < deadline, "no receiver report arrived");
                microphone.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(80), index * 960L, false));
                Thread.sleep(20);
            }
            var open = a.getStats();
            assertTrue(open.all(TransportStats.class).getFirst().ccfbMessagesReceived().isPresent(),
                    "RFC 8888 feedback is negotiated");
            assertTrue(open.all(RemoteInboundRtpStreamStats.class).getFirst().packetsReportedAsLost().isPresent());
            assertTrue(b.getStats().all(InboundRtpStreamStats.class).getFirst().packetsReportedAsLost().isPresent());
            a.close();
            b.close();
            var closedA = a.getStats();
            var closedB = b.getStats();
            assertTrue(closedA.all(TransportStats.class).getFirst().ccfbMessagesReceived().isPresent(),
                    "the transport keeps its feedback counters");
            var remote = closedA.all(RemoteInboundRtpStreamStats.class);
            var inbound = closedB.all(InboundRtpStreamStats.class);
            assertFalse(remote.isEmpty(), "the closed connection still reports the remote-inbound-rtp object");
            assertFalse(inbound.isEmpty(), "the closed connection still reports the inbound-rtp object");
            assertTrue(remote.getFirst().packetsReportedAsLost().isPresent(),
                    "remote-inbound-rtp packetsReportedAsLost after close: " + remote.getFirst());
            assertTrue(inbound.getFirst().packetsReportedAsLost().isPresent(),
                    "inbound-rtp packetsReportedAsLost after close: " + inbound.getFirst());
        }
    }
}
