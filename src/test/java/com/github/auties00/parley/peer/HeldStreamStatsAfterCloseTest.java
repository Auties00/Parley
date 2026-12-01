package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteInboundRtpStreamStats;
import com.github.auties00.parley.stats.RtcStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A closed connection keeps reporting the RTP stream objects of every transceiver it had, the one on hold (its
/// transceiver renegotiated to `inactive`) as well as those still sending, since only a negotiation that stops a
/// transceiver deletes its streams.
@DisplayName("statistics of a stream on hold after close")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class HeldStreamStatsAfterCloseTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    /// {@return the ids of the outbound-rtp and remote-inbound-rtp objects of `pc`}
    private static List<String> streamIds(PeerConnection pc) {
        var report = pc.getStats();
        return report.stats().values().stream()
                .filter(stats -> stats instanceof OutboundRtpStreamStats || stats instanceof RemoteInboundRtpStreamStats)
                .map(RtcStats::id).sorted().toList();
    }

    @Test
    @DisplayName("are kept like those of the streams still sending")
    void keptAfterClose() throws Exception {
        try (var a = peer(); var b = peer()) {
            var microphone = LocalTrack.audio("mic");
            var other = LocalTrack.audio("other");
            a.addTransceiver(microphone);
            var held = a.addTransceiver(other);
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            for (var index = 0; a.getStats().all(RemoteInboundRtpStreamStats.class).size() < 2; index++) {
                assertTrue(System.nanoTime() < deadline, "no receiver report arrived for both streams");
                var payload = new byte[80];
                payload[0] = 0x08;
                microphone.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload.clone()), index * 960L, false));
                other.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload.clone()), index * 960L, false));
                Thread.sleep(20);
            }
            held.setDirection(TransceiverDirection.INACTIVE);
            negotiate(a, b);
            var open = streamIds(a);
            assertEquals(4, open.size(), "the held stream is still reported while the connection is open: " + open);
            a.close();
            assertEquals(open, streamIds(a), "the RTP stream objects a closed connection reports");
        }
    }
}
