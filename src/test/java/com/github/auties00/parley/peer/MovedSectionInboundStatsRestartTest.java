package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// webrtc-stats ties an `inbound-rtp` object to the SSRC it receives: it keeps its id, which `RtcStats.id()` documents
/// as stable across reports, and its counters until the receiver is reconfigured to remove the stream. A call
/// negotiated without BUNDLE receives video over a transport of its own; when a later offer bundles the sections, the
/// same RTP stream (one SSRC, sequence numbers continuing) arrives over the BUNDLE transport and must keep both.
@DisplayName("inbound-rtp of a stream whose section moves into a BUNDLE group")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class MovedSectionInboundStatsRestartTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(BundlePolicy policy) {
        return PeerConnection.create(Configuration.builder()
                .bundlePolicy(policy)
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static JsepDescription unbundled(JsepDescription description) {
        return JsepDescription.offer(description.sdp().lines().filter(line -> !line.startsWith("a=group:BUNDLE"))
                .collect(Collectors.joining("\r\n", "", "\r\n")));
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer, boolean bundle)
            throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        var offer = offerer.localDescription().orElseThrow();
        answerer.setRemoteDescription(bundle ? offer : unbundled(offer));
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    private static InboundRtpStreamStats video(PeerConnection pc) {
        return pc.getStats().all(InboundRtpStreamStats.class).stream()
                .filter(stats -> stats.kind() == MediaKind.VIDEO).findFirst().orElseThrow();
    }

    private static void write(LocalVideoTrack camera, int from, int to) throws InterruptedException {
        for (var index = from; index < to; index++) {
            camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{
                    (byte) (index == 0 ? 0x10 : 0x11), 1, 2, 3}), index * 3000L, index == 0).withCodec(Codec.vp8()));
            Thread.sleep(33);
        }
    }

    @Test
    @DisplayName("keeps its id and counters")
    void keepsIdAndCounters() throws Exception {
        try (var a = peer(BundlePolicy.MAX_COMPAT); var b = peer(BundlePolicy.BALANCED)) {
            var camera = LocalTrack.video("cam");
            a.addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.addTrack(camera, List.of("s"));
            negotiate(a, b, false);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!camera.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            write(camera, 0, 60);
            Thread.sleep(500);
            var before = video(b);
            negotiate(a, b, true);
            Thread.sleep(500);
            write(camera, 60, 90);
            Thread.sleep(500);
            var after = video(b);
            assertEquals(before.ssrc(), after.ssrc(), "the same RTP stream");
            assertAll(
                    () -> assertEquals(before.id(), after.id(), "the id of the stream's inbound-rtp object; packetsReceived "
                            + before.packetsReceived() + " -> " + after.packetsReceived()),
                    () -> assertTrue(after.packetsReceived() >= before.packetsReceived(),
                            "packetsReceived went from " + before.packetsReceived() + " to "
                                    + after.packetsReceived()),
                    () -> assertTrue(after.bytesReceived() >= before.bytesReceived(),
                            "bytesReceived went from " + before.bytesReceived() + " to " + after.bytesReceived()));
        }
    }
}
