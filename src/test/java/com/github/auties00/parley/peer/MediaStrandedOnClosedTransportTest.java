package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.StatsReport;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A call negotiated without BUNDLE runs its video over a transport of its own; when a later offer bundles the
/// sections, that transport closes and the video section moves onto the bundle transport, but its send and receive
/// bindings, whose stream configurations did not change, are kept on the closed transport's RTP session: the video
/// stops for good, and the statistics of the streams name the closed transport rather than the one carrying it.
@DisplayName("the RTP streams of a section that moves into a BUNDLE group")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class MediaStrandedOnClosedTransportTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(BundlePolicy policy) {
        return PeerConnection.create(Configuration.builder()
                .bundlePolicy(policy)
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// {@return the description without its `a=group:BUNDLE` line, as a peer that does not bundle would see it}
    private static JsepDescription unbundled(JsepDescription description) {
        return JsepDescription.offer(description.sdp().lines().filter(line -> !line.startsWith("a=group:BUNDLE"))
                .collect(Collectors.joining("\r\n", "", "\r\n")));
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    private static long videoReceived(PeerConnection pc) {
        return pc.getStats().all(InboundRtpStreamStats.class).stream()
                .filter(stats -> stats.kind() == MediaKind.VIDEO)
                .mapToLong(InboundRtpStreamStats::packetsReceived).sum();
    }

    /// {@return the ids of the transports of `report` that have not closed}
    private static List<String> running(StatsReport report) {
        return report.all(TransportStats.class).stream().filter(stats -> stats.dtlsState() != DtlsState.CLOSED)
                .map(TransportStats::id).toList();
    }

    @Test
    @DisplayName("keeps sending and receiving the video, over a transport of the report, after a later offer bundles the call")
    void videoAfterBundle() throws Exception {
        try (var a = peer(BundlePolicy.MAX_COMPAT); var b = peer(BundlePolicy.BALANCED)) {
            var camera = LocalTrack.video("cam");
            a.addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.addTrack(camera, List.of("s"));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(unbundled(a.localDescription().orElseThrow()));
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertEquals(2, a.getStats().all(TransportStats.class).size(), "one transport per section");
            var running = new AtomicBoolean(true);
            var writer = Thread.ofVirtual().start(() -> {
                for (var index = 0; running.get(); index++) {
                    camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{
                            (byte) (index % 30 == 0 ? 0x10 : 0x11), 1, 0, 1, 2, 3}), index * 3000L, index % 30 == 0)
                            .withCodec(Codec.vp8()));
                    try {
                        Thread.sleep(33);
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
            try {
                Thread.sleep(1000);
                assertTrue(videoReceived(b) > 0, "video flows over the unbundled transport");
                // an offer with the BUNDLE group, which the peer now accepts
                negotiate(a, b);
                Thread.sleep(1500);
                var report = a.getStats();
                // the closed transport stays in the report with its final statistics, so the streams must name a
                // running one
                var transports = running(report);
                assertEquals(1, transports.size(), "the sections share one transport");
                var before = videoReceived(b);
                Thread.sleep(2000);
                var after = videoReceived(b);
                assertTrue(after > before, "no video packet arrived after the call was bundled: " + before + " -> "
                        + after);
                for (var outbound : a.getStats().all(OutboundRtpStreamStats.class)) {
                    assertTrue(transports.contains(outbound.transportId()), outbound.id() + " names "
                            + outbound.transportId() + ", not one of " + transports);
                }
                var received = b.getStats();
                var receiverTransports = running(received);
                for (var inbound : received.all(InboundRtpStreamStats.class)) {
                    assertTrue(receiverTransports.contains(inbound.transportId()), inbound.id() + " names "
                            + inbound.transportId() + ", not one of " + receiverTransports);
                }
            } finally {
                running.set(false);
                writer.interrupt();
            }
        }
    }
}
