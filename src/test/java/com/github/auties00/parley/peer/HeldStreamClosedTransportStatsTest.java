package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.stats.StatsReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// webrtc-stats has every `*Id` member of a statistics object name an object of the same report, and keeps a transport
/// object, which has no stated lifetime, until the connection is gone (section 4.3), as Parley does for the transports
/// open at `close()`. A call negotiated without BUNDLE runs its video over a transport of its own; when a later offer
/// bundles the sections, that transport closes and its object leaves the report, while a held video section's streams
/// keep naming it.
@DisplayName("statistics of a held section whose transport a later BUNDLE offer closes")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class HeldStreamClosedTransportStatsTest {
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

    /// {@return every `*Id` member of an object of `report` that names no object of the report}
    private static List<String> dangling(String side, StatsReport report) {
        var problems = new ArrayList<String>();
        for (var object : report) {
            for (var component : object.getClass().getRecordComponents()) {
                if (!component.getName().endsWith("Id")) {
                    continue;
                }
                Object value;
                try {
                    value = component.getAccessor().invoke(object);
                } catch (ReflectiveOperationException exception) {
                    throw new AssertionError(exception);
                }
                var id = value instanceof Optional<?> optional ? optional.orElse(null) : value;
                if (id instanceof String text && report.get(text).isEmpty()) {
                    problems.add(side + ": " + object.type().value() + " " + object.id() + " has " + component.getName()
                            + "=" + text + ", which the report does not hold");
                }
            }
        }
        return problems;
    }

    private static String transports(StatsReport report) {
        return report.stream(com.github.auties00.parley.stats.RtcStatsType.TRANSPORT).map(RtcStats::id).toList()
                .toString();
    }

    @Test
    @DisplayName("keeps the transport the BUNDLE offer closed")
    void bundledTransportKept() throws Exception {
        try (var a = peer(BundlePolicy.MAX_COMPAT); var b = peer(BundlePolicy.BALANCED)) {
            a.addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.addTrack(LocalTrack.video("cam"), List.of("s"));
            negotiate(a, b, false);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var before = transports(a.getStats());
            assertEquals(2, a.getStats().stream(com.github.auties00.parley.stats.RtcStatsType.TRANSPORT).count(),
                    "the sections run on two transports: " + before);
            negotiate(a, b, true);
            Thread.sleep(1000);
            assertEquals(before, transports(a.getStats()), "the transports of the offerer's report after BUNDLE");
        }
    }

    @Test
    @DisplayName("names only transports the report holds")
    void heldSectionBundled() throws Exception {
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
            for (var index = 0; index < 20; index++) {
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{
                        (byte) (index == 0 ? 0x10 : 0x11), 1, 2, 3}), index * 3000L, index == 0)
                        .withCodec(Codec.vp8()));
                Thread.sleep(20);
            }
            Thread.sleep(500);
            assertEquals(2, a.getStats().stream(com.github.auties00.parley.stats.RtcStatsType.TRANSPORT).count(),
                    "the sections run on two transports before the hold");
            a.getTransceivers().get(1).setDirection(TransceiverDirection.INACTIVE);
            negotiate(a, b, false);
            Thread.sleep(500);
            negotiate(a, b, true);
            Thread.sleep(1000);
            var reportA = a.getStats();
            var reportB = b.getStats();
            var problems = new ArrayList<String>();
            problems.addAll(dangling("offerer", reportA));
            problems.addAll(dangling("answerer", reportB));
            assertEquals(List.of(), problems, "offerer transports " + transports(reportA) + ", answerer transports "
                    + transports(reportB));
        }
    }
}
