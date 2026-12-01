package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The webrtc-stats members only the application's codec knows, reported through [CodecReport], and the members
/// mapped from what the lower layers already measure (freezes, the receiver-side estimate).
@DisplayName("codec reports and mapped statistics")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CodecReportStatsTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    @Test
    @DisplayName("sums frames, key frames, codec time and quantizers, saturating the time")
    void counters() {
        var counters = new CodecCounters();
        assertEquals(CodecCounters.Snapshot.NONE, counters.snapshot());
        counters.add(CodecReport.of(true, Duration.ofMillis(4)).withQp(30));
        counters.add(CodecReport.of(false, Duration.ofMillis(2)));
        counters.implementation("test-codec");
        var snapshot = counters.snapshot();
        assertEquals(OptionalLong.of(2), snapshot.frames());
        assertEquals(OptionalLong.of(1), snapshot.keyFrames());
        assertEquals(0.006, snapshot.totalTime().orElseThrow(), 1e-12);
        assertEquals(OptionalLong.of(30), snapshot.qpSum());
        assertEquals(Optional.of("test-codec"), snapshot.implementation());
        counters.add(CodecReport.of(false, Duration.ofSeconds(Long.MAX_VALUE)));
        counters.add(CodecReport.of(false, Duration.ofSeconds(Long.MAX_VALUE)));
        assertEquals(Long.MAX_VALUE / 1e9, counters.snapshot().totalTime().orElseThrow(), 1);
        assertThrows(IllegalArgumentException.class, () -> CodecReport.of(true, Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> CodecReport.of(true, Duration.ZERO).withQp(-1));
        assertEquals(Optional.of("h"), CodecReport.of(true, Duration.ZERO).withRid("h").rid());
    }

    @Test
    @DisplayName("a local track keeps encoder reports per layer and ignores layers beyond sixteen")
    void encoderLayers() {
        var track = LocalTrack.video("cam");
        track.reportEncoded(CodecReport.of(true, Duration.ofMillis(5)).withRid("h").withQp(20));
        track.reportEncoded(CodecReport.of(false, Duration.ofMillis(1)));
        track.setEncoderImplementation("enc");
        assertEquals(OptionalLong.of(20), track.encoderStatistics("h").qpSum());
        assertEquals(OptionalLong.of(1), track.encoderStatistics("").frames());
        assertEquals(Optional.of("enc"), track.encoderStatistics("unknown").implementation());
        assertTrue(track.encoderStatistics("unknown").frames().isEmpty());
        for (var index = 0; index < 40; index++) {
            track.reportEncoded(CodecReport.of(false, Duration.ZERO).withRid("r" + index));
        }
        assertTrue(track.encoderStatistics("r39").frames().isEmpty(), "the seventeenth layer is not tracked");
        assertEquals(OptionalLong.of(1), track.encoderStatistics("r0").frames());
    }

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("decode and encode reports reach the inbound and outbound statistics of a live connection")
    void liveReports() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var camera = LocalTrack.video("cam");
            sender.addTrack(camera, "s");
            var events = receiver.events();
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(receiver.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            RemoteTrack remote = null;
            try (events) {
                while (remote == null) {
                    if (events.next(TIMEOUT).orElseThrow() instanceof PeerConnectionEvent.Track track) {
                        remote = track.receiver().track();
                    }
                }
            }
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!camera.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            camera.setEncoderImplementation("test-encoder");
            remote.setDecoderImplementation("test-decoder");
            var decoded = 0;
            try (var frames = remote.frames()) {
                for (var index = 0; decoded < 10 && index < 300; index++) {
                    var keyFrame = index % 30 == 0;
                    var payload = new byte[300];
                    payload[0] = (byte) (keyFrame ? 0x10 : 0x11);
                    camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload), index * 3000L,
                            keyFrame));
                    camera.reportEncoded(CodecReport.of(keyFrame, Duration.ofMillis(3)).withQp(25).withEncodedBytesTarget(1000));
                    var frame = frames.next(Duration.ofMillis(30));
                    if (frame.isPresent()) {
                        remote.reportDecoded(CodecReport.of(frame.get().keyFrame(), Duration.ofMillis(2))
                                .withQp(10));
                        decoded++;
                    }
                }
            }
            assertTrue(decoded >= 10, "frames decoded: " + decoded);
            var inbound = receiver.getStats().all(InboundRtpStreamStats.class).getFirst();
            assertEquals(OptionalLong.of(decoded), inbound.framesDecoded());
            assertTrue(inbound.keyFramesDecoded().orElseThrow() >= 1);
            assertEquals(decoded * 0.002, inbound.totalDecodeTime().orElseThrow(), 1e-9);
            assertEquals(OptionalLong.of(decoded * 10L), inbound.qpSum());
            assertEquals(Optional.of("test-decoder"), inbound.decoderImplementation());
            assertTrue(inbound.freezeCount().isPresent() && inbound.totalFreezesDuration().isPresent(),
                    "the assembler's freeze counters are mapped for video");
            assertTrue(inbound.framesAssembledFromMultiplePackets().isPresent()
                    && inbound.totalAssemblyTime().isPresent() && inbound.totalInterFrameDelay().isPresent()
                    && inbound.totalSquaredInterFrameDelay().isPresent() && inbound.pauseCount().isPresent()
                    && inbound.totalPausesDuration().isPresent(), "the assembler's frame timing is mapped for video");
            var outbound = sender.getStats().all(OutboundRtpStreamStats.class).getFirst();
            assertTrue(outbound.totalEncodeTime().orElseThrow() > 0);
            assertTrue(outbound.qpSum().orElseThrow() >= 25);
            assertTrue(outbound.totalEncodedBytesTarget().orElseThrow() >= 1000);
            assertTrue(outbound.hugeFramesSent().isPresent());
            assertEquals(Optional.of("test-encoder"), outbound.encoderImplementation());
            for (var pair : receiver.getStats().all(IceCandidatePairStats.class)) {
                assertEquals(OptionalDouble.empty(), pair.availableIncomingBitrate(),
                        "with transport-wide feedback the receiver does not estimate");
                assertEquals(0, pair.packetsDiscardedOnSend());
            }
        }
    }

    @Test
    @DisplayName("a receiver that estimates bandwidth itself (REMB) reports availableIncomingBitrate on the selected pair")
    void rembEstimate() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var camera = LocalTrack.video("cam");
            sender.addTrack(camera, "s");
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            var offer = sender.localDescription().orElseThrow();
            receiver.setRemoteDescription(JsepDescription.offer(offer.sdp()
                    .replaceAll("a=rtcp-fb:(\\d+|\\*) transport-cc\r\n", "")
                    .replaceAll("a=rtcp-fb:(\\d+|\\*) ack ccfb\r\n", "")));
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(receiver.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            var estimate = OptionalDouble.empty();
            for (var index = 0; estimate.isEmpty() && System.nanoTime() < deadline; index++) {
                var payload = new byte[600];
                payload[0] = (byte) (index % 30 == 0 ? 0x10 : 0x11);
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload), index * 3000L,
                        index % 30 == 0));
                Thread.sleep(33);
                if (index % 15 == 0) {
                    estimate = receiver.getStats().all(IceCandidatePairStats.class).stream()
                            .map(IceCandidatePairStats::availableIncomingBitrate)
                            .filter(OptionalDouble::isPresent).findFirst().orElse(OptionalDouble.empty());
                }
            }
            assertTrue(estimate.isPresent() && estimate.getAsDouble() > 0, "receiver-side estimate: " + estimate);
        }
    }
}
