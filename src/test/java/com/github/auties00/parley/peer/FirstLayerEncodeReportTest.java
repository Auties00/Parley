package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the encode reports of the first simulcast layer reach that layer's `outbound-rtp` object as its frames
/// do: a report without an RTP stream id fills the first encoding's `totalEncodeTime` and `qpSum`, and once the peer
/// refuses simulcast a report for the first encoding's former id fills the sole encoding's.
@DisplayName("encode reports of the first simulcast layer")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class FirstLayerEncodeReportTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    @Test
    @DisplayName("once the peer refuses simulcast, the reports for the first encoding's id fill the sole encoding's statistics")
    void refusedSimulcast() throws Exception {
        var track = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            for (var index = 0; !stop.get(); index++) {
                var key = index % 30 == 0;
                var frame = new byte[400];
                frame[0] = (byte) (key ? 0x10 : 0x11);
                try {
                    for (var rid : List.of("h", "m", "l")) {
                        track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame.clone()), index * 3000L,
                                key), rid);
                        track.reportEncoded(CodecReport.of(key, Duration.ofMillis(3)).withQp(25).withRid(rid));
                    }
                    Thread.sleep(33);
                } catch (InterruptedException | IllegalStateException exception) {
                    return;
                }
            }
        });
        var a = peer(RemoteTrackMode.JITTER_BUFFERED);
        // a receiver that delivers frames accepts no simulcast, so the sender goes on with its first encoding alone
        var b = peer(RemoteTrackMode.JITTER_BUFFERED);
        try {
            a.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l")))
                    .build());
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            OutboundRtpStreamStats sole = null;
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (System.nanoTime() < deadline) {
                var stats = a.getStats().all(OutboundRtpStreamStats.class);
                sole = stats.isEmpty() ? null : stats.getFirst();
                if (stats.size() == 1 && sole.framesEncoded().orElse(0) >= 30) {
                    break;
                }
                Thread.sleep(100);
            }
            assertTrue(sole != null && sole.rid().isEmpty(), "the sender did not go on with one encoding: " + sole);
            assertTrue(sole.totalEncodeTime().isPresent() && sole.qpSum().isPresent(),
                    "the sole encoding counts " + sole.framesEncoded() + " frames the encoder wrote for rid h, but "
                            + "not the reports made for them: totalEncodeTime " + sole.totalEncodeTime() + ", qpSum "
                            + sole.qpSum());
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }

    @Test
    @DisplayName("a report without an RTP stream id fills the statistics of the first simulcast encoding")
    void firstLayer() throws Exception {
        var track = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            for (var index = 0; !stop.get(); index++) {
                var key = index % 30 == 0;
                var frame = new byte[400];
                frame[0] = (byte) (key ? 0x10 : 0x11);
                try {
                    // the first layer is written and reported without its RTP stream id, the others with theirs
                    track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame.clone()), index * 3000L, key));
                    track.reportEncoded(CodecReport.of(key, Duration.ofMillis(4)).withQp(30));
                    for (var rid : List.of("m", "l")) {
                        track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame.clone()), index * 3000L,
                                key), rid);
                        track.reportEncoded(CodecReport.of(key, Duration.ofMillis(2)).withQp(20).withRid(rid));
                    }
                    Thread.sleep(33);
                } catch (InterruptedException | IllegalStateException exception) {
                    return;
                }
            }
        });
        var a = peer(RemoteTrackMode.JITTER_BUFFERED);
        var b = peer(RemoteTrackMode.RAW_PACKETS);
        try {
            a.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l")))
                    .build());
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            OutboundRtpStreamStats first = null;
            OutboundRtpStreamStats second = null;
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (System.nanoTime() < deadline) {
                var stats = a.getStats().all(OutboundRtpStreamStats.class);
                first = stats.stream().filter(s -> s.rid().equals(Optional.of("h"))).findFirst().orElse(null);
                second = stats.stream().filter(s -> s.rid().equals(Optional.of("m"))).findFirst().orElse(null);
                if (first != null && second != null && first.framesEncoded().orElse(0) >= 30
                        && second.totalEncodeTime().isPresent()) {
                    break;
                }
                Thread.sleep(100);
            }
            assertTrue(first != null && second != null, "no outbound statistics of the layers");
            assertTrue(second.totalEncodeTime().isPresent(), "the second layer has no totalEncodeTime: " + second);
            assertTrue(first.totalEncodeTime().isPresent() && first.qpSum().isPresent(),
                    "the first simulcast encoding (rid h, encodingIndex " + first.encodingIndex() + ") counts "
                            + first.framesEncoded() + " frames written without an RTP stream id, but the reports "
                            + "made for them, which CodecReport documents as the first layer's, are not in its "
                            + "statistics: totalEncodeTime " + first.totalEncodeTime() + ", qpSum " + first.qpSum());
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
