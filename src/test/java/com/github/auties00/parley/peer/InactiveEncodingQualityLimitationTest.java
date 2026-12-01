package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.QualityLimitationReason;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An encoding the application holds inactive, or whose track it disabled, sends nothing because the application
/// paused it: congestion control allocates it `0` bit/s, which is no bandwidth limit, so its `qualityLimitationReason`
/// stays `NONE` and `qualityLimitationDurations` charge none of the pause to `bandwidth`.
@DisplayName("quality limitation of an inactive encoding or a disabled track")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class InactiveEncodingQualityLimitationTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// {@return the outbound video statistics of `connection`}
    private static OutboundRtpStreamStats outboundVideo(PeerConnection connection) {
        return connection.getStats().all(OutboundRtpStreamStats.class).stream()
                .filter(stats -> stats.kind() == MediaKind.VIDEO).findFirst().orElseThrow();
    }

    /// Sends 300-byte frames at 25 frames a second, far below any target, connects, waits until the stream measured
    /// its rate, pauses the stream with `pause`, and checks the pause is not charged to bandwidth.
    private static void check(Consumer<RtpSender> pause, String what) throws Exception {
        var track = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            for (var index = 0; !stop.get(); index++) {
                var frame = new byte[300];
                frame[0] = (byte) (index % 50 == 0 ? 0x10 : 0x11);
                try {
                    track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame), index * 3600L,
                            index % 50 == 0));
                    Thread.sleep(40);
                } catch (InterruptedException exception) {
                    return;
                } catch (IllegalStateException ended) {
                    return;
                }
            }
        });
        var a = peer();
        var b = peer();
        try {
            var sender = a.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY)).sender();
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            // the 60 kbit/s stream sends far below its target, so nothing limits it
            Thread.sleep(3000);
            var sending = outboundVideo(a);
            assertEquals(QualityLimitationReason.NONE, sending.qualityLimitationReason().orElseThrow(),
                    "a 60 kbit/s stream far below its target " + sending.targetBitrate() + " is limited by nothing");
            pause.accept(sender);
            Thread.sleep(3000);
            var paused = outboundVideo(a);
            var charged = paused.qualityLimitationDurations().get(QualityLimitationReason.BANDWIDTH)
                    - sending.qualityLimitationDurations().get(QualityLimitationReason.BANDWIDTH);
            assertTrue(paused.qualityLimitationReason().orElseThrow() == QualityLimitationReason.NONE
                            && charged < 0.5,
                    "the stream " + what + ", which sends nothing because the application paused it, is reported "
                            + "limited by " + paused.qualityLimitationReason().orElseThrow() + ", and " + charged
                            + " s of the 3 s pause were charged to bandwidth (target " + paused.targetBitrate()
                            + ", packets sent " + paused.packetsSent() + ")");
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }

    @Test
    @DisplayName("an encoding setParameters makes inactive is not reported limited by bandwidth")
    void inactiveEncoding() throws Exception {
        check(sender -> {
            var parameters = sender.getParameters();
            sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst()
                    .withActive(false))));
        }, "whose only encoding setParameters made inactive");
    }

    @Test
    @DisplayName("the stream of a disabled track is not reported limited by bandwidth")
    void disabledTrack() throws Exception {
        check(sender -> sender.track().orElseThrow().setEnabled(false), "of a disabled track");
    }
}
