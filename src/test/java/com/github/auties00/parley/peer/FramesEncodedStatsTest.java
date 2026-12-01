package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The `framesEncoded` and `keyFramesEncoded` of the outbound statistics on a live loopback connection: they count
/// the frames the application wrote for an encoding, also those dropped before they were sent, and a forwarded track,
/// which encodes nothing, has none.
@DisplayName("outbound framesEncoded")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class FramesEncodedStatsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("counts the frames written apart from those sent, and reports none for a forwarded track")
    void framesEncoded() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var camera = LocalTrack.video("cam");
            var relay = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            var cameraSender = sender.addTransceiver(camera, TransceiverInit.of(TransceiverDirection.SENDONLY))
                    .sender();
            sender.addTransceiver(relay, TransceiverInit.of(TransceiverDirection.SENDONLY));
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!camera.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            // a transform that drops every frame: the frames were encoded, none is sent
            cameraSender.setTransform((frame, output) -> {
            });
            for (var index = 0; index < 10; index++) {
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x10, 0, 0, 1, 2, 3}),
                        index * 3000L, index == 0).withCodec(Codec.vp8()));
            }
            OutboundRtpStreamStats cameraStats = null;
            OutboundRtpStreamStats relayStats = null;
            for (var attempt = 0; attempt < 200 && (cameraStats == null || relayStats == null); attempt++) {
                for (var stats : sender.getStats().all(OutboundRtpStreamStats.class)) {
                    if (stats.mediaSourceId().orElse("").startsWith("MScam_")) {
                        cameraStats = stats;
                    } else if (stats.mediaSourceId().orElse("").startsWith("MSrelay_")) {
                        relayStats = stats;
                    }
                }
                Thread.sleep(10);
            }
            assertTrue(cameraStats != null && relayStats != null, "outbound statistics of both senders");
            assertEquals(OptionalLong.of(10), cameraStats.framesEncoded());
            assertEquals(OptionalLong.of(1), cameraStats.keyFramesEncoded());
            assertEquals(OptionalLong.of(0), cameraStats.framesSent());
            assertEquals(OptionalLong.empty(), relayStats.framesEncoded(), "a forwarded track encodes nothing");
            assertEquals(OptionalLong.empty(), relayStats.keyFramesEncoded());
        }
    }
}
