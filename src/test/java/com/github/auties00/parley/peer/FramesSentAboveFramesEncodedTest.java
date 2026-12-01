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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A frame is counted in `framesEncoded` when the sender takes it and in `framesSent` once its packets left, so no
/// `outbound-rtp` object can hold more frames sent than encoded, nor more key frames encoded than frames encoded: a
/// report is one snapshot, and an application that subtracts the two to see what is still on its way reads a negative
/// number otherwise.
@DisplayName("outbound-rtp framesSent and framesEncoded of one report")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class FramesSentAboveFramesEncodedTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(RemoteTrackMode.RAW_PACKETS)
                .build());
    }

    @Test
    @DisplayName("never reports more frames sent than encoded while the track writes")
    void sentWithinEncoded() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var camera = LocalTrack.video("cam");
            sender.addTransceiver(camera, TransceiverInit.of(TransceiverDirection.SENDONLY));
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
            assertTrue(camera.isSending(), "the sender is negotiated to send");
            var running = new AtomicBoolean(true);
            // a camera at 200 frames per second, small frames of one packet each
            var writer = Thread.ofPlatform().start(() -> {
                for (var index = 0; running.get(); index++) {
                    camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{
                            (byte) (index % 100 == 0 ? 0x10 : 0x11), 1, 2, 3}), index * 450L, index % 100 == 0)
                            .withCodec(Codec.vp8()));
                    try {
                        Thread.sleep(5);
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
            var inconsistent = new ArrayList<String>();
            var reports = 0;
            try {
                for (; reports < 400; reports++) {
                    for (var outbound : sender.getStats().all(OutboundRtpStreamStats.class)) {
                        var encoded = outbound.framesEncoded().orElseThrow();
                        var sent = outbound.framesSent().orElseThrow();
                        var keyFrames = outbound.keyFramesEncoded().orElseThrow();
                        if (sent > encoded || keyFrames > encoded) {
                            inconsistent.add("report " + reports + ": framesEncoded=" + encoded + " framesSent="
                                    + sent + " keyFramesEncoded=" + keyFrames);
                        }
                    }
                    Thread.sleep(3);
                }
            } finally {
                running.set(false);
                writer.join();
            }
            assertEquals(List.of(), inconsistent, inconsistent.size() + " of " + reports
                    + " reports hold more frames sent than encoded");
        }
    }
}
