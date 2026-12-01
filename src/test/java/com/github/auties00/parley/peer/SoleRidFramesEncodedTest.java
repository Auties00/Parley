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
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A simulcast sender whose peer refused simulcast goes on with its first encoding alone; the frames the track still
/// writes with that encoding's former rid are that encoding's, so its outbound statistics count them as encoded.
@DisplayName("framesEncoded of a simulcast sender the peer collapsed to one encoding")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SoleRidFramesEncodedTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("frames written with the sole encoding's former rid count in framesEncoded")
    void soleRid() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var camera = LocalTrack.video("cam");
            sender.addTransceiver(camera, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("q"), Encoding.ofRid("h"), Encoding.ofRid("f")))
                    .build());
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
            // the peer answered without simulcast: one encoding, without an rid
            assertEquals(1, sender.getSenders().getFirst().getParameters().encodings().size());
            for (var index = 0; index < 10; index++) {
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x10, 0, 0, 1, 2, 3}),
                        index * 3000L, index == 0).withCodec(Codec.vp8()), "q");
            }
            OutboundRtpStreamStats stats = null;
            for (var attempt = 0; attempt < 200; attempt++) {
                stats = sender.getStats().all(OutboundRtpStreamStats.class).stream().findFirst().orElse(null);
                if (stats != null && stats.framesSent().orElse(0) == 10) {
                    break;
                }
                Thread.sleep(10);
            }
            assertTrue(stats != null, "no outbound statistics");
            assertEquals(OptionalLong.of(10), stats.framesSent(), "the frames went out");
            assertEquals(OptionalLong.of(10), stats.framesEncoded(), "framesEncoded misses the frames sent");
            assertEquals(OptionalLong.of(1), stats.keyFramesEncoded());
        }
    }
}
