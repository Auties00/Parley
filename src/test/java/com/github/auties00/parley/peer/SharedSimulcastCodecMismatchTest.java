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
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A track fanned out to two connections sends every encoding with the codec of the first sender that negotiated
/// one; a sender that negotiated another codec for the encoding takes none of the track's frames for it (the
/// "Several senders" section of `LocalTrack`), since its peer could not decode them. A frame written without an RTP
/// stream id goes to the first encoding of a simulcast sender, so the exclusion is decided under that encoding's id.
@DisplayName("a frame without an RTP stream id on a track shared by simulcast senders of different codecs")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class SharedSimulcastCodecMismatchTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(List<Codec> codecs, RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .codecs(codecs)
                .remoteTrackMode(mode)
                .build());
    }

    private static void connect(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
        assertTrue(offerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
    }

    @Test
    @DisplayName("is not sent by the sender whose first layer negotiated another codec")
    void mismatchedSenderTakesNothing() throws Exception {
        var vp8 = List.of(Codec.vp8());
        var vp9 = List.of(Codec.vp9());
        var a1 = peer(vp8, RemoteTrackMode.JITTER_BUFFERED);
        var b1 = peer(vp8, RemoteTrackMode.RAW_PACKETS);
        var a2 = peer(vp9, RemoteTrackMode.JITTER_BUFFERED);
        var b2 = peer(vp9, RemoteTrackMode.RAW_PACKETS);
        var track = LocalTrack.video("shared");
        try {
            var init = TransceiverInit.builder().sendEncodings(List.of(Encoding.ofRid("l")
                    .withScaleResolutionDownBy(2), Encoding.ofRid("h"))).build();
            a1.addTransceiver(track, init);
            connect(a1, b1);
            a2.addTransceiver(track, init);
            connect(a2, b2);
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!track.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            Thread.sleep(500);
            for (var index = 0; index < 60; index++) {
                // a VP8 key frame without metadata or a codec name: sent as whatever codec the layer sends
                var data = new byte[]{0x10, 0x02, 0x00, (byte) 0x9D, 0x01, 0x2A, (byte) 0x80, 0x02, (byte) 0xE0, 0x01};
                track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), index * 3000L, true));
                Thread.sleep(10);
            }
            Thread.sleep(500);
            var sentByVp8 = a1.getStats().all(OutboundRtpStreamStats.class).stream()
                    .mapToLong(stats -> stats.framesSent().orElse(0)).sum();
            var sentByVp9 = a2.getStats().all(OutboundRtpStreamStats.class).stream()
                    .mapToLong(stats -> stats.framesSent().orElse(0)).sum();
            assertTrue(sentByVp8 > 0, "the VP8 connection sends the track's frames");
            assertEquals(0, sentByVp9, "the VP9 connection sent the VP8 track's frames under its VP9 payload type");
        } finally {
            a1.close();
            b1.close();
            a2.close();
            b2.close();
        }
    }
}
