package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The retransmission counters of a loss-free loopback video call: the sender's bandwidth probes are RTX copies of
/// packets the receiver already has, which the sender does not count as retransmissions and the receiver does.
@DisplayName("retransmission counters under RTX probe padding")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class RtxProbeRetransmissionCountTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("inbound retransmittedPacketsReceived matches outbound retransmittedPacketsSent when nothing is lost")
    void probesAreNotRetransmissions() throws Exception {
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
            for (var index = 0; index < 100; index++) {
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x10, 1, 0, 1, 2, 3}),
                        index * 3000L, index % 30 == 0).withCodec(Codec.vp8()));
                Thread.sleep(33);
            }
            Thread.sleep(1500);
            var outbound = sender.getStats().all(OutboundRtpStreamStats.class).getFirst();
            var inbound = receiver.getStats().all(InboundRtpStreamStats.class).getFirst();
            assertEquals(0, inbound.packetsLost(), "the loopback loses nothing");
            assertEquals(0, inbound.nackCount(), "nothing was NACKed");
            assertEquals(0, outbound.retransmittedPacketsSent(), "the sender retransmitted nothing");
            assertEquals(outbound.retransmittedPacketsSent(), inbound.retransmittedPacketsReceived(),
                    "retransmitted packets received out of " + inbound.packetsReceived());
        }
    }
}
