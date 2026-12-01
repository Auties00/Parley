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

/// The byte counters of a loss-free loopback video call with RTX: webrtc-stats defines `headerBytesReceived +
/// bytesReceived` as the bytes received as payload over the transport, and `headerBytesSent + bytesSent` likewise for
/// the sender, so with every packet delivered the two sums are equal. Each RTX packet's two-byte original sequence
/// number is counted by the sender and by neither receiver counter.
@DisplayName("byte counters of RTX packets")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class RtxRepairPayloadBytesTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("the receiver's header and payload bytes add up to the sender's when every packet arrives")
    void bytesAddUp() throws Exception {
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
            // Waits for the packets still in flight, which a loaded host delays past any fixed pause
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            OutboundRtpStreamStats outbound;
            InboundRtpStreamStats inbound;
            do {
                Thread.sleep(250);
                outbound = sender.getStats().all(OutboundRtpStreamStats.class).getFirst();
                inbound = receiver.getStats().all(InboundRtpStreamStats.class).getFirst();
            } while (outbound.packetsSent() != inbound.packetsReceived() && System.nanoTime() < deadline);
            assertEquals(0, inbound.packetsLost(), "the loopback loses nothing");
            assertEquals(outbound.packetsSent(), inbound.packetsReceived(), "every packet arrived");
            // Each of the 100 frames is one packet; the rest are the sender's RTX probe copies, which are not
            // retransmissions of NACKed packets and so stay out of retransmittedPacketsReceived
            assertTrue(inbound.packetsReceived() > 100, "RTX packets were received");
            assertEquals(outbound.headerBytesSent() + outbound.bytesSent(),
                    inbound.headerBytesReceived() + inbound.bytesReceived(),
                    "sent " + outbound.headerBytesSent() + "+" + outbound.bytesSent() + ", received "
                            + inbound.headerBytesReceived() + "+" + inbound.bytesReceived() + " over "
                            + inbound.packetsReceived() + " packets");
        }
    }
}
