package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A Parley sender whose section stops sending (a renegotiation to `recvonly`) says goodbye with an RTCP BYE, and
/// when it sends again it "starts a stream again on the same SSRC" continuing the old sequence numbers
/// (`TransportBackend.wireSending`). The Parley receiver on the other side must NACK the losses of the resumed
/// stream, as it did before the pause: a source heard again after its BYE is a member again (RFC 3550 section 6.2.1).
@DisplayName("NACKs for a Parley sender that resumes after a pause")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class NackAfterPausedSenderResumesTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    /// {@return the one-packet VP8 frame `frame` of the source, a key frame when asked}
    private static RtpPacket packet(int frame, boolean key) throws Exception {
        var payload = ByteBuffer.allocate(200);
        var pictureId = 1000 + frame;
        payload.put((byte) 0x90).put((byte) 0x80).put((byte) (0x80 | pictureId >>> 8)).put((byte) pictureId);
        if (key) {
            payload.put(new byte[]{0x10, 0x02, 0x00, (byte) 0x9D, 0x01, 0x2A, (byte) 0x80, 0x02, (byte) 0xE0, 0x01});
        } else {
            payload.put(new byte[]{0x11, 0x02, 0x00});
        }
        payload.position(payload.capacity()).flip();
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(300)).payloadType(45).ssrc(4444)
                .sequence(3000 + frame).timestamp(3000L * frame).marker(true).payload(payload).finish());
    }

    /// Forwards frames `from` to `to` exclusive, leaving out the source packet of frame `lost`, whose gap the
    /// receiver NACKs.
    private static void write(LocalForwardedTrack track, int from, int to, int lost, int key) throws Exception {
        for (var frame = from; frame < to; frame++) {
            if (frame != lost) {
                track.write(new RemoteTrack.Packet(packet(frame, frame == key), Optional.empty(), 0,
                        Optional.of(Codec.vp8()), Map.of(), true));
            }
            Thread.sleep(10);
        }
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws Exception {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    private static long nacks(PeerConnection sender) {
        return sender.getStats().all(OutboundRtpStreamStats.class).stream()
                .mapToLong(OutboundRtpStreamStats::nackCount).sum();
    }

    @Test
    @DisplayName("the receiver NACKs a loss of the resumed stream")
    void nackedAfterResume() throws Exception {
        try (var sender = peer(RemoteTrackMode.JITTER_BUFFERED); var receiver = peer(RemoteTrackMode.RAW_PACKETS)) {
            var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            sender.addTrack(forwarded, "relay");
            negotiate(sender, receiver);
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(receiver.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!forwarded.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            write(forwarded, 0, 40, 20, 0);
            Thread.sleep(1_000);
            var beforePause = nacks(sender);
            assertTrue(beforePause > 0, "the receiver did not NACK the loss before the pause: "
                    + sender.getStats().all(OutboundRtpStreamStats.class) + " / "
                    + receiver.getStats().all(com.github.auties00.parley.stats.InboundRtpStreamStats.class));

            // the sender's section stops sending, and sends again
            var transceiver = sender.getTransceivers().getFirst();
            transceiver.setDirection(TransceiverDirection.RECVONLY);
            negotiate(sender, receiver);
            Thread.sleep(500);
            transceiver.setDirection(TransceiverDirection.SENDRECV);
            negotiate(sender, receiver);
            deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!forwarded.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var beforeLoss = nacks(sender);
            write(forwarded, 40, 100, 70, 40);
            Thread.sleep(1_500);
            var afterLoss = nacks(sender);
            assertTrue(afterLoss > beforeLoss, "the receiver sent no NACK for the loss of the resumed stream (NACKs"
                    + " before the pause " + beforePause + ", after the resume " + beforeLoss + ", after the loss "
                    + afterLoss + "); the receiver's inbound statistics: "
                    + receiver.getStats().all(com.github.auties00.parley.stats.InboundRtpStreamStats.class));
        }
    }
}
