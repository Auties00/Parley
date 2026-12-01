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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An SFU's subscriber section is put on hold (`recvonly`) and resumed (`sendrecv`) by two renegotiations while the
/// publisher keeps sending: the packets the forwarded track gets while the sender does not send never reach the
/// subscriber. When the sender sends again (the stream continues on the same SSRC, with its forwarder, rewriter and
/// picture id state carried over), the forwarder still names the publisher's source as the one it forwards, so it
/// resumes with whatever packet comes next: delta frames referring to pictures the subscriber never got, until the
/// key frame the resume asks for arrives. The forwarder must hold the source back until a key frame, as it does for
/// a track detached and attached again (`ReattachedForwardedTrackSwitchPointTest`), a track disabled and enabled
/// again (`ReenabledForwardedTrackSwitchPointTest`), or a layer `setParameters` held inactive
/// (`InactiveForwardedGapTest`). A key frame from before the hold, repeated upstream, is no such point: the pictures
/// written during the hold are still missing.
@DisplayName("forwarded packets after a held subscriber section is resumed")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class ResumedForwardedTrackSwitchPointTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final int PACKETS_PER_FRAME = 2;
    /// The frames written before the hold, during it, and after the resume.
    private static final int BEFORE = 40;
    private static final int HELD = 20;
    private static final int AFTER = 60;
    /// The frame after the resume that is the next key frame, the publisher's answer to the request.
    private static final int RESUME_KEY = BEFORE + HELD + 10;
    /// The sequence numbers a publisher spends during a 10-minute hold at 100 packets a second, a quarter of the
    /// sequence circle short of a wrap.
    private static final int LONG_HOLD_PACKETS = 60000;

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws Exception {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    /// {@return packet `index` of frame `frame` of the source, with a VP8 descriptor carrying a 15-bit picture id; the
    /// frames from the hold on come `heldPackets` sequence numbers later, and their timestamps the 90 kHz ticks those
    /// packets take at 100 packets a second}
    private static RtpPacket packet(int frame, int index, int heldPackets) throws Exception {
        var pictureId = 1000 + frame;
        var payload = ByteBuffer.allocate(200);
        payload.put((byte) (0x80 | (index == 0 ? 0x10 : 0))).put((byte) 0x80)
                .put((byte) (0x80 | pictureId >>> 8)).put((byte) pictureId);
        if (index == 0) {
            if (frame == 0 || frame == RESUME_KEY) {
                // a key frame: frame tag, start code and a 640x480 size
                payload.put(new byte[]{0x10, 0x02, 0x00, (byte) 0x9D, 0x01, 0x2A, (byte) 0x80, 0x02, (byte) 0xE0,
                        0x01});
            } else {
                payload.put(new byte[]{0x11, 0x02, 0x00});
            }
        }
        payload.position(payload.capacity()).flip();
        var shift = frame >= BEFORE ? heldPackets : 0;
        var sequence = (3000 + frame * PACKETS_PER_FRAME + index + shift) & 0xFFFF;
        var timestamp = (3000L * frame + 900L * shift) & 0xFFFFFFFFL;
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(300)).payloadType(45).ssrc(4444)
                .sequence(sequence).timestamp(timestamp).marker(index == PACKETS_PER_FRAME - 1)
                .payload(payload).finish());
    }

    private static void write(LocalForwardedTrack track, int from, int to) throws Exception {
        write(track, from, to, 0);
    }

    private static void write(LocalForwardedTrack track, int from, int to, int heldPackets) throws Exception {
        for (var frame = from; frame < to; frame++) {
            for (var index = 0; index < PACKETS_PER_FRAME; index++) {
                track.write(new RemoteTrack.Packet(packet(frame, index, heldPackets), Optional.empty(), 0,
                        Optional.of(Codec.vp8()), Map.of(), true));
            }
            Thread.sleep(10);
        }
    }

    private static void awaitSending(LocalForwardedTrack track, boolean sending) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (track.isSending() != sending && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(sending, track.isSending(), "the SFU's sender sends: " + sending);
    }

    /// Writes the frames before the hold and during it, then resumes the section and lets `afterResume` write.
    private static OutboundRtpStreamStats holdAndResume(int heldPackets, AfterResume afterResume) throws Exception {
        try (var sfu = peer(RemoteTrackMode.JITTER_BUFFERED); var subscriber = peer(RemoteTrackMode.RAW_PACKETS)) {
            var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            sfu.addTrack(forwarded, "relay");
            negotiate(sfu, subscriber);
            assertTrue(sfu.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(subscriber.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            awaitSending(forwarded, true);
            write(forwarded, 0, BEFORE);
            var transceiver = sfu.getTransceivers().getFirst();
            transceiver.setDirection(TransceiverDirection.RECVONLY);
            negotiate(sfu, subscriber);
            awaitSending(forwarded, false);
            // the publisher goes on sending while the subscriber's section is on hold
            write(forwarded, BEFORE, BEFORE + HELD, heldPackets);
            transceiver.setDirection(TransceiverDirection.SENDRECV);
            negotiate(sfu, subscriber);
            awaitSending(forwarded, true);
            afterResume.write(forwarded);
            // a NACK of a gap would follow within a few round trips of loopback
            Thread.sleep(1500);
            return sfu.getStats().all(OutboundRtpStreamStats.class).getFirst();
        }
    }

    @FunctionalInterface
    private interface AfterResume {
        void write(LocalForwardedTrack track) throws Exception;
    }

    @Test
    @DisplayName("leave no sequence gap the subscriber NACKs, and resume on a key frame")
    void heldThenResumed() throws Exception {
        var outbound = holdAndResume(0, track -> write(track, BEFORE + HELD, BEFORE + HELD + AFTER));
        assertEquals(0, outbound.nackCount(), "the subscriber NACKed packets the SFU never sent: " + outbound);
        assertEquals(BEFORE + (BEFORE + HELD + AFTER - RESUME_KEY), outbound.framesSent().orElseThrow(),
                "the delta frames written after the resume, before the next key frame, are held back: " + outbound);
    }

    @Test
    @DisplayName("do not resume on a repeated key frame sent before the hold")
    void repeatedKeyFrame() throws Exception {
        var outbound = holdAndResume(0, track -> {
            // the key frame the subscriber got before the hold, repeated upstream, then the publisher's new frames
            write(track, 0, 1);
            write(track, BEFORE + HELD, BEFORE + HELD + AFTER);
        });
        assertEquals(0, outbound.nackCount(), "the subscriber NACKed packets the SFU never sent: " + outbound);
        assertEquals(BEFORE + (BEFORE + HELD + AFTER - RESUME_KEY), outbound.framesSent().orElseThrow(),
                "the repeated key frame and the delta frames after it, before the next key frame, are held back: "
                        + outbound);
    }

    @Test
    @DisplayName("resume on the next key frame after a hold that spent most of the sequence circle")
    void longHold() throws Exception {
        var outbound = holdAndResume(LONG_HOLD_PACKETS,
                track -> write(track, BEFORE + HELD, BEFORE + HELD + AFTER, LONG_HOLD_PACKETS));
        assertEquals(0, outbound.nackCount(), "the subscriber NACKed packets the SFU never sent: " + outbound);
        assertEquals(BEFORE + (BEFORE + HELD + AFTER - RESUME_KEY), outbound.framesSent().orElseThrow(),
                "the frames from the next key frame on are forwarded: " + outbound);
    }
}
