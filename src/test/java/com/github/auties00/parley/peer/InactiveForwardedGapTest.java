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

/// An SFU's forwarded sender whose encoding `setParameters` holds inactive leaves the packets written meanwhile out
/// on purpose; like a packet the application drops, each must leave no sequence gap, since the subscriber would
/// NACK numbers the stream never sent and its history cannot serve. Once the encoding is active again, the source is
/// held back until a key frame, since the subscriber never got the pictures the next ones reference.
@DisplayName("forwarded packets written while the encoding is inactive")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class InactiveForwardedGapTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final int FRAMES = 120;
    private static final int PACKETS_PER_FRAME = 2;
    private static final int[] PATTERN = {0, 0, 0, 0};
    /// The frame after the reactivation that is a key frame.
    private static final int RESUME = 2 * FRAMES / 3 + 4;

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    /// {@return packet `index` of frame `frame` of the source, with a VP8 descriptor carrying a 15-bit picture id, a
    /// `TL0PICIDX` and the temporal layer}
    private static RtpPacket packet(int frame, int index) throws Exception {
        var temporal = PATTERN[frame % PATTERN.length];
        var tl0 = frame / PATTERN.length;
        var pictureId = 1000 + frame;
        var payload = ByteBuffer.allocate(200);
        payload.put((byte) (0x80 | (index == 0 ? 0x10 : 0))).put((byte) 0xE0)
                .put((byte) (0x80 | pictureId >>> 8)).put((byte) pictureId).put((byte) tl0)
                .put((byte) (temporal << 6 | (temporal > 0 ? 0x20 : 0)));
        if (index == 0) {
            if (frame == 0 || frame == RESUME) {
                // A key frame: frame tag, start code and a 640x480 size
                payload.put(new byte[]{0x10, 0x02, 0x00, (byte) 0x9D, 0x01, 0x2A, (byte) 0x80, 0x02, (byte) 0xE0,
                        0x01});
            } else {
                payload.put(new byte[]{0x11, 0x02, 0x00});
            }
        }
        payload.position(payload.capacity()).flip();
        var sequence = 3000 + frame * PACKETS_PER_FRAME + index;
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(300)).payloadType(45).ssrc(4444)
                .sequence(sequence).timestamp(3000L * frame).marker(index == PACKETS_PER_FRAME - 1)
                .payload(payload).finish());
    }

    private static void setActive(RtpSender sender, boolean active) {
        var parameters = sender.getParameters();
        sender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                .map(encoding -> encoding.withActive(active)).toList()));
    }

    @Test
    @DisplayName("leave no sequence gap the subscriber NACKs, and resume on a key frame")
    void inactiveThenActive() throws Exception {
        try (var sfu = peer(RemoteTrackMode.JITTER_BUFFERED); var subscriber = peer(RemoteTrackMode.RAW_PACKETS)) {
            var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            var sender = sfu.addTrack(forwarded, "relay");
            sfu.setLocalDescription(sfu.createOffer());
            assertTrue(sfu.awaitIceGatheringComplete(TIMEOUT));
            subscriber.setRemoteDescription(sfu.localDescription().orElseThrow());
            subscriber.setLocalDescription(subscriber.createAnswer());
            assertTrue(subscriber.awaitIceGatheringComplete(TIMEOUT));
            sfu.setRemoteDescription(subscriber.localDescription().orElseThrow());
            assertTrue(sfu.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(subscriber.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!forwarded.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(forwarded.isSending(), "the SFU's sender is negotiated to send");
            for (var frame = 0; frame < FRAMES; frame++) {
                if (frame == FRAMES / 3) {
                    setActive(sender, false);
                } else if (frame == 2 * FRAMES / 3) {
                    setActive(sender, true);
                }
                for (var index = 0; index < PACKETS_PER_FRAME; index++) {
                    forwarded.write(new RemoteTrack.Packet(packet(frame, index), Optional.empty(), 0,
                            Optional.of(Codec.vp8()), Map.of(), true));
                }
                Thread.sleep(10);
            }
            // A NACK of a gap would follow within a few round trips of loopback
            Thread.sleep(1500);
            var outbound = sfu.getStats().all(OutboundRtpStreamStats.class).getFirst();
            assertEquals(0, outbound.nackCount(), "the subscriber NACKed packets the SFU never sent: " + outbound);
            assertEquals(FRAMES / 3 + FRAMES - RESUME, outbound.framesSent().orElseThrow(),
                    "the frames before the key frame that follows the reactivation are held back: " + outbound);
        }
    }
}
