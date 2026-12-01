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
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A video codec Parley has no payload format for travels in the opaque passthrough format ([Configuration] lets an
/// application list any format Parley packetizes, and that format packetizes any video codec). Its payload tells
/// nothing about key frames, so a forwarder must not wait for one: the resolver documents that a packet of a codec
/// whose payload format is unknown is a switch point. A forwarder that asks the passthrough format, which answers
/// that no payload is a key frame, never finds a switch point and forwards nothing.
@DisplayName("a forwarded source of an opaque video codec is forwarded")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ForwardedOpaqueCodecSwitchPointTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final Codec CUSTOM = Codec.of("video/x-custom", 90000);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .codecs(List.of(Codec.opus(), CUSTOM))
                .build());
    }

    @Test
    @DisplayName("forwards the frames of a codec the passthrough format carries")
    void opaqueCodec() throws Exception {
        try (var sfu = peer(RemoteTrackMode.JITTER_BUFFERED); var subscriber = peer(RemoteTrackMode.RAW_PACKETS)) {
            var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            sfu.addTrack(forwarded, "relay");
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
            for (var frame = 0; frame < 60; frame++) {
                var payload = new byte[300];
                Arrays.fill(payload, (byte) frame);
                var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(600)).payloadType(110)
                        .ssrc(6666).sequence(100 + frame).timestamp(3000L * frame).marker(true)
                        .payload(ByteBuffer.wrap(payload)).finish());
                forwarded.write(new RemoteTrack.Packet(packet, Optional.empty(), 0, Optional.of(CUSTOM), Map.of(),
                        true));
                Thread.sleep(5);
            }
            Thread.sleep(1000);
            var outbound = sfu.getStats().all(OutboundRtpStreamStats.class).stream()
                    .filter(stats -> stats.kind() == MediaKind.VIDEO).findFirst().orElseThrow();
            assertTrue(outbound.packetsSent() >= 59, "packets forwarded: " + outbound);
        }
    }
}
