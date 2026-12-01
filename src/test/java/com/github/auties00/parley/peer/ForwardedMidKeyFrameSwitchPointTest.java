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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that a forwarder that first sees an H.264 source in the middle of a key frame (it joined while the key
/// frame was in flight, or its first packets were lost upstream) holds the source back until the next key frame
/// starts, rather than starting at a later fragment of the IDR slice and forwarding frames no subscriber can decode.
@DisplayName("a forwarded H.264 source starts at the start of a key frame, not in its middle")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ForwardedMidKeyFrameSwitchPointTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final int FRAMES = 90;
    /// The frame that is the next key frame.
    private static final int NEXT_KEY = 45;

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    /// {@return the payloads of a frame: a key frame is a STAP-A of an SPS and a PPS, then an IDR slice in three FU-A
    /// packets; a delta frame is one non-IDR slice}
    private static List<byte[]> payloads(boolean key) {
        var result = new ArrayList<byte[]>();
        if (key) {
            result.add(new byte[]{0x78, 0x00, 0x04, 0x67, 0x42, (byte) 0xE0, 0x1F, 0x00, 0x03, 0x68, (byte) 0xCE,
                    0x3C});
            var body = new byte[300];
            Arrays.fill(body, (byte) 0x5A);
            for (var fragment = 0; fragment < 3; fragment++) {
                var payload = new byte[2 + body.length];
                payload[0] = 0x7C;
                payload[1] = (byte) ((fragment == 0 ? 0x80 : 0) | (fragment == 2 ? 0x40 : 0) | 5);
                System.arraycopy(body, 0, payload, 2, body.length);
                if (fragment == 0) {
                    // first_mb_in_slice 0, slice type 7, pic_parameter_set_id 0
                    payload[2] = (byte) 0x88;
                }
                result.add(payload);
            }
        } else {
            var payload = new byte[200];
            Arrays.fill(payload, (byte) 0x3A);
            payload[0] = 0x41;
            payload[1] = (byte) 0x9A;
            result.add(payload);
        }
        return result;
    }

    @Test
    @DisplayName("holds the source back past a key frame whose first fragments it never saw")
    void midKeyFrame() throws Exception {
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
            var sequence = 7000;
            for (var frame = 0; frame < FRAMES; frame++) {
                var payloads = payloads(frame == 0 || frame == NEXT_KEY);
                for (var index = 0; index < payloads.size(); index++) {
                    var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(600)).payloadType(102)
                            .ssrc(5555).sequence(sequence++ & 0xFFFF).timestamp(3000L * frame)
                            .marker(index == payloads.size() - 1).payload(ByteBuffer.wrap(payloads.get(index)))
                            .finish());
                    // The forwarder joins the source in the middle of its first key frame: the STAP-A and the first
                    // fragment of the IDR slice went by before it
                    if (frame == 0 && index < 2) {
                        continue;
                    }
                    forwarded.write(new RemoteTrack.Packet(packet, Optional.empty(), 0, Optional.of(Codec.h264()),
                            Map.of(), true));
                }
                Thread.sleep(5);
            }
            Thread.sleep(1000);
            var outbound = sfu.getStats().all(OutboundRtpStreamStats.class).getFirst();
            assertTrue(outbound.packetsSent() > 0, "the SFU forwarded nothing: " + outbound);
            // Frames 0 to NEXT_KEY - 1 cannot be decoded: frame 0 lacks the first fragment of its IDR slice, and the
            // delta frames after it reference it
            assertEquals(FRAMES - NEXT_KEY, outbound.framesSent().orElseThrow(),
                    "the frames forwarded from the middle of a key frame on: " + outbound);
        }
    }
}
