package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An SFU (a Parley connection with a forwarded track) thins an L1T3 VP8 stream to its two lower temporal layers for
/// a subscriber over loopback, dropping every packet of temporal layer 2 through the track: the subscriber receives
/// consecutive sequence numbers and picture ids, so it has nothing to NACK.
@DisplayName("SFU temporal layer dropping")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SfuLayerDropTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    /// The frames the publisher-side source sends.
    private static final int FRAMES = 120;
    /// The packets of each frame.
    private static final int PACKETS_PER_FRAME = 2;
    /// The temporal layer of each frame of the L1T3 pattern.
    private static final int[] PATTERN = {0, 2, 1, 2};

    /// {@return a connection gathering loopback UDP candidates only}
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
            if (frame == 0) {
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

    @Test
    @DisplayName("forwards the lower temporal layers with no sequence or picture id gap and no NACK")
    void dropTopLayer() throws Exception {
        try (var sfu = peer(RemoteTrackMode.JITTER_BUFFERED); var subscriber = peer(RemoteTrackMode.RAW_PACKETS)) {
            var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            sfu.addTrack(forwarded, "relay");
            var tracks = subscriber.events();
            sfu.setLocalDescription(sfu.createOffer());
            assertTrue(sfu.awaitIceGatheringComplete(TIMEOUT));
            subscriber.setRemoteDescription(sfu.localDescription().orElseThrow());
            subscriber.setLocalDescription(subscriber.createAnswer());
            assertTrue(subscriber.awaitIceGatheringComplete(TIMEOUT));
            sfu.setRemoteDescription(subscriber.localDescription().orElseThrow());
            assertTrue(sfu.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(subscriber.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            RemoteTrack remote = null;
            try (tracks) {
                while (remote == null) {
                    if (tracks.next(TIMEOUT).orElseThrow() instanceof PeerConnectionEvent.Track track) {
                        remote = track.receiver().track();
                    }
                }
            }
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!forwarded.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(forwarded.isSending(), "the SFU's sender is negotiated to send");
            var expected = FRAMES / 2 * PACKETS_PER_FRAME;
            var sequences = java.util.Collections.synchronizedList(new ArrayList<Integer>());
            var pictureIds = java.util.Collections.synchronizedList(new ArrayList<Integer>());
            var stream = remote.packets();
            var reader = Thread.ofVirtual().start(() -> {
                try (stream) {
                    while (sequences.size() < expected) {
                        var next = stream.next(TIMEOUT);
                        if (next.isEmpty()) {
                            return;
                        }
                        if (!next.get().media()) {
                            // the sequence number of a repair packet, which the subscriber consumed
                            continue;
                        }
                        var received = next.get().packet();
                        var payload = received.payload();
                        pictureIds.add((payload.get(payload.position() + 2) & 0x7F) << 8
                                | payload.get(payload.position() + 3) & 0xFF);
                        sequences.add(received.sequence());
                    }
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                } catch (java.util.NoSuchElementException ended) {
                    // The stream ended when the test closed it
                }
            });
            for (var frame = 0; frame < FRAMES; frame++) {
                var drop = PATTERN[frame % PATTERN.length] == 2;
                for (var index = 0; index < PACKETS_PER_FRAME; index++) {
                    var packet = new RemoteTrack.Packet(packet(frame, index), Optional.empty(), 0,
                            Optional.of(Codec.vp8()), Map.of(), true);
                    if (drop) {
                        forwarded.drop(packet);
                    } else {
                        forwarded.write(packet);
                    }
                }
                Thread.sleep(10);
            }
            reader.join(TIMEOUT.toMillis());
            // A NACK of a gap would follow within a few round trips of loopback
            Thread.sleep(500);
            assertEquals(expected, sequences.size(), "packets received: " + sequences);
            var sorted = new ArrayList<>(sequences);
            sorted.sort((first, second) -> (short) (first - second));
            for (var index = 1; index < sorted.size(); index++) {
                // The only numbers between two media packets are the ULPFEC packet after a frame's last one
                var step = (sorted.get(index) - sorted.get(index - 1)) & 0xFFFF;
                assertTrue(step == 1 || step == 2 && index % PACKETS_PER_FRAME == 0,
                        "no gap but the repair packets: " + sorted);
            }
            var pictures = new ArrayList<>(pictureIds.stream().distinct().sorted().toList());
            for (var index = 1; index < pictures.size(); index++) {
                assertEquals(pictures.get(index - 1) + 1, (int) pictures.get(index),
                        "consecutive picture ids: " + pictures);
            }
            assertEquals(FRAMES / 2, pictures.size());
            List<OutboundRtpStreamStats> outbound = sfu.getStats().all(OutboundRtpStreamStats.class);
            assertTrue(outbound.stream().allMatch(stats -> stats.nackCount() == 0), "NACKs the SFU got: "
                    + outbound);
            List<InboundRtpStreamStats> inbound = subscriber.getStats().all(InboundRtpStreamStats.class);
            assertTrue(inbound.stream().allMatch(stats -> stats.nackCount() == 0 && stats.packetsLost() == 0),
                    "NACKs the subscriber sent and packets it lost: " + inbound);
        }
    }
}
