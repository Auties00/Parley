package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A forwarded track sends to a `RAW_PACKETS` subscriber packets whose payload type the publisher did not negotiate
/// (a received packet with media but no codec) or the subscriber did not negotiate (a packet in the sender's
/// numbering): neither goes out, relabelled as the subscriber's first codec, and the numbers they spent are closed so
/// the forwarded packets around them stay contiguous.
@DisplayName("SFU forwarding of unnegotiated payload types")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SfuUnnegotiatedPayloadTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    // no codec of Parley's video capabilities takes 77
    private static final int UNNEGOTIATED = 77;

    private static PeerConnection peer(boolean raw) {
        var builder = Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack());
        if (raw) {
            builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS);
        }
        return PeerConnection.create(builder.build());
    }

    private static RtpPacket vp8Key(int payloadType, int sequence) {
        // a VP8 payload descriptor (start of partition 0) and the start of a 320x240 key frame
        var payload = new byte[]{0x10, 0x50, 0x01, 0x00, (byte) 0x9d, 0x01, 0x2a, 0x40, 0x01, (byte) 0xf0, 0x00};
        try {
            return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(payloadType)
                    .sequence(sequence).timestamp(3000L * sequence).ssrc(1234).marker(true)
                    .payload(ByteBuffer.wrap(payload)).finish());
        } catch (RtpFormatException exception) {
            throw new AssertionError(exception);
        }
    }

    @Test
    @DisplayName("drops a received packet without a codec and a written packet of an unnegotiated type, closing"
            + " their numbers")
    void dropped() throws Exception {
        try (var sfu = peer(false); var subscriber = peer(true)) {
            var relay = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            sfu.addTrack(relay, "relay");
            var tracks = new LinkedBlockingQueue<RemoteTrack>();
            subscriber.addListener(event -> {
                if (event instanceof PeerConnectionEvent.Track track) {
                    tracks.add(track.receiver().track());
                }
            });
            sfu.setLocalDescription(sfu.createOffer());
            assertTrue(sfu.awaitIceGatheringComplete(TIMEOUT));
            subscriber.setRemoteDescription(sfu.localDescription().orElseThrow());
            subscriber.setLocalDescription(subscriber.createAnswer());
            assertTrue(subscriber.awaitIceGatheringComplete(TIMEOUT));
            sfu.setRemoteDescription(subscriber.localDescription().orElseThrow());
            assertTrue(sfu.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var negotiated = sfu.getTransceivers().getFirst().sender().getParameters().codecs();
            assertTrue(negotiated.stream().noneMatch(codec -> codec.payloadType() == UNNEGOTIATED), negotiated
                    .toString());
            var vp8 = negotiated.stream().filter(codec -> codec.codec().name().equalsIgnoreCase("VP8")).findFirst()
                    .orElseThrow();
            var track = tracks.poll(TIMEOUT.toSeconds(), TimeUnit.SECONDS);
            try (var packets = track.packets()) {
                var sequence = 1000;
                for (var index = 0; index < 5; index++) {
                    relay.write(new RemoteTrack.Packet(vp8Key(UNNEGOTIATED, sequence++), Optional.empty(), 0,
                            Optional.of(Codec.vp8()), Map.of(), true));
                }
                for (var index = 0; index < 10; index++) {
                    relay.write(new RemoteTrack.Packet(vp8Key(UNNEGOTIATED, sequence++), Optional.empty(), 0,
                            Optional.empty(), Map.of(), true));
                }
                for (var index = 0; index < 10; index++) {
                    relay.write(vp8Key(UNNEGOTIATED, sequence++));
                }
                for (var index = 0; index < 5; index++) {
                    relay.write(new RemoteTrack.Packet(vp8Key(UNNEGOTIATED, sequence++), Optional.empty(), 0,
                            Optional.of(Codec.vp8()), Map.of(), true));
                }
                // the sender spends numbers on padding too, which arrive without media
                var all = new ArrayList<RemoteTrack.Packet>();
                var deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
                while (System.nanoTime() < deadline) {
                    packets.next(Duration.ofMillis(200)).ifPresent(all::add);
                }
                var received = all.stream().filter(RemoteTrack.Packet::media).toList();
                List<String> types = received.stream().map(packet -> packet.packet().payloadType() + "="
                        + packet.codec().map(Codec::mimeType).orElse("?")).toList();
                assertEquals(10, received.size(), "only the VP8 packets go out: " + types);
                assertTrue(received.stream().allMatch(packet -> packet.packet().payloadType() == vp8.payloadType()),
                        types.toString());
                for (var index = 1; index < all.size(); index++) {
                    assertEquals((all.get(index - 1).packet().sequence() + 1) & 0xFFFF,
                            all.get(index).packet().sequence(), () -> "the dropped packets left a gap: " + all.stream()
                                    .map(packet -> packet.packet().sequence() + (packet.media() ? "" : "e")).toList());
                }
                assertEquals(30, relay.framesWritten());
                assertEquals(20, relay.framesDropped(), "the unnegotiated packets count as dropped");
            }
        }
    }
}
