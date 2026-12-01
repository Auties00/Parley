package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicInteger;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The delivery of a `RAW_PACKETS` receive stream: each packet reaches the track with the codec of its payload
/// type, and a sequence number spent on FEC or padding carries the payload type of the media last received, never
/// that of an RTX, FEC or telephone event packet. `RawDeliveryBenchmark` guards its allocation.
@DisplayName("RAW_PACKETS delivery")
class RawPacketDeliveryTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final long SSRC = 0x11223344L;

    private static RtpPacket packet(int payloadType, int sequence) {
        var buffer = ByteBuffer.allocate(16);
        buffer.put((byte) 0x80).put((byte) payloadType).putShort((short) sequence).putInt(3000).putInt((int) SSRC)
                .putInt(0x01020304);
        try {
            return RtpPacket.parse(buffer.flip());
        } catch (RtpFormatException exception) {
            throw new AssertionError(exception);
        }
    }

    @Test
    @DisplayName("names each packet's codec and keeps the media payload type for packets without media")
    void classification() throws InterruptedException {
        var pc = peer().pc();
        try {
            var receiver = pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                    .direction(TransceiverDirection.RECVONLY)
                    .remoteTrackMode(RemoteTrackMode.RAW_PACKETS)
                    .build()).receiver();
            var vp8 = Codec.vp8();
            var h264 = Codec.h264();
            var rtx = Codec.of("video/rtx", 90_000).withFormatParameters(Map.of("apt", "96"));
            var ulpfec = Codec.of("video/ulpfec", 90_000);
            var payloadType = new AtomicInteger(96);
            var delivery = new RawPacketDelivery(receiver, Optional.of("h"),
                    Map.of(96, vp8, 97, rtx, 102, h264, 127, ulpfec, 200, vp8), Map.of(), -1, -1, -1,
                    payloadType, new TransportBackend.SourceTracker(), MonotonicClock.system(),
                    OptionalLong.empty(), 96);
            // no SSRC known yet: an empty sequence number has no stream to stand for
            delivery.emptySequence(1);
            delivery.packet(packet(102, 2));
            delivery.packet(packet(97, 3));
            delivery.emptySequence(4);
            delivery.packet(packet(127, 5));
            delivery.packet(packet(100, 6));
            delivery.emptySequence(7);
            try (var packets = receiver.track().packets()) {
                var first = packets.next(TIMEOUT).orElseThrow();
                assertEquals(2, first.packet().sequence());
                assertEquals(Optional.of(h264), first.codec());
                assertEquals(Optional.of("h"), first.rid());
                assertTrue(first.media());
                assertEquals(Optional.of(rtx), packets.next(TIMEOUT).orElseThrow().codec());
                var gap = packets.next(TIMEOUT).orElseThrow();
                assertFalse(gap.media());
                assertEquals(4, gap.packet().sequence());
                assertEquals(SSRC, gap.packet().ssrc());
                assertEquals(102, gap.packet().payloadType(), "an RTX packet is not the media's payload type");
                assertEquals(Optional.of(ulpfec), packets.next(TIMEOUT).orElseThrow().codec());
                assertEquals(Optional.empty(), packets.next(TIMEOUT).orElseThrow().codec(),
                        "a payload type the section did not negotiate has no codec");
                var last = packets.next(TIMEOUT).orElseThrow();
                assertFalse(last.media());
                assertEquals(102, last.packet().payloadType(), "neither FEC nor an unknown payload type is media");
                assertEquals(100, payloadType.get(), "the statistics name the payload type of the last packet");
            }
        } finally {
            pc.close();
        }
    }
}
