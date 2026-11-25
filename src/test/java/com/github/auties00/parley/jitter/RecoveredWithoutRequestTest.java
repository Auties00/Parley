package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [VideoAssemblerStatistics#packetsRecovered()] documents "the packets that arrived after the assembler had asked
/// for them". With retransmissions turned off (as the peer connection configures every assembler, its receive streams
/// sending the NACKs), the assembler asks for nothing, yet every packet that merely arrives out of order is counted
/// as recovered.
@DisplayName("a reordered packet the assembler never asked for")
class RecoveredWithoutRequestTest {
    @Test
    @DisplayName("is not counted as recovered when retransmissions are off")
    void notRecovered() {
        var now = new AtomicLong(1_000_000_000L);
        var requested = new ArrayList<Integer>();
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock((MonotonicClock) now::get).withRetransmissions(false),
                new FeedbackSink() {
                    @Override
                    public void requestKeyFrame() {
                    }

                    @Override
                    public void requestRetransmission(List<Integer> sequences) {
                        requested.addAll(sequences);
                    }
                });
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200));
        var sequence = 500;
        var released = 0;
        for (var index = 0; index < 20; index++) {
            var data = new byte[600];
            data[0] = (byte) (index == 0 ? 0x10 : 0x11);
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), index * 3000L, index == 0)
                    .withMetadata(Vp8FrameMetadata.none().withPictureId(100 + index));
            var packets = new ArrayList<RtpPacket>();
            for (var payload : packetizer.packetize(frame)) {
                packets.add(TestPackets.packet(96, payload.marker(), sequence++, frame.rtpTimestamp(),
                        payload.payload()));
            }
            // The network swaps the first two packets of every frame; nothing is lost
            packets.add(0, packets.remove(1));
            for (var packet : packets) {
                assembler.insert(packet, now.get());
                now.addAndGet(1_000_000L);
            }
            now.addAndGet(30_000_000L);
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        var statistics = assembler.statistics();
        assertEquals(20, released);
        assertEquals(List.of(), requested);
        assertEquals(0, statistics.nackCount());
        assertEquals(0, statistics.packetsRecovered(), "packets counted as recovered although none was asked for: "
                + statistics);
    }
}
