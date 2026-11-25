package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// H.264 packets carry no frame start bit, so the assembler takes the lowest sequence number it has seen as the
/// start of the stream's first frame. When the first packet (the STAP-A with the SPS and PPS of the first key frame)
/// is overtaken by the rest of the frame, the IDR slice alone is no key frame and must wait for it instead of being
/// assembled at once and dropped as undecodable.
@DisplayName("an H.264 stream whose first packet is overtaken")
class H264FirstPacketOvertakenTest {
    private final AtomicLong now = new AtomicLong(1_000_000_000L);
    private final MonotonicClock clock = now::get;

    @Test
    @DisplayName("releases its first key frame with the parameter sets of the overtaken packet")
    void parameterSetsKept() {
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.h264()),
                VideoAssemblerConfig.defaults().withClock(clock), FeedbackSink.NONE);
        var sps = new byte[]{0x67, 0x42, (byte) 0xE0, 0x1F, (byte) 0x8C, 0x68, 0x04};
        var pps = new byte[]{0x68, (byte) 0xCE, 0x3C, (byte) 0x80};
        var idr = new byte[3000];
        Arrays.fill(idr, (byte) 0x55);
        idr[0] = 0x65;
        idr[1] = (byte) 0x88;
        idr[2] = (byte) 0x80;
        var annexB = new ByteArrayOutputStream();
        for (var nal : new byte[][]{sps, pps, idr}) {
            annexB.writeBytes(new byte[]{0, 0, 0, 1});
            annexB.writeBytes(nal);
        }
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(annexB.toByteArray()), 9000, true)
                .withMetadata(H264FrameMetadata.none());
        List<RtpPacket> packets = TestPackets.packets(PayloadFormat.of(Codec.h264())
                .packetizer(PacketizerConfig.defaults().withMaxPayloadSize(1200)).packetize(frame), 96, 500, 9000);
        assertTrue(packets.size() >= 3, packets.size() + " packets");
        // Every packet but the first arrives, then the first, 1 ms later
        for (var packet : packets.subList(1, packets.size())) {
            assembler.insert(packet, now.get());
        }
        var released = new ArrayList<EncodedFrame>();
        assembler.poll().ifPresent(released::add);
        now.addAndGet(1_000_000L);
        assembler.insert(packets.getFirst(), now.get());
        for (var step = 0; step < 100; step++) {
            now.addAndGet(10_000_000L);
            assembler.poll().ifPresent(released::add);
        }
        assertEquals(1, released.size(), "frames released; " + assembler.statistics());
        var bytes = released.getFirst().toByteArray();
        assertTrue(indexOf(bytes, sps) >= 0 && indexOf(bytes, pps) >= 0, "the key frame of " + bytes.length
                + " bytes was released without its SPS and PPS");
        assertTrue(released.getFirst().keyFrame(), "the first frame is not a key frame");
        assertEquals(0, assembler.statistics().keyFrameRequests(), "key frames requested");
    }

    /// {@return where `part` starts in `whole`, or `-1`}
    private static int indexOf(byte[] whole, byte[] part) {
        for (var from = 0; from + part.length <= whole.length; from++) {
            if (Arrays.equals(whole, from, from + part.length, part, 0, part.length)) {
                return from;
            }
        }
        return -1;
    }
}
