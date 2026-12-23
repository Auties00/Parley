package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.Packetizer;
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
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// An H.264 frame lost mid-stream: the frames after it start at an inferred packet, known only once the lost numbers
/// are given up, while the key frame that answers the receiver's request starts after a marker and completes at once,
/// with the delta frames that follow it. Those delta frames wait their budget out before the frames of the loss do,
/// and must be released after the key frame rather than dropped for a reference that was still held for release; the
/// receiver, which holds the key frame, asks for none.
@DisplayName("an H.264 stream recovering from a loss at a key frame")
class H264RecoveryKeyFrameTest {
    /// The frames of the stream, a key frame every ten.
    private static final int FRAMES = 30;

    /// The manual time.
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    /// The statistics of the last run's assembler, for the failure messages.
    private String statistics;

    /// The key frame requests.
    private final AtomicInteger keyFrameRequests = new AtomicInteger();

    @Test
    @DisplayName("releases the key frame after the loss and every delta frame that follows it")
    void releasesTheFramesAfterTheKeyFrame() {
        var released = run(Set.of(5));
        var expected = IntStream.range(0, FRAMES).filter(index -> index < 5 || index >= 10).boxed().toList();
        assertEquals(expected, released, "frames released; " + statistics);
        assertEquals(0, keyFrameRequests.get(), "the receiver asked for a key frame it already held");
    }

    @Test
    @DisplayName("drops the frames after a lost key frame until the next one, without holding them")
    void dropsTheFramesAfterALostKeyFrame() {
        var released = run(Set.of(5, 10));
        var expected = IntStream.range(0, FRAMES).filter(index -> index < 5 || index >= 20).boxed().toList();
        assertEquals(expected, released, "frames released; " + statistics);
    }

    @Test
    @DisplayName("releases every frame of a stream without loss")
    void releasesACompleteStream() {
        var released = run(Set.of());
        assertEquals(IntStream.range(0, FRAMES).boxed().toList(), released, "frames released; " + statistics);
        assertEquals(0, keyFrameRequests.get(), "key frames requested");
    }

    /// {@return the indices of the frames an assembler releases from the stream, with every packet of the frames in
    /// `lost` lost, one frame arriving every 33 ms}
    private List<Integer> run(Set<Integer> lost) {
        var sink = new FeedbackSink() {
            @Override
            public void requestKeyFrame() {
                keyFrameRequests.incrementAndGet();
            }

            @Override
            public void requestRetransmission(List<Integer> sequences) {
            }
        };
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.h264()),
                VideoAssemblerConfig.defaults().withClock(now::get).withRetransmissions(false), sink);
        var packetizer = PayloadFormat.of(Codec.h264()).packetizer(PacketizerConfig.defaults());
        var released = new ArrayList<Integer>();
        var sequence = 65_520;
        for (var index = 0; index < FRAMES; index++) {
            var packets = frame(packetizer, index, sequence);
            sequence += packets.size();
            if (!lost.contains(index)) {
                for (var packet : packets) {
                    assembler.insert(packet, now.get());
                }
            }
            drain(assembler, released);
            now.addAndGet(33_000_000L);
            drain(assembler, released);
        }
        for (var step = 0; step < 100; step++) {
            now.addAndGet(33_000_000L);
            drain(assembler, released);
        }
        statistics = assembler.statistics().toString();
        return released;
    }

    /// Moves the frames the assembler releases now into `released`, as frame indices.
    private static void drain(VideoFrameAssembler assembler, List<Integer> released) {
        while (true) {
            var frame = assembler.poll();
            if (frame.isEmpty()) {
                return;
            }
            released.add((int) (frame.get().rtpTimestamp() / 3000));
        }
    }

    /// {@return the packets of frame `index`: a key frame with its parameter sets every ten frames, else a delta
    /// frame of two slices that takes two packets}
    private static List<RtpPacket> frame(Packetizer packetizer, int index, int sequence) {
        var out = new ByteArrayOutputStream();
        var keyFrame = index % 10 == 0;
        if (keyFrame) {
            nal(out, new byte[]{0x67, 0x42, (byte) 0xE0, 0x1F, (byte) 0x8C, 0x68, 0x04});
            nal(out, new byte[]{0x68, (byte) 0xCE, 0x3C, (byte) 0x80});
            // first_mb_in_slice 0, slice_type 7 (I), pic_parameter_set_id 0
            nal(out, slice(2500, 0x65, 0x88, 0x80));
        } else {
            // Two slices too large to share a packet, the second one not starting the picture
            // first_mb_in_slice 0, slice_type 5 (P), pic_parameter_set_id 0; then first_mb_in_slice 1
            nal(out, slice(800, 0x41, 0x9A));
            nal(out, slice(800, 0x41, 0x46, 0x80));
        }
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), index * 3000L, keyFrame)
                .withMetadata(H264FrameMetadata.none());
        return TestPackets.packets(packetizer.packetize(frame), 96, sequence & 0xFFFF, index * 3000L);
    }

    /// {@return a slice NAL unit of a length, starting with the given bytes (the NAL unit header, then the slice
    /// header) and filled with `0x55`}
    private static byte[] slice(int length, int... start) {
        var nal = new byte[length];
        Arrays.fill(nal, (byte) 0x55);
        for (var index = 0; index < start.length; index++) {
            nal[index] = (byte) start[index];
        }
        return nal;
    }

    /// Writes a NAL unit after a start code.
    private static void nal(ByteArrayOutputStream out, byte[] nal) {
        out.writeBytes(new byte[]{0, 0, 0, 1});
        out.writeBytes(nal);
    }
}
