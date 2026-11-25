package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [VideoFrameAssembler#setJitterBufferTarget(Duration)] (the W3C `jitterBufferTarget`, `0..4000` ms, which
/// `RtpReceiver.setJitterBufferTarget` passes to every assembler of a peer connection) holds each frame that long
/// after its first packet arrived, so the released frames waiting for their hand-out time hold the stream's bitrate
/// times the target: a loss-free 8 Mbit/s stream held 4 s, or 16 Mbit/s held 2 s, passes the 3 MB the packet bound
/// allows, and must still be handed out whole rather than trimmed with key frame requests.
@DisplayName("a loss-free high-bitrate stream held for a jitter buffer target")
class JitterBufferTargetDropsFramesTest {
    @ParameterizedTest(name = "{0} kbit/s held {1} ms")
    @CsvSource({"8000, 4000", "16000, 2000"})
    @DisplayName("is handed out whole")
    void handedOutWhole(int kilobits, int targetMillis) {
        var now = new AtomicLong(1_000_000_000L);
        var keyFrameRequests = new AtomicLong();
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock((MonotonicClock) now::get), new FeedbackSink() {
                    @Override
                    public void requestKeyFrame() {
                        keyFrameRequests.incrementAndGet();
                    }

                    @Override
                    public void requestRetransmission(List<Integer> sequences) {
                    }
                });
        assembler.setJitterBufferTarget(Duration.ofMillis(targetMillis));
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults());
        var frameBytes = kilobits * 1000 / 8 / 30;
        var sequence = 0;
        var handedOut = 0;
        // Ten seconds of 30 fps video, one key frame first, nothing lost or reordered
        for (var index = 0; index < 300; index++) {
            var data = new byte[frameBytes];
            data[0] = (byte) (index == 0 ? 0x10 : 0x11);
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), index * 3000L, index == 0)
                    .withMetadata(Vp8FrameMetadata.none().withPictureId(index));
            for (var payload : packetizer.packetize(frame)) {
                assembler.insert(TestPackets.packet(96, payload.marker(), sequence++ & 0xFFFF, frame.rtpTimestamp(),
                        payload.payload()), now.get());
            }
            for (var millis = 0; millis < 33; millis++) {
                while (assembler.poll().isPresent()) {
                    handedOut++;
                }
                now.addAndGet(1_000_000L);
            }
        }
        for (var millis = 0; millis < targetMillis + 1000; millis++) {
            while (assembler.poll().isPresent()) {
                handedOut++;
            }
            now.addAndGet(1_000_000L);
        }
        var statistics = assembler.statistics();
        assertEquals(300, handedOut, "frames handed out; dropped " + statistics.framesDropped()
                + ", key frame requests " + keyFrameRequests.get());
    }
}
