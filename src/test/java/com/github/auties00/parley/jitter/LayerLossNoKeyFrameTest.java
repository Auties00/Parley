package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A frame dropped behind a newer decodable frame asks for no key frame, as superseded, but in a layered stream the
/// frames of another layer supersede nothing: when one layer's chain of references breaks, every later frame of that
/// layer is dropped while the other layers keep a newer frame decodable, and the assembler must still ask for the key
/// frame that repairs the broken layer.
///
/// - Spatial layers: a VP9 L2T1 stream in flexible mode (the upper spatial layer frame of each picture references the
///   base layer frame of its picture and the upper layer frame of the previous picture) loses the upper layer frame
///   of one picture for good (the NACKs are never answered). Every later upper layer frame references a frame that
///   was never released, so the full-resolution picture stays frozen until a key frame.
/// - Temporal layers: a VP8 L1T3 stream (RFC 7741, the libvpx pattern of four: TL0, TL2 with `Y`, TL1, TL2) loses
///   one TL2 frame for good. The next TL1 frame, without `Y`, waits for every picture between its earliest reference
///   and itself ([ReferenceFinder]), the lost TL2 frame among them, and is dropped once its wait runs out; every later
///   TL1 frame references the previous one and every later TL2 frame without `Y` the TL1 frame of its group, so they
///   are all dropped: half the frame rate is lost for good, on an otherwise perfect channel, while the TL0 frames and
///   the TL2 frames with `Y` keep a newer frame decodable.
@DisplayName("a layer whose chain of references broke")
class LayerLossNoKeyFrameTest {
    private final AtomicLong now = new AtomicLong(1_000_000_000L);
    private final MonotonicClock clock = now::get;

    /// A sink that counts key frame requests and never answers a NACK.
    private static final class CountingSink implements FeedbackSink {
        private final AtomicLong keyFrameRequests = new AtomicLong();

        @Override
        public void requestKeyFrame() {
            keyFrameRequests.incrementAndGet();
        }

        @Override
        public void requestRetransmission(List<Integer> sequences) {
            // The retransmissions never arrive
        }
    }

    @Test
    @DisplayName("asks for a key frame while the frames of a broken spatial layer are dropped")
    void spatialLayer() {
        var sink = new CountingSink();
        var format = PayloadFormat.of(Codec.vp9());
        var assembler = VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(clock), sink);
        var packetizer = format.packetizer(PacketizerConfig.defaults());
        var sequence = 1000;
        var lostPicture = 11;
        var pictures = 100;
        var upperReleased = 0;
        for (var picture = 0; picture < pictures; picture++) {
            var timestamp = picture * 3000L;
            for (var layer = 0; layer < 2; layer++) {
                var key = picture == 0;
                // The base layer frame of a picture references the previous picture's (P_DIFF 1); the upper layer
                // frame also the base layer frame of its own picture (D)
                var metadata = new Vp9FrameMetadata(OptionalInt.of(picture), 15, OptionalInt.empty(),
                        OptionalInt.of(layer), OptionalInt.of(0), false, layer == 1, !key, false, true,
                        key ? List.of() : List.of(1), Optional.empty(), layer == 1, Optional.empty(),
                        OptionalLong.empty(), List.of());
                var frame = new EncodedFrame(MediaKind.VIDEO, ByteBuffer.wrap(new byte[200]), timestamp,
                        key && layer == 0, Optional.empty(), metadata, Optional.empty(), VideoPresentation.none());
                for (var payload : packetizer.packetize(frame)) {
                    var body = ByteBuffer.allocate(payload.header().remaining() + payload.body().remaining());
                    body.put(payload.header().duplicate()).put(payload.body().duplicate()).flip();
                    var packet = TestPackets.packet(96, payload.marker(), sequence++ & 0xFFFF, timestamp, body);
                    if (picture != lostPicture || layer != 1) {
                        assembler.insert(packet, now.get());
                    }
                }
            }
            now.addAndGet(33_000_000L);
            Optional<EncodedFrame> out;
            while ((out = assembler.poll()).isPresent()) {
                var metadata = (Vp9FrameMetadata) out.get().metadata();
                if (metadata.spatialId().orElse(0) == 1 && out.get().rtpTimestamp() > lostPicture * 3000L) {
                    upperReleased++;
                }
            }
        }
        var statistics = assembler.statistics();
        // About three seconds of upper layer frames after the loss, each dropped after the 300 ms wait budget
        assertTrue(sink.keyFrameRequests.get() > 0, "no key frame request in the " + (pictures - lostPicture) * 33
                + " ms after the loss, while " + statistics.framesDropped() + " frames were dropped and "
                + upperReleased + " upper layer frames after the loss were released");
        assembler.close();
    }

    @Test
    @DisplayName("asks for a key frame while the frames of a broken temporal layer are dropped")
    void temporalLayer() {
        var sink = new CountingSink();
        var format = PayloadFormat.of(Codec.vp8());
        var assembler = VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(clock), sink);
        var packetizer = format.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        // 150 pictures at 30 fps in the libvpx L1T3 pattern of four: TID 0, TID 2 with Y (it references only the
        // TL0 frame), TID 1 without Y, TID 2 without Y; picture 0 the key frame, the TL1 frame after it with Y;
        // TL0PICIDX picture / 4. Picture 21, a TL2 frame no lower layer can reference, is lost for good
        var sequence = 2000;
        var released = new ArrayList<Integer>();
        for (var picture = 0; picture < 150 + 30; picture++) {
            if (picture < 150) {
                var temporal = switch (picture % 4) {
                    case 0 -> 0;
                    case 2 -> 1;
                    default -> 2;
                };
                var metadata = Vp8FrameMetadata.ofTemporalLayer(temporal, picture % 4 == 1 || picture == 2)
                        .withPictureId(picture, picture / 4);
                var data = new byte[150];
                data[0] = (byte) (picture == 0 ? 0x10 : 0x11);
                var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), picture * 3000L, picture == 0)
                        .withMetadata(metadata);
                var payloads = packetizer.packetize(frame);
                if (picture != 21) {
                    for (var packet : TestPackets.packets(payloads, 96, sequence, frame.rtpTimestamp())) {
                        assembler.insert(packet, now.get());
                    }
                }
                sequence += payloads.size();
            }
            now.addAndGet(33_000_000L);
            Optional<EncodedFrame> frame;
            while ((frame = assembler.poll()).isPresent()) {
                released.add(((Vp8FrameMetadata) frame.get().metadata()).pictureId().orElseThrow());
            }
        }
        var tl1After = released.stream().filter(picture -> picture > 21 && picture % 4 == 2).count();
        var statistics = assembler.statistics();
        assertTrue(sink.keyFrameRequests.get() > 0, "no key frame request in the 4 s after the loss of a TL2 frame, "
                + "while " + statistics.framesDropped() + " frames were dropped and " + tl1After + " of the 32 TL1 "
                + "frames after it were released; released pictures " + released.subList(15, 40) + "...");
        assembler.close();
    }
}
