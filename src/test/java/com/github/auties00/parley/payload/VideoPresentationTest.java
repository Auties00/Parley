package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.rtp.extension.ColorSpace;
import com.github.auties00.parley.rtp.extension.VideoContentType;
import com.github.auties00.parley.rtp.extension.VideoOrientation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.github.auties00.parley.payload.TestPackets.bytes;
import static com.github.auties00.parley.payload.TestPackets.packet;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the video presentation a depacketizer reads from the orientation (id 3), color space (id 4) and content
/// type (id 5) header extensions of a frame's last packet.
@DisplayName("video presentation")
class VideoPresentationTest {
    private static final DepacketizerConfig CONFIG = DepacketizerConfig.none().withVideoOrientationExtensionId(3)
            .withColorSpaceExtensionId(4).withVideoContentTypeExtensionId(5);

    @Test
    @DisplayName("reads the last packet's values and keeps them for the frames that carry none")
    void readsAndKeeps() throws PayloadFormatException {
        var depacketizer = new Vp8Format(Codec.vp8()).depacketizer(CONFIG);
        var first = frame(depacketizer, 0, Map.of(3, new byte[]{0x0D}, 5, new byte[]{1},
                4, new byte[]{9, 16, 9, 0x25}));
        var expected = new VideoPresentation(Optional.of(new VideoOrientation(true, true, 90)),
                Optional.of(new ColorSpace(9, 16, 9, 2, 1, 1, Optional.empty())),
                Optional.of(new VideoContentType(VideoContentType.SCREENSHARE)));
        assertEquals(expected, first.presentation());
        var second = frame(depacketizer, 3000, Map.of());
        assertEquals(expected, second.presentation(), "values stay until the sender signals others");
        var third = frame(depacketizer, 6000, Map.of(3, new byte[]{0x02}));
        assertEquals(Optional.of(new VideoOrientation(false, false, 180)), third.presentation().orientation());
        assertEquals(expected.colorSpace(), third.presentation().colorSpace());
    }

    @Test
    @DisplayName("ignores the values on packets other than the last and leaves streams without the extensions alone")
    void lastPacketOnly() throws PayloadFormatException {
        var depacketizer = new Vp8Format(Codec.vp8()).depacketizer(CONFIG);
        var start = packet(96, false, 1, 0, 1, bytes(0x10, 0, 1), Map.of(3, new byte[]{0x01}), List.of());
        var end = packet(96, true, 2, 0, 1, bytes(0x00, 2), Map.of(), List.of());
        assertEquals(VideoPresentation.none(), TestPackets.assemble(depacketizer, List.of(start, end)).presentation());
        var plain = new Vp8Format(Codec.vp8()).depacketizer(DepacketizerConfig.none());
        assertEquals(VideoPresentation.none(), TestPackets.assemble(plain, List.of(packet(96, true, 3, 0, 1, bytes(0x10, 0, 1),
                Map.of(3, new byte[]{0x01}), List.of()))).presentation());
    }

    @Test
    @DisplayName("keeps the previous color space when a value does not parse")
    void malformedColorSpace() throws PayloadFormatException {
        var depacketizer = new Vp8Format(Codec.vp8()).depacketizer(CONFIG);
        frame(depacketizer, 0, Map.of(4, new byte[]{1, 1, 1, 0x10}));
        var frame = frame(depacketizer, 3000, Map.of(4, new byte[]{1, 2}, 3, new byte[]{0x03}));
        assertEquals(Optional.of(new ColorSpace(1, 1, 1, 1, 0, 0, Optional.empty())), frame.presentation().colorSpace());
        assertEquals(Optional.of(new VideoOrientation(false, false, 270)), frame.presentation().orientation());
    }

    @Test
    @DisplayName("an audio frame has no presentation, and a frame keeps its own through its withers")
    void frameModel() {
        var presentation = VideoPresentation.none().withOrientation(new VideoOrientation(false, false, 90));
        assertThrows(IllegalArgumentException.class, () -> EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(1),
                0, true).withPresentation(presentation));
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(1), 0, true).withPresentation(presentation);
        assertSame(presentation, frame.withData(ByteBuffer.allocate(2)).withCaptureTime(java.time.Instant.EPOCH)
                .withCodec(Codec.vp8()).presentation());
    }

    /// {@return the one-packet VP8 frame at `timestamp` whose packet carries `extensions`, assembled}
    private static EncodedFrame frame(Depacketizer depacketizer, long timestamp, Map<Integer, byte[]> extensions)
            throws PayloadFormatException {
        var sequence = (int) (timestamp / 3000) + 10;
        var packet = packet(96, true, sequence, timestamp, 1, bytes(0x10, 0, 1), new HashMap<>(extensions),
                List.of());
        return TestPackets.assemble(depacketizer, List.of(packet));
    }
}
