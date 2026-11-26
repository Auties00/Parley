package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.ByteBuffer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The payload size an audio packetizer takes by default: every legal single-frame Opus packet fits whole.
@DisplayName("audio packetizer payload size")
class AudioPacketizerSizeTest {
    /// {@return the audio codecs, each an audio payload format}
    static Stream<Codec> codecs() {
        return Stream.of(Codec.opus(), Codec.pcmu(), Codec.g722(), Codec.of("audio/CN", 8000));
    }

    @ParameterizedTest
    @MethodSource("codecs")
    @DisplayName("the default packetizer of an audio format carries a 1276-byte frame in one payload")
    void largestOpusPacket(Codec codec) {
        var packetizer = PayloadFormat.of(codec).packetizer();
        var payloads = packetizer.packetize(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(1276), 0, false));
        assertEquals(1, payloads.size());
        assertEquals(1276, payloads.getFirst().payload().remaining());
    }

    @Test
    @DisplayName("an audio frame larger than the audio payload size is refused, never split")
    void oversizedRefused() {
        var packetizer = PayloadFormat.of(Codec.opus()).packetizer();
        var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(PacketizerConfig.AUDIO_PAYLOAD_SIZE + 1), 0,
                false);
        assertThrows(IllegalArgumentException.class, () -> packetizer.packetize(frame));
    }

    // The boundaries the AUDIO_PAYLOAD_SIZE doc states: bitrate x duration / 8 bytes for a multi-frame packet.
    @ParameterizedTest(name = "{0} ms at {1} bit/s fits: {2}")
    @CsvSource({
            "20, 510000, true",
            "60, 160000, true",
            "60, 173000, true",
            "60, 174000, false",
            "120, 86000, true",
            "120, 96000, false"
    })
    @DisplayName("a multi-frame Opus packet fits only while bitrate times duration stays within the audio payload size")
    void multiFramePackets(int durationMillis, int bitrate, boolean fits) {
        var size = (int) ((long) bitrate * durationMillis / 8000) + (durationMillis == 20 ? 1 : 0);
        var packetizer = PayloadFormat.of(Codec.opus()).packetizer();
        var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(size), 0, false);
        if (fits) {
            assertDoesNotThrow(() -> packetizer.packetize(frame));
        } else {
            assertThrows(IllegalArgumentException.class, () -> packetizer.packetize(frame));
        }
    }

    @Test
    @DisplayName("the defaults of each kind")
    void defaultsByKind() {
        assertEquals(PacketizerConfig.AUDIO_PAYLOAD_SIZE, PacketizerConfig.defaults(MediaKind.AUDIO).maxPayloadSize());
        assertEquals(PacketizerConfig.DEFAULT_PAYLOAD_SIZE, PacketizerConfig.defaults(MediaKind.VIDEO).maxPayloadSize());
        assertEquals(PacketizerConfig.defaults(), PacketizerConfig.defaults(MediaKind.VIDEO));
    }
}
