package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// An empty frame is no frame of any audio format: an Opus packet is at least one byte (RFC 6716 section 3.4, R1), a
/// G.711 payload carries one byte per sample and a comfort noise payload at least its noise level byte, so the audio
/// packetizer refuses it rather than sending an empty payload every depacketizer rejects.
@DisplayName("audio packetizers and an empty frame")
class AudioPacketizerEmptyFrameTest {
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"opus", "PCMU", "PCMA", "CN"})
    @DisplayName("refuses an empty frame, whose empty payload the depacketizer would reject")
    void emptyFrameRefused(String name) {
        var codec = switch (name) {
            case "opus" -> Codec.opus();
            default -> Codec.of("audio/" + name, 8000);
        };
        var format = PayloadFormat.of(codec);
        assertFalse(TestPackets.valid(format.depacketizer(), TestPackets.packet(0, true, 1, 0,
                ByteBuffer.allocate(0))), "the depacketizer accepts an empty payload");
        var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(0), 960, true);
        assertThrows(IllegalArgumentException.class, () -> format.packetizer().packetize(frame),
                "the packetizer sends an empty payload");
    }
}
