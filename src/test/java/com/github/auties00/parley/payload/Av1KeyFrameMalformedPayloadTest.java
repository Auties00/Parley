package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that [Av1Format#isKeyFrame(ByteBuffer)] answers `false` for every payload its depacketizer rejects as
/// malformed, as [PayloadFormat#isKeyFrame(ByteBuffer)] requires, so a forwarding unit never takes a broken packet
/// for a switch point.
@DisplayName("AV1 key frame test on malformed payloads")
class Av1KeyFrameMalformedPayloadTest {
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
            // N on a continuation packet (Z set)
            "8810aa",
            // N, W=0, an empty first element
            "0800",
            // N, W=0, a first element of 0x7f bytes overrunning the payload
            "087f0a",
            // N, W=2, a single element
            "28020a0b",
            // a sequence header OBU, W=2, a single element
            "200108"
    })
    @DisplayName("is not a key frame when the depacketizer rejects the payload")
    void malformedIsNotKey(String hex) {
        var payload = HexFormat.of().parseHex(hex);
        var format = new Av1Format(Codec.av1());
        assertThrows(PayloadFormatException.class, () -> format.depacketizer()
                .parse(TestPackets.packet(96, false, 1, 1, ByteBuffer.wrap(payload))), "the depacketizer rejects it");
        assertFalse(format.isKeyFrame(ByteBuffer.wrap(payload)), "isKeyFrame on a malformed payload");
    }

    @Test
    @DisplayName("is a key frame for a well-formed payload with N or a leading sequence header")
    void wellFormedIsKey() {
        var format = new Av1Format(Codec.av1());
        assertTrue(format.isKeyFrame(ByteBuffer.wrap(HexFormat.of().parseHex("08010a"))), "N, W=0");
        assertTrue(format.isKeyFrame(ByteBuffer.wrap(HexFormat.of().parseHex("100a"))), "sequence header, W=1");
    }
}
