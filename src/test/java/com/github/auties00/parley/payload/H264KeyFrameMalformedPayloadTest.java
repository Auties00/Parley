package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Checks that [H264Format#isKeyFrame(ByteBuffer)] answers `false` for an FU-A or STAP-A carrying an IDR slice or an
/// SPS that its own depacketizer rejects as malformed, so a forwarding unit never takes such a packet for a switch
/// point.
@DisplayName("H.264 key frame test on malformed payloads")
class H264KeyFrameMalformedPayloadTest {
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
            // FU-A with both the start and the end bit, fragmenting an IDR slice
            "7cc58888",
            // STAP-A with an IDR unit followed by a unit whose size overruns the payload
            "7800026588 00ff41",
            // STAP-A with an SPS unit followed by a truncated size field
            "780002 6742 00"
    })
    void malformedIsNotKey(String hex) {
        var payload = HexFormat.of().parseHex(hex.replace(" ", ""));
        var format = new H264Format(Codec.h264());
        assertThrows(PayloadFormatException.class, () -> format.depacketizer()
                .parse(TestPackets.packet(96, false, 1, 1, ByteBuffer.wrap(payload))), "the depacketizer rejects it");
        assertFalse(format.isKeyFrame(ByteBuffer.wrap(payload)), "isKeyFrame on a malformed payload");
    }
}
