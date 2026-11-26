package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.HexFormat;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Checks that [H265Format#startsKeyFrame(ByteBuffer)] answers `false` for payloads its own depacketizer rejects as
/// malformed (and [H265Format#isKeyFrame(ByteBuffer)] already answers `false` for), as its documentation says ("a
/// malformed payload starts none"): an SFU forwarder takes a `true` for a switch point.
@DisplayName("H.265 startsKeyFrame on malformed payloads")
class H265StartsKeyFrameMalformedPayloadTest {
    @ParameterizedTest(name = "{0} (decoding order numbers: {1})")
    @CsvSource({
            // AP [SPS, a unit of payload structure type 56]: RFC 7798 section 6 forbids passing type 48..63 on
            "600100034201010003700101, false",
            // AP [VPS, an FU]: RFC 7798 section 4.4.2, an AP MUST NOT contain FUs
            "600100034001010003620101, false",
            // FU, S bit, FuType 33 (SPS), empty FU payload: RFC 7798 section 4.4.3, an FU payload MUST NOT be empty
            "6201a1, false",
            // FU, S bit, FuType 32 (VPS), empty FU payload
            "6201a0, false",
            // single NAL unit SPS whose DONL is truncated
            "420100, true",
            // single NAL unit VPS holding only its DONL
            "40010000, true",
            // FU, S bit, FuType 33 (SPS), a DONL and no FU payload
            "6201a10000, true"
    })
    void malformedStartsNoKeyFrame(String hex, boolean decodingOrderNumbers) {
        var codec = decodingOrderNumbers
                ? Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "2"))
                : Codec.h265();
        var format = new H265Format(codec);
        var payload = HexFormat.of().parseHex(hex);
        assertThrows(PayloadFormatException.class, () -> format.depacketizer()
                .parse(TestPackets.packet(96, false, 1, 1, ByteBuffer.wrap(payload))), "the depacketizer rejects it");
        assertFalse(format.isKeyFrame(ByteBuffer.wrap(payload)), "isKeyFrame on the malformed payload");
        assertFalse(format.startsKeyFrame(ByteBuffer.wrap(payload)), "startsKeyFrame on the malformed payload");
    }
}
