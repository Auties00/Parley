package com.github.auties00.parley.rtp.rtcp;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A REMB bitrate is the 18-bit mantissa times two to the 6-bit exponent (draft-alvestrand-rmcat-remb-03 section 2.2):
/// a large exponent decodes to the product whenever it fits a `long` or is zero, never to an unlimited bitrate.
class RembLargeExponentDecodeTest {
    @ParameterizedTest(name = "mantissa {0}, exponent {1}")
    @CsvSource({
            "0, 50, 0",
            "0, 63, 0",
            "1, 46, 70368744177664",
            "1, 62, 4611686018427387904"
    })
    void decodesTheProductWhenItFits(int mantissa, int exponent, long expected) throws RtcpFormatException {
        var word = 1 << 24 | exponent << 18 | mantissa;
        var hex = "8fce0005" + "00000001" + "00000000" + "52454d42" + HexFormat.of().toHexDigits(word) + "00000011";
        var packets = RtcpPacket.parseCompound(ByteBuffer.wrap(HexFormat.of().parseHex(hex)));
        var remb = (Remb) packets.getFirst();
        assertEquals(expected, remb.bitrateBps(), "mantissa " + mantissa + " times 2^" + exponent);
    }
}
