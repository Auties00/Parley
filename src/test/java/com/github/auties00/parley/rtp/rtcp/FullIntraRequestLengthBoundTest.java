package com.github.auties00.parley.rtp.rtcp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// [RtcpPacket#MAX_LENGTH] promises that every constructor refuses content that would encode longer than the common
/// header's length field describes, so every FIR built here can be written and parsed back.
@DisplayName("FIR length bound")
class FullIntraRequestLengthBoundTest {
    @Test
    @DisplayName("accepts the largest FIR that fits and refuses one more entry at construction")
    void refusesOversizedFir() throws RtcpFormatException {
        var entry = new FullIntraRequest.Entry(7, 1);
        // 12 + 8 * 32,766 = 262,140 bytes, the most within 262,144
        var largest = new FullIntraRequest(1, Collections.nCopies(32_766, entry));
        assertEquals(262_140, largest.encodedLength());
        var buffer = ByteBuffer.allocate(largest.encodedLength());
        largest.writeTo(buffer);
        assertEquals(largest, RtcpPacket.parseCompound(buffer.flip()).getFirst());
        assertThrows(IllegalArgumentException.class,
                () -> new FullIntraRequest(1, Collections.nCopies(32_767, entry)));
    }
}
