package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.payload.TestPackets.bytes;
import static com.github.auties00.parley.payload.TestPackets.packet;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 9628 section 4.2: the F bit "MUST only be set to 1 if the I bit is also set to one; if the I bit is set to
/// zero, then this MUST also be set to zero and ignored by receivers". A receiver therefore reads a payload with I=0
/// and F=1 as a non-flexible one, with no reference indices after the first octet.
@DisplayName("a VP9 payload with F set but no picture id")
class Vp9FlexibleWithoutPictureIdTest {
    @Test
    @DisplayName("ignores F, so the bytes after the first octet are the frame")
    void ignoresFlexibleBit() throws PayloadFormatException {
        // I=0 P=1 L=0 F=1 B=1 E=1 V=0 Z=0, then the VP9 frame 03 aa 10 20
        var payload = bytes(0x5C, 0x03, 0xAA, 0x10, 0x20);
        var descriptor = Vp9Descriptor.parse(payload.duplicate());
        assertFalse(descriptor.flexible());
        assertTrue(descriptor.referenceDiffs().isEmpty());
        assertEquals(1, descriptor.size());
        var depacketizer = new Vp9Format(Codec.vp9()).depacketizer();
        var frame = TestPackets.assemble(depacketizer, List.of(packet(96, true, 1, 3000, payload)));
        assertArrayEquals(new byte[]{0x03, (byte) 0xAA, 0x10, 0x20}, frame.toByteArray());
    }

    @Test
    @DisplayName("reads TL0PICIDX after the layer indices, as in non-flexible mode")
    void readsTl0PicIndex() throws PayloadFormatException {
        // I=0 P=0 L=1 F=1 B=1 E=1, layer indices 00, TL0PICIDX 07, then the frame 99
        var descriptor = Vp9Descriptor.parse(bytes(0x3C, 0x00, 0x07, 0x99));
        assertFalse(descriptor.flexible());
        assertEquals(7, descriptor.tl0PicIndex());
        assertEquals(3, descriptor.size());
    }
}
