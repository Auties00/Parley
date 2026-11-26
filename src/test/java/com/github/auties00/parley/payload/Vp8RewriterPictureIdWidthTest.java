package com.github.auties00.parley.payload;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers [Vp8PayloadRewriter] when a source changes the width of its picture ids, which RFC 7741 section 4.2 allows
/// within a session: the forwarded ids must stay consecutive across the change.
@DisplayName("VP8 rewriter across a picture id width change")
class Vp8RewriterPictureIdWidthTest {
    /// {@return a VP8 payload starting a frame with a picture id of the given width}
    private static ByteBuffer payload(int pictureId, boolean longField) {
        var payload = ByteBuffer.allocate(longField ? 5 : 4);
        payload.put((byte) 0x90).put((byte) 0x80);
        if (longField) {
            payload.putShort((short) (0x8000 | pictureId));
        } else {
            payload.put((byte) pictureId);
        }
        return payload.put((byte) 0x10).flip();
    }

    /// {@return the picture id written in a VP8 payload}
    private static int pictureId(ByteBuffer payload) {
        var high = payload.get(2) & 0xFF;
        return (high & 0x80) != 0 ? (high & 0x7F) << 8 | payload.get(3) & 0xFF : high;
    }

    /// Forwards the pictures `first` to `first + 19`, the first ten with ids of `firstLong` width and the rest with the
    /// other width, and checks every output id follows the one before it in the width it is written in.
    private static void assertConsecutive(int first, boolean firstLong) throws PayloadFormatException {
        var rewriter = new Vp8PayloadRewriter();
        var previous = -1;
        for (var input = first; input < first + 20; input++) {
            var longField = input < first + 10 == firstLong;
            var payload = payload(input & (longField ? 0x7FFF : 0x7F), longField);
            rewriter.rewrite(payload);
            var output = pictureId(payload);
            if (previous >= 0) {
                assertEquals((previous + 1) % (longField ? 0x8000 : 0x80), output, "output id of input picture " + input);
            }
            previous = output;
        }
    }

    @Test
    @DisplayName("keeps consecutive output ids when 7-bit ids become 15-bit ids")
    void sevenToFifteenBits() throws PayloadFormatException {
        assertConsecutive(0, false);
    }

    @Test
    @DisplayName("keeps consecutive output ids when 15-bit ids become 7-bit ids")
    void fifteenToSevenBits() throws PayloadFormatException {
        assertConsecutive(1000, true);
    }
}
