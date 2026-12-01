package com.github.auties00.parley.peer;

import com.github.auties00.parley.payload.PayloadFormatException;
import com.github.auties00.parley.payload.PictureIdRewriter;
import com.github.auties00.parley.payload.Vp8PayloadRewriter;
import com.github.auties00.parley.payload.Vp9PayloadRewriter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the picture id rewriters as code outside their package uses them: through their common public type, and
/// through reflection, which needs every public method to be declared by a public class.
@DisplayName("Picture id rewriter API")
class PictureIdRewriterApiTest {
    /// {@return a VP8 payload with a 15-bit picture id and a `TL0PICIDX`}
    private static ByteBuffer vp8(int pictureId, int tl0) {
        return ByteBuffer.wrap(new byte[]{(byte) 0x90, (byte) 0xC0, (byte) (0x80 | pictureId >> 8 & 0x7F),
                (byte) pictureId, (byte) tl0, 0});
    }

    /// {@return a VP9 payload with a 15-bit picture id and a `TL0PICIDX`}
    private static ByteBuffer vp9(int pictureId, int tl0) {
        return ByteBuffer.wrap(new byte[]{(byte) 0xA8, (byte) (0x80 | pictureId >> 8 & 0x7F), (byte) pictureId, 0x00,
                (byte) tl0, 0x11});
    }

    @Test
    @DisplayName("declares every public method of both rewriters on a public type, so reflective calls work")
    void reflective() throws ReflectiveOperationException {
        for (var rewriter : List.of(new Vp8PayloadRewriter(), new Vp9PayloadRewriter())) {
            for (var method : rewriter.getClass().getMethods()) {
                if (method.getDeclaringClass() != Object.class) {
                    assertTrue(Modifier.isPublic(method.getDeclaringClass().getModifiers()),
                            method + " is declared by a class users cannot name");
                }
            }
            rewriter.getClass().getMethod("switchSource").invoke(rewriter);
        }
    }

    @Test
    @DisplayName("lets a forwarding unit hold and drive either rewriter through PictureIdRewriter")
    void commonType() throws PayloadFormatException {
        PictureIdRewriter vp8 = new Vp8PayloadRewriter();
        var first = vp8(100, 7);
        vp8.rewrite(first);
        vp8.drop(vp8(101, 7));
        vp8.switchSource();
        var switched = vp8(5000, 200);
        vp8.rewrite(switched);
        assertEquals(101, (switched.get(2) & 0x7F) << 8 | switched.get(3) & 0xFF, "the dropped id is closed");
        assertEquals(8, switched.get(4) & 0xFF);

        PictureIdRewriter vp9 = new Vp9PayloadRewriter();
        vp9.rewrite(vp9(1, 0x10));
        vp9.drop(vp9(2, 0x10));
        var next = vp9(3, 0x10);
        vp9.rewrite(next);
        assertEquals(3, (next.get(1) & 0x7F) << 8 | next.get(2) & 0xFF, "VP9 leaves the dropped id open");
        assertThrows(PayloadFormatException.class, () -> vp9.drop(ByteBuffer.allocate(0)));
        assertDoesNotThrow(() -> vp8.drop(vp8(6000, 1)));
    }
}
