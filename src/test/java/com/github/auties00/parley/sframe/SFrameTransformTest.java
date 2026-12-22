package com.github.auties00.parley.sframe;

import com.github.auties00.parley.rtp.session.FrameTransform;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [SFrameTransform] as the [FrameTransform] contract sees it (constant room, results inside it, drops rather than
/// throws on the receiving side), and the lifecycle of the key and cipher objects under it.
@DisplayName("SFrame transform and key objects")
class SFrameTransformTest {
    private static final SFrameBaseKey KEY = SFrameBaseKey.of("transform key".getBytes(StandardCharsets.US_ASCII));

    @ParameterizedTest(name = "{0}")
    @EnumSource(SFrameCipherSuite.Standard.class)
    @DisplayName("seals within its declared room and opens to the original bytes")
    void contract(SFrameCipherSuite.Standard suite) {
        var sender = SFrameContext.of(suite);
        sender.addEncryptionKey(9, KEY);
        var receiver = SFrameContext.of(suite);
        receiver.addDecryptionKey(9, KEY);
        var seal = SFrameTransform.encrypting(sender, 9);
        var open = SFrameTransform.decrypting(receiver);
        assertTrue(seal.isEncrypting());
        assertFalse(open.isEncrypting());
        assertSame(sender, seal.context());
        assertEquals(17, seal.headroom());
        assertEquals(suite.tagLength(), seal.tailroom());
        assertEquals(0, open.headroom());
        assertEquals(0, open.tailroom());
        var plaintext = new byte[300];
        for (var index = 0; index < plaintext.length; index++) {
            plaintext[index] = (byte) index;
        }
        var buffer = ByteBuffer.allocate(seal.headroom() + plaintext.length + seal.tailroom());
        buffer.put(seal.headroom(), plaintext);
        var sealed = seal.transform(1, 2, buffer, seal.headroom(), plaintext.length);
        assertTrue(FrameTransform.isWithin(sealed, seal.headroom(), plaintext.length, seal.headroom(),
                seal.tailroom()));
        var opened = open.transform(1, 2, buffer, FrameTransform.offsetOf(sealed), FrameTransform.lengthOf(sealed));
        assertTrue(FrameTransform.isWithin(opened, FrameTransform.offsetOf(sealed), FrameTransform.lengthOf(sealed),
                0, 0));
        var out = new byte[FrameTransform.lengthOf(opened)];
        buffer.get(FrameTransform.offsetOf(opened), out);
        assertArrayEquals(plaintext, out);
        assertEquals(FrameTransform.DROP, open.transform(1, 2, buffer, 0, 3), "garbage drops, never throws");
    }

    @Test
    @DisplayName("switches the key identifier of an encrypting transform only")
    void keyIds() {
        var context = SFrameContext.of(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128);
        var seal = SFrameTransform.encrypting(context, -1L);
        assertEquals(-1L, seal.keyId());
        assertTrue(seal.toString().contains("18446744073709551615"), "unsigned in its string");
        seal.setKeyId(4);
        assertEquals(4, seal.keyId());
        var buffer = ByteBuffer.allocate(64);
        assertThrows(IllegalStateException.class, () -> seal.transform(0, 0, buffer, 17, 10), "no key 4 yet");
        var open = SFrameTransform.decrypting(context);
        assertThrows(IllegalStateException.class, open::keyId);
        assertThrows(IllegalStateException.class, () -> open.setKeyId(1));
        assertTrue(open.toString().contains("decrypting"));
        assertThrows(NullPointerException.class, () -> SFrameTransform.decrypting(null));
        assertTrue(context.toString().contains("AES_128_GCM_SHA256_128"));
        assertSame(SFrameHeaderCodec.rfc9605(), context.headerCodec());
        assertSame(SFrameKeySchedule.rfc9605(), context.keySchedule());
        assertEquals(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128, context.suite());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(SFrameCipherSuite.Standard.class)
    @DisplayName("refuses to work once wiped, and wipes once")
    void cipherWipe(SFrameCipherSuite.Standard suite) {
        var derived = SFrameKeySchedule.rfc9605().derive(suite, 1, KEY);
        var cipher = suite.newCipher(derived);
        assertEquals(suite.tagLength(), cipher.tagLength());
        var buffer = new byte[64];
        cipher.seal(derived.salt(), buffer, 0, 1, 10, new byte[0], 0, 0);
        cipher.wipe();
        cipher.wipe();
        assertThrows(IllegalStateException.class,
                () -> cipher.seal(derived.salt(), buffer, 0, 1, 10, new byte[0], 0, 0));
        assertThrows(IllegalStateException.class,
                () -> cipher.open(derived.salt(), buffer, 0, 1, 40, new byte[0], 0, 0));
        assertThrows(IllegalArgumentException.class, () -> suite.newCipher(SFrameDerivedKey.of(new byte[5],
                new byte[12])), "a key of the wrong length");
        assertFalse(suite.newCipher(derived).open(derived.salt(), buffer, 0, 1, suite.tagLength() - 1,
                new byte[0], 0, 0), "shorter than a tag");
    }

    @Test
    @DisplayName("compares derived keys by content and keeps their material out of strings and hashes")
    void derivedKeys() {
        var one = SFrameDerivedKey.of(new byte[]{1, 2, 3}, new byte[]{4, 5});
        var same = SFrameDerivedKey.of(new byte[]{1, 2, 3}, new byte[]{4, 5});
        var otherSalt = SFrameDerivedKey.of(new byte[]{1, 2, 3}, new byte[]{4, 6});
        assertEquals(one, same);
        assertEquals(one.hashCode(), same.hashCode());
        assertNotEquals(one, otherSalt);
        assertNotEquals(one, "not a key");
        assertEquals(3, one.keyLength());
        assertEquals(2, one.saltLength());
        assertEquals("SFrameDerivedKey[keyLength=3, saltLength=2]", one.toString());
        assertThrows(IllegalArgumentException.class, () -> SFrameDerivedKey.of(new byte[0], new byte[1]));
        assertThrows(IllegalArgumentException.class, () -> SFrameDerivedKey.of(new byte[1], new byte[0]));
        assertEquals(13, KEY.length());
        assertEquals("SFrameBaseKey[length=13]", KEY.toString());
        assertNotEquals(KEY, "not a key");
    }
}
