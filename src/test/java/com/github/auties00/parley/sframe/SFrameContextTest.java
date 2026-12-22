package com.github.auties00.parley.sframe;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.session.FrameTransform;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.nio.ReadOnlyBufferException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [SFrameContext] round trips under every suite, the inputs a hostile sender or forwarder can craft (truncated and
/// non-minimal headers, huge key identifiers and counters, flipped bits, replays), key rotation with grace periods,
/// counter safety across key removal, buffers of every kind, and the custom SPIs. A hand-advanced clock drives the
/// grace periods.
@DisplayName("SFrame context")
class SFrameContextTest {
    private static final SFrameBaseKey KEY_A = SFrameBaseKey.of("base key A, sixteen".getBytes(StandardCharsets.US_ASCII));
    private static final SFrameBaseKey KEY_B = SFrameBaseKey.of("base key B, sixteen".getBytes(StandardCharsets.US_ASCII));

    /// {@return `length` bytes of a pattern of `seed`}
    static byte[] pattern(int seed, int length) {
        var out = new byte[length];
        for (var index = 0; index < length; index++) {
            out[index] = (byte) (seed * 31 + index * 7);
        }
        return out;
    }

    /// A frame placed in a buffer with the context's room around it, and what the context made of it.
    static final class Frame {
        final ByteBuffer buffer;
        final int offset;
        final int length;

        Frame(ByteBuffer buffer, int offset, int length) {
            this.buffer = buffer;
            this.offset = offset;
            this.length = length;
        }

        byte[] bytes() {
            var out = new byte[length];
            buffer.get(offset, out);
            return out;
        }

        static Frame of(long range, ByteBuffer buffer) {
            return new Frame(buffer, FrameTransform.offsetOf(range), FrameTransform.lengthOf(range));
        }
    }

    /// {@return the ciphertext of `plaintext` under `keyId`, in a fresh heap buffer}
    static Frame seal(SFrameContext context, long keyId, byte[] plaintext) {
        var buffer = ByteBuffer.allocate(context.headroom() + plaintext.length + context.tailroom());
        buffer.put(context.headroom(), plaintext);
        return Frame.of(context.encrypt(keyId, buffer, context.headroom(), plaintext.length), buffer);
    }

    /// {@return the plaintext of a copy of `ciphertext`, or `null` when the context dropped it}
    static byte[] open(SFrameContext context, byte[] ciphertext) {
        var buffer = ByteBuffer.wrap(ciphertext.clone());
        var range = context.decrypt(buffer, 0, ciphertext.length);
        return range == FrameTransform.DROP ? null : Frame.of(range, buffer).bytes();
    }

    /// A pair of contexts sharing one key under one identifier.
    static SFrameContext[] pair(SFrameCipherSuite suite, long keyId) {
        var sender = SFrameContext.of(suite);
        sender.addEncryptionKey(keyId, KEY_A);
        var receiver = SFrameContext.of(suite);
        receiver.addDecryptionKey(keyId, KEY_A);
        return new SFrameContext[]{sender, receiver};
    }

    @Nested
    @DisplayName("round trips")
    class RoundTrips {
        @ParameterizedTest(name = "{0}")
        @EnumSource(SFrameCipherSuite.Standard.class)
        @DisplayName("decrypts what it encrypts, for frames from empty to several kilobytes")
        void sizes(SFrameCipherSuite.Standard suite) {
            var contexts = pair(suite, 3);
            var counter = 0;
            for (var length : new int[]{0, 1, 15, 16, 17, 160, 1023, 1024, 1025, 1200, 5000, 70_000}) {
                var plaintext = pattern(length, length);
                var sealed = seal(contexts[0], 3, plaintext);
                // The counter moves out of the config byte at 8
                var header = counter++ < 8 ? 1 : 2;
                assertEquals(header + suite.tagLength() + length, sealed.length, "header, frame and tag");
                if (length > 16) {
                    assertFalse(Arrays.equals(plaintext, Arrays.copyOfRange(sealed.bytes(), header,
                            header + length)), "the frame is encrypted");
                }
                assertArrayEquals(plaintext, open(contexts[1], sealed.bytes()), "length " + length);
            }
            assertEquals(12, contexts[0].statistics().encrypted());
            assertEquals(12, contexts[1].statistics().decrypted());
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(SFrameCipherSuite.Standard.class)
        @DisplayName("numbers frames with a counter from zero, never repeating a nonce")
        void counters(SFrameCipherSuite.Standard suite) {
            var contexts = pair(suite, 2);
            var plaintext = pattern(1, 40);
            var first = seal(contexts[0], 2, plaintext).bytes();
            var second = seal(contexts[0], 2, plaintext).bytes();
            assertEquals(0x20, first[0], "kid 2, ctr 0");
            assertEquals(0x21, second[0], "kid 2, ctr 1");
            assertFalse(Arrays.equals(Arrays.copyOfRange(first, 1, 41), Arrays.copyOfRange(second, 1, 41)),
                    "one plaintext encrypts differently under two counters");
            assertEquals(OptionalLong.of(2), contexts[0].nextCounter(2));
        }

        @Test
        @DisplayName("encodes a large key identifier and counter in the header and decrypts them")
        void wideHeader() {
            var kid = 0xFFFF_FFFF_FFFF_FFFFL;
            var sender = SFrameContext.of(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128);
            sender.addEncryptionKey(kid, KEY_A, 0xFFFF_FFFF_FFFF_FFF0L);
            var receiver = SFrameContext.of(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128);
            receiver.addDecryptionKey(kid, KEY_A);
            var sealed = seal(sender, kid, pattern(4, 100));
            assertEquals(17 + 100 + 16, sealed.length, "the longest header");
            assertEquals(sealed.offset, 0, "the longest header fills the headroom");
            assertArrayEquals(pattern(4, 100), open(receiver, sealed.bytes()));
        }

        @Test
        @DisplayName("keeps distinct keys for distinct identifiers under one base key")
        void distinctIdentifiers() {
            var suite = SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_80;
            var schedule = SFrameKeySchedule.rfc9605();
            var one = schedule.derive(suite, 1, KEY_A);
            var two = schedule.derive(suite, 2, KEY_A);
            assertFalse(Arrays.equals(one.key(), two.key()));
            assertFalse(Arrays.equals(one.salt(), two.salt()));
            var sender = SFrameContext.of(suite);
            sender.addEncryptionKey(1, KEY_A);
            var receiver = SFrameContext.of(suite);
            receiver.addDecryptionKey(2, KEY_A);
            var sealed = seal(sender, 1, pattern(1, 30)).bytes();
            sealed[0] = 0x20;
            assertEquals(null, open(receiver, sealed), "relabelling a frame with another identifier fails");
            assertEquals(1, receiver.statistics().authenticationFailures());
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(SFrameCipherSuite.Standard.class)
        @DisplayName("authenticates metadata given in heap, direct and read-only buffers")
        void metadata(SFrameCipherSuite.Standard suite) {
            var contexts = pair(suite, 1);
            var meta = "rtp header bits".getBytes(StandardCharsets.US_ASCII);
            for (var kind : new String[]{"heap", "direct", "readOnly"}) {
                var metadata = switch (kind) {
                    case "heap" -> ByteBuffer.wrap(meta);
                    case "direct" -> ByteBuffer.allocateDirect(meta.length).put(0, meta);
                    default -> ByteBuffer.wrap(meta).asReadOnlyBuffer();
                };
                var plaintext = pattern(2, 64);
                var buffer = ByteBuffer.allocate(contexts[0].headroom() + 64 + contexts[0].tailroom());
                buffer.put(contexts[0].headroom(), plaintext);
                var sealed = Frame.of(contexts[0].encrypt(1, buffer, contexts[0].headroom(), 64, metadata, 0,
                        meta.length), buffer);
                var incoming = ByteBuffer.wrap(sealed.bytes());
                var opened = contexts[1].decrypt(incoming, 0, sealed.length, metadata, 0, meta.length);
                assertArrayEquals(plaintext, Frame.of(opened, incoming).bytes(), kind);
                var tampered = meta.clone();
                tampered[3] ^= 1;
                var again = ByteBuffer.wrap(seal(contexts[0], 1, plaintext).bytes());
                assertEquals(FrameTransform.DROP, contexts[1].decrypt(again, 0, again.capacity(),
                        ByteBuffer.wrap(tampered), 0, tampered.length), kind);
            }
        }
    }

    @Nested
    @DisplayName("hostile ciphertexts")
    class Hostile {
        private final SFrameContext[] contexts = pair(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_80, 5);

        @Test
        @DisplayName("drops every ciphertext with one bit flipped anywhere, header and tag included")
        void bitFlips() {
            var sealed = seal(contexts[0], 5, pattern(5, 50)).bytes();
            for (var index = 0; index < sealed.length; index++) {
                for (var bit = 0; bit < 8; bit++) {
                    var copy = sealed.clone();
                    copy[index] ^= (byte) (1 << bit);
                    assertEquals(null, open(contexts[1], copy), "byte " + index + " bit " + bit);
                }
            }
            var stats = contexts[1].statistics();
            assertEquals(sealed.length * 8L, stats.authenticationFailures() + stats.unknownKey() + stats.malformed()
                    + stats.replays());
            assertEquals(0, stats.decrypted());
            assertArrayEquals(pattern(5, 50), open(contexts[1], sealed), "the untouched ciphertext still opens");
        }

        @Test
        @DisplayName("drops truncated ciphertexts: empty, header cut short, and shorter than the tag")
        void truncated() {
            var sealed = seal(contexts[0], 5, pattern(5, 20)).bytes();
            for (var length = 0; length < sealed.length; length++) {
                assertEquals(null, open(contexts[1], Arrays.copyOf(sealed, length)), "length " + length);
            }
            var stats = contexts[1].statistics();
            assertEquals(11, stats.malformed(), "the header alone, or with less than a tag after it");
            assertEquals(sealed.length - 11, stats.authenticationFailures());
            // A config byte announcing an 8-byte key identifier and an 8-byte counter, with nothing after it
            assertEquals(null, open(contexts[1], new byte[]{(byte) 0xFF}));
            assertEquals(null, open(contexts[1], new byte[]{(byte) 0xFF, 1, 2, 3}));
            assertEquals(13, contexts[1].statistics().malformed());
        }

        @Test
        @DisplayName("drops non-minimal headers even when the key identifier is known")
        void nonMinimal() {
            var body = new byte[40];
            // kid 5 in the extended form, kid 5 with a leading zero byte, ctr 3 in the extended form
            for (var header : new byte[][]{{(byte) 0x80, 5}, {(byte) 0x90, 0, 5}, {0x58, 3}, {0x59, 0, 9}}) {
                var ciphertext = new byte[header.length + body.length];
                System.arraycopy(header, 0, ciphertext, 0, header.length);
                assertEquals(null, open(contexts[1], ciphertext));
            }
            assertEquals(4, contexts[1].statistics().malformed());
        }

        @Test
        @DisplayName("drops ciphertexts under unknown identifiers, the largest included, without decrypting")
        void unknownKey() {
            var ciphertext = new byte[40];
            ciphertext[0] = (byte) 0xF7;
            Arrays.fill(ciphertext, 1, 9, (byte) 0xFF);
            assertEquals(null, open(contexts[1], ciphertext));
            ciphertext[0] = 0x10;
            assertEquals(null, open(contexts[1], ciphertext));
            assertEquals(2, contexts[1].statistics().unknownKey());
            assertEquals(0, contexts[1].statistics().authenticationFailures());
        }

        @Test
        @DisplayName("drops a frame sealed under its own encryption key, reflected back")
        void reflection() {
            var both = SFrameContext.of(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128);
            both.addEncryptionKey(5, KEY_A);
            var sealed = seal(both, 5, pattern(1, 30)).bytes();
            assertEquals(null, open(both, sealed), "an encryption key never decrypts");
            assertEquals(1, both.statistics().unknownKey());
        }

        @Test
        @DisplayName("refuses replays and frames older than the window, and takes reordered frames within it")
        void replay() {
            var sealed = new ArrayList<byte[]>();
            for (var index = 0; index < 1100; index++) {
                sealed.add(seal(contexts[0], 5, pattern(index, 12)).bytes());
            }
            assertArrayEquals(pattern(10, 12), open(contexts[1], sealed.get(10)));
            assertEquals(null, open(contexts[1], sealed.get(10)), "the same frame again");
            assertArrayEquals(pattern(3, 12), open(contexts[1], sealed.get(3)), "an older, unseen frame");
            assertArrayEquals(pattern(1099, 12), open(contexts[1], sealed.get(1099)));
            assertArrayEquals(pattern(76, 12), open(contexts[1], sealed.get(76)), "within the 1024-counter window");
            assertEquals(null, open(contexts[1], sealed.get(75)), "older than the window");
            assertEquals(null, open(contexts[1], sealed.get(1099)));
            assertEquals(3, contexts[1].statistics().replays());
            assertEquals(4, contexts[1].statistics().decrypted());
        }

        @Test
        @DisplayName("does not let a forged frame advance the replay window")
        void forgedCounterLeavesWindow() {
            var genuine = seal(contexts[0], 5, pattern(1, 20)).bytes();
            var forged = new byte[]{0x5F, 0x7F, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
                    (byte) 0xFF, (byte) 0xFF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            assertEquals(null, open(contexts[1], forged));
            assertArrayEquals(pattern(1, 20), open(contexts[1], genuine), "counter 0 is still fresh");
        }

        @Test
        @DisplayName("decrypts replays when replay protection is disabled explicitly")
        void replayDisabled() {
            var receiver = SFrameContext.builder(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_80)
                    .disableReplayProtection().build();
            receiver.addDecryptionKey(5, KEY_A);
            assertEquals(0, receiver.replayWindow());
            var sealed = seal(contexts[0], 5, pattern(1, 20)).bytes();
            assertArrayEquals(pattern(1, 20), open(receiver, sealed));
            assertArrayEquals(pattern(1, 20), open(receiver, sealed));
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(value = SFrameCipherSuite.Standard.class, names = {"AES_128_CTR_HMAC_SHA256_64",
                "AES_128_CTR_HMAC_SHA256_32"})
        @DisplayName("refuses to turn replay protection off under a short tag without the explicit opt-in")
        void shortTagNeedsOptIn(SFrameCipherSuite.Standard suite) {
            assertThrows(IllegalStateException.class,
                    () -> SFrameContext.builder(suite).disableReplayProtection().build());
            // the last choice wins: the plain one after the opt-in is refused again
            assertThrows(IllegalStateException.class, () -> SFrameContext.builder(suite)
                    .disableReplayProtectionWithShortTag().disableReplayProtection().build());
            var receiver = SFrameContext.builder(suite).disableReplayProtectionWithShortTag().build();
            assertEquals(0, receiver.replayWindow());
            var sender = SFrameContext.of(suite);
            sender.addEncryptionKey(5, KEY_A);
            receiver.addDecryptionKey(5, KEY_A);
            var sealed = seal(sender, 5, pattern(1, 20)).bytes();
            assertArrayEquals(pattern(1, 20), open(receiver, sealed));
            assertArrayEquals(pattern(1, 20), open(receiver, sealed));
            // a replay window set after the opt-in turns protection back on
            assertEquals(64, SFrameContext.builder(suite).disableReplayProtectionWithShortTag().replayWindow(64)
                    .build().replayWindow());
        }

        @Test
        @DisplayName("never throws for random input")
        void fuzz() {
            var random = FuzzInputs.random(9605);
            var genuine = seal(contexts[0], 5, pattern(1, 30)).bytes();
            for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
                var mutateGenuine = random.nextInt(4) == 0;
                var bytes = mutateGenuine ? genuine.clone() : new byte[random.nextInt(48)];
                if (!mutateGenuine) {
                    random.nextBytes(bytes);
                }
                for (var flips = random.nextInt(3); flips > 0 && bytes.length > 0; flips--) {
                    bytes[random.nextInt(bytes.length)] ^= (byte) (1 + random.nextInt(255));
                }
                open(contexts[1], bytes);
            }
            assertTrue(contexts[1].statistics().decrypted() <= 1);
        }
    }

    @Nested
    @DisplayName("keys and rotation")
    class Keys {
        private final AtomicLong now = new AtomicLong();
        private final MonotonicClock clock = now::get;
        private final SFrameCipherSuite suite = SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128;

        @Test
        @DisplayName("rotates to a new key while the retired one decrypts frames in flight until its grace ends")
        void rotation() {
            var sender = SFrameContext.of(suite);
            sender.addEncryptionKey(1, KEY_A);
            var receiver = SFrameContext.builder(suite).clock(clock).build();
            receiver.addDecryptionKey(1, KEY_A);
            var transform = SFrameTransform.encrypting(sender, 1);
            var inFlight = seal(sender, 1, pattern(1, 40)).bytes();

            receiver.addDecryptionKey(2, KEY_B);
            sender.addEncryptionKey(2, KEY_B);
            transform.setKeyId(2);
            assertTrue(sender.removeKey(1));
            assertTrue(receiver.retireKey(1, Duration.ofSeconds(2)));

            var buffer = ByteBuffer.allocate(64 + sender.headroom() + sender.tailroom());
            buffer.put(sender.headroom(), pattern(2, 40));
            var fresh = Frame.of(transform.transform(9, 0, buffer, sender.headroom(), 40), buffer).bytes();
            assertEquals(0x20, fresh[0], "the new frame is under kid 2 from counter 0");
            assertArrayEquals(pattern(2, 40), open(receiver, fresh));
            now.addAndGet(Duration.ofMillis(1_999).toNanos());
            assertArrayEquals(pattern(1, 40), open(receiver, inFlight), "within the grace period");
            assertThrows(IllegalStateException.class, () -> seal(sender, 1, pattern(1, 1)), "removed");

            var late = new byte[inFlight.length];
            System.arraycopy(inFlight, 0, late, 0, late.length);
            late[0] = 0x11;
            now.addAndGet(Duration.ofMillis(1).toNanos());
            assertEquals(null, open(receiver, late), "after the grace period");
            assertFalse(receiver.hasKey(1));
            assertEquals(1, receiver.statistics().expiredKeys());
            assertTrue(receiver.hasKey(2));
        }

        @Test
        @DisplayName("removes a retired key early once forged frames under it exceed the failure budget")
        void failureBudget() {
            var receiver = SFrameContext.builder(suite).clock(clock).retiredKeyFailureBudget(3).build();
            receiver.addDecryptionKey(1, KEY_A);
            receiver.retireKey(1, Duration.ofHours(1));
            var forged = new byte[40];
            forged[0] = 0x10;
            for (var attempt = 0; attempt < 4; attempt++) {
                forged[0] = (byte) (0x10 | attempt);
                assertEquals(null, open(receiver, forged));
            }
            assertEquals(4, receiver.statistics().authenticationFailures());
            assertFalse(receiver.hasKey(1), "the fourth failure ended the grace early");
            forged[0] = 0x15;
            assertEquals(null, open(receiver, forged));
            assertEquals(4, receiver.statistics().authenticationFailures(), "no more cryptography under it");
            assertEquals(1, receiver.statistics().unknownKey());
        }

        @Test
        @DisplayName("refuses to re-add an encryption key below the counter it reached, which would repeat nonces")
        void noCounterReuse() {
            var sender = SFrameContext.of(suite);
            sender.addEncryptionKey(4, KEY_A);
            for (var index = 0; index < 10; index++) {
                seal(sender, 4, pattern(index, 8));
            }
            sender.removeKey(4);
            assertThrows(IllegalArgumentException.class, () -> sender.addEncryptionKey(4, KEY_A));
            assertThrows(IllegalArgumentException.class, () -> sender.addEncryptionKey(4, KEY_A, 9));
            sender.addEncryptionKey(4, KEY_A, 10);
            assertEquals(OptionalLong.of(10), sender.nextCounter(4));
            assertThrows(IllegalArgumentException.class, () -> sender.addEncryptionKey(4, KEY_A),
                    "a key of the identifier exists");
            assertThrows(IllegalArgumentException.class, () -> sender.addDecryptionKey(4, KEY_A),
                    "a key is for encryption or decryption, never both");
        }

        @Test
        @DisplayName("stops encrypting once the last counter is used, and never takes the identifier back")
        void exhaustion() {
            var sender = SFrameContext.of(suite);
            sender.addEncryptionKey(6, KEY_A, -2L);
            seal(sender, 6, pattern(1, 4));
            seal(sender, 6, pattern(2, 4));
            assertEquals(OptionalLong.empty(), sender.nextCounter(6));
            assertThrows(IllegalStateException.class, () -> seal(sender, 6, pattern(3, 4)));
            sender.removeKey(6);
            assertThrows(IllegalArgumentException.class, () -> sender.addEncryptionKey(6, KEY_A, -1L));
        }

        @Test
        @DisplayName("refuses to encrypt under a decryption key or an unknown one, and to retire an encryption key")
        void misuse() {
            var context = SFrameContext.of(suite);
            context.addDecryptionKey(1, KEY_A);
            context.addEncryptionKey(2, KEY_B);
            assertThrows(IllegalStateException.class, () -> seal(context, 1, pattern(1, 4)));
            assertThrows(IllegalStateException.class, () -> seal(context, 3, pattern(1, 4)));
            assertThrows(IllegalArgumentException.class, () -> context.retireKey(2, Duration.ofSeconds(1)));
            assertThrows(IllegalArgumentException.class, () -> context.retireKey(2, Duration.ZERO));
            assertThrows(IllegalArgumentException.class, () -> context.retireKey(1, Duration.ofSeconds(-1)));
            assertFalse(context.retireKey(9, Duration.ofSeconds(1)));
            assertTrue(context.retireKey(1, Duration.ZERO), "a zero grace removes at once");
            assertFalse(context.hasKey(1));
            assertFalse(context.removeKey(1));
        }

        @Test
        @DisplayName("wipes every key on close and refuses work afterwards")
        void close() {
            var contexts = pair(suite, 1);
            var sealed = seal(contexts[0], 1, pattern(1, 10)).bytes();
            contexts[0].close();
            contexts[1].close();
            contexts[1].close();
            assertThrows(IllegalStateException.class, () -> seal(contexts[0], 1, pattern(1, 10)));
            assertEquals(null, open(contexts[1], sealed));
            assertThrows(IllegalStateException.class, () -> contexts[1].addDecryptionKey(1, KEY_A));
        }

        @Test
        @DisplayName("ratchets a base key as RFC 9605 section 5.1 does, checked against BouncyCastle's HKDF")
        void ratchet() {
            for (var suite : SFrameCipherSuite.Standard.values()) {
                var next = KEY_A.ratchet(suite);
                var generator = new HKDFBytesGenerator(suite.hashLength() == 64 ? new SHA512Digest()
                        : new SHA256Digest());
                generator.init(new HKDFParameters(KEY_A.material(), null,
                        "SFrame 1.0 Ratchet".getBytes(StandardCharsets.US_ASCII)));
                var expected = new byte[suite.hashLength()];
                generator.generateBytes(expected, 0, expected.length);
                assertArrayEquals(expected, next.material(), suite.name());
                assertNotEquals(KEY_A, next);
            }
        }

        @Test
        @DisplayName("derives the RFC 9605 key and salt as BouncyCastle's HKDF does, for any identifier")
        void scheduleAgainstBouncyCastle() {
            var random = FuzzInputs.random(5869);
            for (var round = 0; round < 50; round++) {
                var suite = SFrameCipherSuite.Standard.values()[round % 5];
                var kid = random.nextLong();
                var material = new byte[1 + random.nextInt(64)];
                random.nextBytes(material);
                var derived = SFrameKeySchedule.rfc9605().derive(suite, kid, SFrameBaseKey.of(material));
                assertArrayEquals(bcExpand(suite, material, "SFrame 1.0 Secret key ", kid, suite.keyLength()),
                        derived.key());
                assertArrayEquals(bcExpand(suite, material, "SFrame 1.0 Secret salt ", kid, suite.nonceLength()),
                        derived.salt());
            }
        }

        private static byte[] bcExpand(SFrameCipherSuite suite, byte[] ikm, String label, long kid, int length) {
            var generator = new HKDFBytesGenerator(suite.hashLength() == 64 ? new SHA512Digest() : new SHA256Digest());
            var info = ByteBuffer.allocate(label.length() + 10).put(label.getBytes(StandardCharsets.US_ASCII))
                    .putLong(kid).putShort((short) suite.id()).array();
            generator.init(new HKDFParameters(ikm, null, info));
            var out = new byte[length];
            generator.generateBytes(out, 0, length);
            return out;
        }

        @Test
        @DisplayName("keeps key material out of strings and hashes, wipes on request, and compares by content")
        void keyHygiene() {
            var material = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};
            var key = SFrameBaseKey.of(material);
            material[0] = 9;
            assertEquals(1, key.material()[0], "copied in");
            key.material()[1] = 9;
            assertEquals(2, key.material()[1], "copied out");
            assertFalse(key.toString().contains("1, 2"));
            assertEquals(SFrameBaseKey.of(new byte[]{1, 2, 3, 4, 5, 6, 7, 8}), key);
            assertEquals(8, key.hashCode());
            key.wipe();
            assertArrayEquals(new byte[8], key.material());
            assertThrows(IllegalArgumentException.class, () -> SFrameBaseKey.of(new byte[0]));
            var derived = SFrameDerivedKey.of(new byte[]{1, 2}, new byte[]{3});
            derived.wipe();
            assertArrayEquals(new byte[2], derived.key());
            assertArrayEquals(new byte[1], derived.salt());
        }
    }

    @Nested
    @DisplayName("buffers")
    class Buffers {
        private final SFrameContext[] contexts = pair(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_64, 1);

        @ParameterizedTest(name = "{0}")
        @ValueSource(strings = {"heap", "slice", "direct"})
        @DisplayName("works in place on heap, offset-array and direct buffers, leaving position and limit")
        void kinds(String kind) {
            var context = contexts[0];
            var plaintext = pattern(3, 200);
            var size = 10 + context.headroom() + 200 + context.tailroom() + 10;
            var buffer = switch (kind) {
                case "heap" -> ByteBuffer.allocate(size);
                case "slice" -> ByteBuffer.allocate(size + 7).position(7).slice();
                default -> ByteBuffer.allocateDirect(size);
            };
            var offset = 10 + context.headroom();
            buffer.put(offset, plaintext);
            buffer.position(3).limit(size);
            var sealed = Frame.of(context.encrypt(1, buffer, offset, 200), buffer);
            assertEquals(3, buffer.position());
            assertEquals(offset - 1, sealed.offset, "a one-byte header right before the frame");
            assertEquals(1 + 200 + 8, sealed.length);
            var opened = contexts[1].decrypt(buffer, sealed.offset, sealed.length);
            assertArrayEquals(plaintext, Frame.of(opened, buffer).bytes());
            assertEquals(offset, FrameTransform.offsetOf(opened));
            assertEquals(3, buffer.position());
        }

        @Test
        @DisplayName("refuses read-only buffers and frames without their room")
        void refusals() {
            var context = contexts[0];
            var buffer = ByteBuffer.allocate(100);
            assertThrows(ReadOnlyBufferException.class,
                    () -> context.encrypt(1, buffer.asReadOnlyBuffer(), context.headroom(), 10));
            assertThrows(ReadOnlyBufferException.class, () -> context.decrypt(buffer.asReadOnlyBuffer(), 0, 10));
            assertThrows(IndexOutOfBoundsException.class,
                    () -> context.encrypt(1, buffer, context.headroom() - 1, 10), "no headroom");
            assertThrows(IndexOutOfBoundsException.class,
                    () -> context.encrypt(1, buffer, context.headroom(), 100 - context.headroom()), "no tailroom");
            assertThrows(IndexOutOfBoundsException.class, () -> context.decrypt(buffer, 90, 11));
            assertThrows(IndexOutOfBoundsException.class, () -> context.decrypt(buffer, -1, 5));
            assertEquals(0, context.statistics().encrypted());
            assertEquals(OptionalLong.of(0), context.nextCounter(1), "a refused frame takes no counter");
        }
    }

    @Nested
    @DisplayName("custom SPIs")
    class Custom {
        /// A private-use suite that reuses the AES-GCM cipher under another identifier.
        record PrivateSuite(int id, int nonceLength, int tagLength) implements CustomSFrameCipherSuite {
            @Override
            public String name() {
                return "PRIVATE_GCM";
            }

            @Override
            public int keyLength() {
                return 16;
            }

            @Override
            public String hmacAlgorithm() {
                return "HmacSHA256";
            }

            @Override
            public int hashLength() {
                return 32;
            }

            @Override
            public SFrameCipher newCipher(SFrameDerivedKey key) {
                return new XorCipher(key.key());
            }
        }

        /// A toy cipher for the custom-suite path: XOR with the key and a 4-byte additive checksum tag.
        static final class XorCipher implements CustomSFrameCipher {
            private final byte[] key;

            XorCipher(byte[] key) {
                this.key = key;
            }

            @Override
            public int tagLength() {
                return 4;
            }

            private int sum(byte[] nonce, byte[] buffer, int from, int to, byte[] meta, int metaOffset, int metaLength) {
                var sum = 0;
                for (var b : nonce) {
                    sum = sum * 31 + b;
                }
                for (var index = from; index < to; index++) {
                    sum = sum * 31 + buffer[index];
                }
                for (var index = metaOffset; index < metaOffset + metaLength; index++) {
                    sum = sum * 31 + meta[index];
                }
                return sum;
            }

            @Override
            public void seal(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int plaintextLength,
                             byte[] metadata, int metadataOffset, int metadataLength) {
                var start = headerOffset + headerLength;
                for (var index = 0; index < plaintextLength; index++) {
                    buffer[start + index] ^= key[index % key.length];
                }
                var sum = sum(nonce, buffer, headerOffset, start + plaintextLength, metadata, metadataOffset,
                        metadataLength);
                ByteBuffer.wrap(buffer).putInt(start + plaintextLength, sum);
            }

            @Override
            public boolean open(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int ciphertextLength,
                                byte[] metadata, int metadataOffset, int metadataLength) {
                var start = headerOffset + headerLength;
                var length = ciphertextLength - 4;
                if (length < 0 || ByteBuffer.wrap(buffer).getInt(start + length) != sum(nonce, buffer, headerOffset,
                        start + length, metadata, metadataOffset, metadataLength)) {
                    return false;
                }
                for (var index = 0; index < length; index++) {
                    buffer[start + index] ^= key[index % key.length];
                }
                return true;
            }

            @Override
            public void wipe() {
                Arrays.fill(key, (byte) 0);
            }
        }

        @Test
        @DisplayName("runs a private-use suite through its own cipher")
        void suite() {
            var suite = new PrivateSuite(0xF001, 12, 4);
            var contexts = pair(suite, 7);
            assertEquals(4, contexts[0].tailroom());
            var sealed = seal(contexts[0], 7, pattern(7, 33));
            assertArrayEquals(pattern(7, 33), open(contexts[1], sealed.bytes()));
        }

        @Test
        @DisplayName("refuses a custom suite whose sizes would weaken it")
        void suiteChecks() {
            assertThrows(IllegalArgumentException.class, () -> SFrameContext.of(new PrivateSuite(0, 12, 4)));
            assertThrows(IllegalArgumentException.class, () -> SFrameContext.of(new PrivateSuite(0x1_0000, 12, 4)));
            assertThrows(IllegalArgumentException.class, () -> SFrameContext.of(new PrivateSuite(0xF001, 7, 4)),
                    "a nonce shorter than the counter");
            assertThrows(IllegalArgumentException.class, () -> SFrameContext.of(new PrivateSuite(0xF001, 12, 3)),
                    "a tag shorter than 32 bits");
            var mismatched = SFrameContext.of(new PrivateSuite(0xF001, 12, 8));
            assertThrows(IllegalArgumentException.class, () -> mismatched.addEncryptionKey(1, KEY_A),
                    "the cipher's tag differs from the suite's");
        }

        @Test
        @DisplayName("runs a custom header codec and key schedule, and checks what the schedule derives")
        void codecAndSchedule() {
            // A fixed-width header: 8 bytes of key identifier, then 8 of counter
            var fixed = new CustomSFrameHeaderCodec() {
                @Override
                public int maxLength() {
                    return 16;
                }

                @Override
                public int encodedLength(long keyId, long counter) {
                    return 16;
                }

                @Override
                public int encode(long keyId, long counter, byte[] buffer, int offset) {
                    ByteBuffer.wrap(buffer).putLong(offset, keyId).putLong(offset + 8, counter);
                    return 16;
                }

                @Override
                public int decodedLength(byte[] buffer, int offset, int available) {
                    return available < 16 ? -1 : 16;
                }

                @Override
                public long keyId(byte[] buffer, int offset) {
                    return ByteBuffer.wrap(buffer).getLong(offset);
                }

                @Override
                public long counter(byte[] buffer, int offset) {
                    return ByteBuffer.wrap(buffer).getLong(offset + 8);
                }
            };
            CustomSFrameKeySchedule schedule = (suite, keyId, baseKey) -> SFrameDerivedKey.of(
                    Arrays.copyOf(baseKey.material(), suite.keyLength()), new byte[suite.nonceLength()]);
            var suite = SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128;
            var sender = SFrameContext.builder(suite).headerCodec(fixed).keySchedule(schedule).build();
            var receiver = SFrameContext.builder(suite).headerCodec(fixed).keySchedule(schedule).build();
            sender.addEncryptionKey(3, KEY_A);
            receiver.addDecryptionKey(3, KEY_A);
            assertEquals(16, sender.headroom());
            var sealed = seal(sender, 3, pattern(3, 50));
            assertEquals(16 + 50 + 16, sealed.length);
            assertEquals(3, sealed.buffer.getLong(sealed.offset));
            assertArrayEquals(pattern(3, 50), open(receiver, sealed.bytes()));

            CustomSFrameKeySchedule wrong = (s, keyId, baseKey) -> SFrameDerivedKey.of(new byte[5], new byte[12]);
            var broken = SFrameContext.builder(suite).keySchedule(wrong).build();
            assertThrows(IllegalArgumentException.class, () -> broken.addDecryptionKey(1, KEY_A));
            assertThrows(IllegalArgumentException.class, () -> SFrameContext.builder(suite).headerCodec(
                    new CustomSFrameHeaderCodec() {
                        public int maxLength() {
                            return 0;
                        }

                        public int encodedLength(long keyId, long counter) {
                            return 0;
                        }

                        public int encode(long keyId, long counter, byte[] buffer, int offset) {
                            return 0;
                        }

                        public int decodedLength(byte[] buffer, int offset, int available) {
                            return -1;
                        }

                        public long keyId(byte[] buffer, int offset) {
                            return 0;
                        }

                        public long counter(byte[] buffer, int offset) {
                            return 0;
                        }
                    }));
        }

        @Test
        @DisplayName("checks the replay window and the failure budget it is given")
        void builderChecks() {
            var builder = SFrameContext.builder(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128);
            assertThrows(IllegalArgumentException.class, () -> builder.replayWindow(32));
            assertThrows(IllegalArgumentException.class, () -> builder.replayWindow(100));
            assertThrows(IllegalArgumentException.class, () -> builder.replayWindow(SFrameContext.MAX_REPLAY_WINDOW * 2));
            assertThrows(IllegalArgumentException.class, () -> builder.retiredKeyFailureBudget(-1));
            assertEquals(64, builder.replayWindow(64).build().replayWindow());
            assertEquals(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128, SFrameCipherSuite.ofId(4).orElseThrow());
            assertTrue(SFrameCipherSuite.ofId(0xF000).isEmpty());
        }
    }

    @Test
    @DisplayName("encrypts and decrypts from many threads at once, under one key and under several")
    void concurrency() throws InterruptedException {
        var suite = SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_80;
        var sender = SFrameContext.of(suite);
        var receiver = SFrameContext.builder(suite).replayWindow(SFrameContext.MAX_REPLAY_WINDOW).build();
        for (var kid = 0; kid < 4; kid++) {
            sender.addEncryptionKey(kid, KEY_A);
            receiver.addDecryptionKey(kid, KEY_A);
        }
        var failures = new AtomicLong();
        var threads = new ArrayList<Thread>();
        for (var worker = 0; worker < 8; worker++) {
            var kid = worker % 4;
            var seed = worker;
            threads.add(Thread.ofPlatform().start(() -> {
                for (var index = 0; index < 500; index++) {
                    var plaintext = pattern(seed * 1000 + index, 100);
                    if (!Arrays.equals(plaintext, open(receiver, seal(sender, kid, plaintext).bytes()))) {
                        failures.incrementAndGet();
                    }
                }
            }));
        }
        for (var thread : threads) {
            thread.join();
        }
        assertEquals(0, failures.get());
        assertEquals(4000, receiver.statistics().decrypted());
        for (var kid = 0; kid < 4; kid++) {
            assertEquals(OptionalLong.of(1000), sender.nextCounter(kid), "every counter used exactly once");
        }
    }
}
