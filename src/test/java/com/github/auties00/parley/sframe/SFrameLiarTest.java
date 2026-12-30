package com.github.auties00.parley.sframe;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.session.FrameTransform;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// An on-path attacker against an SFrame receiver: it replays captured ciphertexts, under the current key and under a
/// key being retired, changes their bytes, forges them under a key of its own, and changes the metadata they were
/// sealed with. Every ciphertext the attacker did not receive from the sender unchanged and for the first time must be
/// dropped, and a dropped one must not cost a genuine frame its place.
///
/// The definition of right is outside this library: the AEAD integrity of RFC 9605 section 4.4.4 (a ciphertext that
/// was changed, or sealed under another key or with other metadata, does not authenticate; section 9.4 for the
/// metadata), and the counter-based anti-replay of RFC 3711 section 3.3.2 that RFC 9605 section 9.3 points receivers to
/// (an index already received, or older than the window, is refused; the window moves only for a packet that
/// authenticated), applied to every key a receiver still decrypts with. A frame under a key whose grace period ended
/// decrypts nothing (the key no longer exists). Every case runs under every standard suite and every buffer
/// [Layout] (heap and direct frames, heap, direct and read-only metadata, mixed), and is accounted by [CaseLedger]
/// (`target/harness/sframe-lying-peer.tsv`).
@Tag("harness")
@DisplayName("A lying SFrame peer")
class SFrameLiarTest {
    /// The account of the cases.
    private static final CaseLedger LEDGER = new CaseLedger("sframe-lying-peer");

    /// The base key the sender and receiver share.
    private static final byte[] SHARED = "the shared sframe base key".getBytes(StandardCharsets.US_ASCII);

    /// A base key only the attacker holds.
    private static final byte[] ATTACKER = "the attacker's own base key".getBytes(StandardCharsets.US_ASCII);

    /// The key identifier of the frames.
    private static final long KID = 7;

    /// The replay window the receivers are built with, a literal of this test.
    private static final int WINDOW = 64;

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// The state of the receiver's key when the attacker strikes.
    enum KeyState {
        /// The key is current.
        CURRENT,
        /// The key was retired and is in its grace period.
        RETIRING
    }

    /// Where the frames and their metadata live: the receiver reads a direct buffer through other paths than a heap
    /// one, and a read-only metadata buffer through other paths again, so every attack runs over each layout.
    enum Layout {
        /// Frame and metadata in heap buffers.
        HEAP(false, false, false),
        /// Frame and metadata in direct buffers.
        DIRECT(true, true, false),
        /// The frame in a heap buffer, the metadata in a direct one.
        HEAP_FRAME_DIRECT_METADATA(false, true, false),
        /// The frame in a direct buffer, the metadata in a heap one.
        DIRECT_FRAME_HEAP_METADATA(true, false, false),
        /// The frame in a heap buffer, the metadata in a read-only view of a heap buffer.
        READ_ONLY_METADATA(false, false, true),
        /// The frame in a direct buffer, the metadata in a read-only view of a direct buffer.
        DIRECT_READ_ONLY_METADATA(true, true, true);

        private final boolean directFrame;
        private final boolean directMetadata;
        private final boolean readOnlyMetadata;

        Layout(boolean directFrame, boolean directMetadata, boolean readOnlyMetadata) {
            this.directFrame = directFrame;
            this.directMetadata = directMetadata;
            this.readOnlyMetadata = readOnlyMetadata;
        }

        /// {@return a frame buffer of `length` bytes holding `bytes` from `offset`}
        ByteBuffer frame(int length, byte[] bytes, int offset) {
            var buffer = directFrame ? ByteBuffer.allocateDirect(length) : ByteBuffer.allocate(length);
            buffer.put(offset, bytes);
            return buffer;
        }

        /// {@return a buffer holding `metadata`}
        ByteBuffer metadata(byte[] metadata) {
            var buffer = directMetadata ? ByteBuffer.allocateDirect(metadata.length) : ByteBuffer.allocate(metadata.length);
            buffer.put(0, metadata);
            return readOnlyMetadata ? buffer.asReadOnlyBuffer() : buffer;
        }
    }

    /// The layout of the case running on this thread, which every [Scene] it builds uses.
    private static final ThreadLocal<Layout> LAYOUT = ThreadLocal.withInitial(() -> Layout.HEAP);

    /// A sender, a receiver with a hand-driven clock, and the attacker's own sender.
    private static final class Scene {
        /// The time of the receiver's clock, in nanoseconds.
        private final AtomicLong now = new AtomicLong();

        /// The genuine sender.
        private final SFrameContext sender;

        /// The receiver.
        private final SFrameContext receiver;

        /// Creates the scene.
        private Scene(SFrameCipherSuite suite) {
            MonotonicClock clock = now::get;
            sender = SFrameContext.of(suite);
            sender.addEncryptionKey(KID, SFrameBaseKey.of(SHARED));
            // the failure budget of a retired key is a policy of this library, which these attacks stay under
            receiver = SFrameContext.builder(suite).clock(clock).replayWindow(WINDOW)
                    .retiredKeyFailureBudget(Integer.MAX_VALUE).build();
            receiver.addDecryptionKey(KID, SFrameBaseKey.of(SHARED));
        }

        /// Puts the receiver's key into a state.
        private void enter(KeyState state) {
            if (state == KeyState.RETIRING) {
                receiver.retireKey(KID, Duration.ofHours(1));
            }
        }

        /// {@return the ciphertext of `plaintext` from the genuine sender}
        private byte[] seal(byte[] plaintext) {
            return seal(sender, plaintext, null);
        }

        /// {@return the ciphertext of `plaintext` from a sender, with `metadata` authenticated when not `null`}
        private static byte[] seal(SFrameContext from, byte[] plaintext, byte[] metadata) {
            var layout = LAYOUT.get();
            var buffer = layout.frame(from.headroom() + plaintext.length + from.tailroom(), plaintext, from.headroom());
            var range = metadata == null ? from.encrypt(KID, buffer, from.headroom(), plaintext.length)
                    : from.encrypt(KID, buffer, from.headroom(), plaintext.length, layout.metadata(metadata), 0,
                    metadata.length);
            var out = new byte[FrameTransform.lengthOf(range)];
            buffer.get(FrameTransform.offsetOf(range), out);
            return out;
        }

        /// {@return the plaintext the receiver makes of a copy of `ciphertext`, or `null` when it drops it}
        private byte[] open(byte[] ciphertext) {
            return open(ciphertext, null);
        }

        /// {@return the plaintext the receiver makes of a copy of `ciphertext` with `metadata`, or `null`}
        private byte[] open(byte[] ciphertext, byte[] metadata) {
            var layout = LAYOUT.get();
            var buffer = layout.frame(ciphertext.length, ciphertext, 0);
            var range = metadata == null ? receiver.decrypt(buffer, 0, ciphertext.length)
                    : receiver.decrypt(buffer, 0, ciphertext.length, layout.metadata(metadata), 0, metadata.length);
            if (range == FrameTransform.DROP) {
                return null;
            }
            var out = new byte[FrameTransform.lengthOf(range)];
            buffer.get(FrameTransform.offsetOf(range), out);
            return out;
        }
    }

    /// {@return a recognisable frame of `index`}
    private static byte[] frame(int index) {
        var out = new byte[40];
        for (var position = 0; position < out.length; position++) {
            out[position] = (byte) (index * 31 + position * 7 + 1);
        }
        return out;
    }

    /// A case body.
    @FunctionalInterface
    private interface Attack {
        /// Runs the attack.
        void run(SFrameCipherSuite suite, KeyState state) throws Exception;
    }

    /// Adds a case for every suite, key state and buffer layout; the heap layout keeps the ids it had.
    private static void add(List<DynamicTest> tests, String name, Attack attack) {
        for (var suite : SFrameCipherSuite.Standard.values()) {
            for (var state : KeyState.values()) {
                for (var layout : Layout.values()) {
                    var id = name + "/" + suite.name().toLowerCase(Locale.ROOT) + "/" + state.name().toLowerCase(Locale.ROOT)
                            + (layout == Layout.HEAP ? "" : "/" + layout.name().toLowerCase(Locale.ROOT).replace('_', '-'));
                    tests.add(LEDGER.test(id, () -> {
                        LAYOUT.set(layout);
                        try {
                            attack.run(suite, state);
                        } finally {
                            LAYOUT.remove();
                        }
                    }));
                }
            }
        }
    }

    @TestFactory
    @DisplayName("the receiver drops what the attacker replays, changes or forges")
    Stream<DynamicTest> attacks() {
        var tests = new ArrayList<DynamicTest>();
        add(tests, "replay-after-delivery", (suite, state) -> {
            var scene = new Scene(suite);
            var captured = scene.seal(frame(0));
            assertArrayEquals(frame(0), scene.open(captured), "the genuine frame");
            scene.enter(state);
            assertNull(scene.open(captured), "the replayed frame (RFC 3711 section 3.3.2)");
            assertArrayEquals(frame(1), scene.open(scene.seal(frame(1))), "the next genuine frame");
        });
        add(tests, "replay-in-state", (suite, state) -> {
            var scene = new Scene(suite);
            var captured = scene.seal(frame(0));
            scene.enter(state);
            assertArrayEquals(frame(0), scene.open(captured), "the genuine frame");
            for (var attempt = 0; attempt < 3; attempt++) {
                assertNull(scene.open(captured), "replay " + attempt + " (RFC 3711 section 3.3.2)");
            }
        });
        add(tests, "replay-reordered", (suite, state) -> {
            var scene = new Scene(suite);
            var frames = new ArrayList<byte[]>();
            for (var index = 0; index < 16; index++) {
                frames.add(scene.seal(frame(index)));
            }
            scene.enter(state);
            for (var index = frames.size() - 1; index >= 0; index--) {
                assertArrayEquals(frame(index), scene.open(frames.get(index)), "frame " + index + ", out of order");
            }
            for (var index = 0; index < frames.size(); index++) {
                assertNull(scene.open(frames.get(index)), "replay of frame " + index);
            }
        });
        add(tests, "changed-byte", (suite, state) -> {
            var scene = new Scene(suite);
            scene.enter(state);
            var genuine = scene.seal(frame(0));
            for (var position = 0; position < genuine.length; position++) {
                for (var bit : new int[]{0x01, 0x80}) {
                    var changed = genuine.clone();
                    changed[position] ^= (byte) bit;
                    assertNull(scene.open(changed), "byte " + position + " changed by " + bit + " (RFC 9605 section "
                            + "4.4.4)");
                }
            }
            assertArrayEquals(frame(0), scene.open(genuine), "the genuine frame after the changed copies");
        });
        add(tests, "forged-under-own-key", (suite, state) -> {
            var scene = new Scene(suite);
            scene.enter(state);
            var attacker = SFrameContext.of(suite);
            attacker.addEncryptionKey(KID, SFrameBaseKey.of(ATTACKER));
            assertNull(scene.open(Scene.seal(attacker, frame(0), null)), "a frame under the attacker's key");
            assertArrayEquals(frame(0), scene.open(scene.seal(frame(0))), "the genuine frame of the same counter");
        });
        add(tests, "forged-ahead-of-window", (suite, state) -> {
            var scene = new Scene(suite);
            assertArrayEquals(frame(0), scene.open(scene.seal(frame(0))), "the genuine frame");
            scene.enter(state);
            var attacker = SFrameContext.of(suite);
            attacker.addEncryptionKey(KID, SFrameBaseKey.of(ATTACKER), 1_000_000);
            assertNull(scene.open(Scene.seal(attacker, frame(9), null)), "a forged frame far ahead");
            // a forged frame does not move the window (RFC 3711 section 3.3.2): the next genuine one is still taken
            assertArrayEquals(frame(1), scene.open(scene.seal(frame(1))), "the next genuine frame");
        });
        add(tests, "other-metadata", (suite, state) -> {
            var scene = new Scene(suite);
            scene.enter(state);
            var metadata = "rtp header extension".getBytes(StandardCharsets.US_ASCII);
            var sealed = Scene.seal(scene.sender, frame(0), metadata);
            var other = metadata.clone();
            other[0] ^= 1;
            assertNull(scene.open(sealed, other), "other metadata (RFC 9605 section 9.4)");
            assertNull(scene.open(sealed), "no metadata");
            assertArrayEquals(frame(0), scene.open(sealed, metadata), "the genuine metadata");
        });
        add(tests, "older-than-window", (suite, state) -> {
            var scene = new Scene(suite);
            var held = scene.seal(frame(0));
            byte[] last = null;
            for (var index = 1; index <= 4 * WINDOW; index++) {
                last = scene.seal(frame(index));
                assertArrayEquals(frame(index), scene.open(last), "genuine frame " + index);
            }
            scene.enter(state);
            assertNull(scene.open(held), "a frame " + 4 * WINDOW + " counters older than the newest");
            assertNull(scene.open(last), "a replay of the newest");
        });
        // A held frame whose slot of the window's ring no accepted counter shares, so only the age refuses it: the
        // window remembers just the WINDOW counters below the newest (RFC 3711 section 3.3.2), and a counter older
        // than that MUST be dropped whatever its bit says.
        add(tests, "older-than-window-after-loss", (suite, state) -> {
            var scene = new Scene(suite);
            var frames = new ArrayList<byte[]>();
            for (var index = 0; index <= WINDOW + 6; index++) {
                frames.add(scene.seal(frame(index)));
            }
            // counter 5 is held back, and counter 5 + WINDOW, the one counter whose slot it shares, is lost
            for (var index = 0; index <= WINDOW + 6; index++) {
                if (index != 5 && index != 5 + WINDOW) {
                    assertArrayEquals(frame(index), scene.open(frames.get(index)), "genuine frame " + index);
                }
            }
            scene.enter(state);
            assertNull(scene.open(frames.get(5)), "a frame " + (WINDOW + 1) + " counters older than the newest");
        });
        add(tests, "older-than-window-after-jump", (suite, state) -> {
            var scene = new Scene(suite);
            var frames = new ArrayList<byte[]>();
            for (var index = 0; index <= 2 * WINDOW + 2; index++) {
                frames.add(scene.seal(frame(index)));
            }
            // counter 1 is held back; 2 to WINDOW arrive, then the window jumps past its whole width
            for (var index = 2; index <= WINDOW; index++) {
                assertArrayEquals(frame(index), scene.open(frames.get(index)), "genuine frame " + index);
            }
            var newest = 2 * WINDOW + 2;
            assertArrayEquals(frame(newest), scene.open(frames.get(newest)), "genuine frame " + newest);
            scene.enter(state);
            assertNull(scene.open(frames.get(1)), "a frame " + (newest - 1) + " counters older than the newest");
            assertArrayEquals(frame(newest - 1), scene.open(frames.get(newest - 1)),
                    "a frame just below the newest, within the window and never seen");
        });
        for (var suite : SFrameCipherSuite.Standard.values()) {
            var id = "after-grace/" + suite.name().toLowerCase(Locale.ROOT);
            tests.add(LEDGER.test(id, () -> {
                var scene = new Scene(suite);
                var held = scene.seal(frame(0));
                scene.receiver.retireKey(KID, Duration.ofSeconds(2));
                scene.now.addAndGet(Duration.ofSeconds(3).toNanos());
                assertNull(scene.open(held), "a frame under a key whose grace period ended");
                assertEquals(false, scene.receiver.hasKey(KID), "the key is gone once its grace ended");
            }));
        }
        return tests.stream();
    }
}
