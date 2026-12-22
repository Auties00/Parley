package com.github.auties00.parley.sframe;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.session.FrameTransform;

import java.nio.ByteBuffer;
import java.nio.ReadOnlyBufferException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;

/// An SFrame context (RFC 9605 Appendix A): one cipher suite, the keys of the key identifiers it knows, and the
/// encryption and decryption of frames under them, in place.
///
/// SFrame encrypts a media frame, or one packet's payload, end to end: the key comes from the application's key
/// management and stays between the endpoints, so a selective forwarding unit or a relay routes the media without
/// being able to read it. The ciphertext is a short header (the key identifier and a counter) followed by the
/// encrypted frame and an authentication tag:
///
/// ```text
/// |  header (1 to 17 bytes)  |  encrypted frame  |  tag (4 to 16 bytes)  |
/// ```
///
/// {@snippet lang = java :
/// var baseKey = SFrameBaseKey.of(secretFromKeyManagement);
/// var sender = SFrameContext.of(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128);
/// sender.addEncryptionKey(7, baseKey);
/// var receiver = SFrameContext.of(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128);
/// receiver.addDecryptionKey(7, baseKey);
/// baseKey.wipe();
///
/// // The frame sits at [offset, offset + length) with headroom() bytes before it and tailroom() after it
/// long sealed = sender.encrypt(7, buffer, offset, length);
/// long opened = receiver.decrypt(buffer, FrameTransform.offsetOf(sealed), FrameTransform.lengthOf(sealed));
/// if (opened == FrameTransform.DROP) {
///     // forged, corrupted, replayed, or under a key this side does not have
/// }
/// }
///
/// [SFrameTransform] plugs a context into the RTP streams and jitter buffers of the `rtp.session` and `jitter`
/// packages, and into the senders and receivers of a peer connection.
///
/// # In place
///
/// [#encrypt(long, ByteBuffer, int, int)] encrypts the bytes at `[offset, offset + length)`, writes the header into the
/// [#headroom()] bytes before them and the tag into the [#tailroom()] bytes after them, and returns where the
/// ciphertext lies, packed as [FrameTransform#range(int, int)] packs it (the header is shorter than the headroom when
/// the key identifier and counter are small, so the ciphertext starts at `offset - headerLength`).
/// [#decrypt(ByteBuffer, int, int)] decrypts a ciphertext where it lies and returns where the plaintext lies, between
/// the header and the tag, or [FrameTransform#DROP]. Neither changes a buffer's position or limit. A heap buffer is
/// worked on directly; a direct buffer is copied into a scratch array of the context and back, under one lock the
/// direct-buffer operations of the context share. A read-only buffer cannot be worked on in place.
///
/// The optional metadata of RFC 9605 section 9.4 is authenticated with the header but neither encrypted nor sent:
/// both sides must supply the same bytes, typically from fields the transport carries in the clear, such as an RTP
/// header extension a forwarding unit reads. It must not overlap the frame.
///
/// # Keys
///
/// Every key belongs to one key identifier (KID), an unsigned 64-bit value, and is either an encryption key or a
/// decryption key, never both, as RFC 9605 section 4.4.1 requires: a key two parties encrypted with would repeat
/// nonces. The context derives each key's AEAD key and salt from its base key once, when it is added, through its
/// [key schedule][SFrameKeySchedule], and wipes them when the key is removed or the context closed.
///
/// An encryption key counts its frames: each one takes the next counter, from zero or from the first counter given,
/// and is never encrypted twice under one counter, since the counter is the nonce. When the last counter, `2^64 - 1`,
/// has been used the key encrypts no more. The context remembers the counter each encryption key it removed had
/// reached, and refuses to take that key identifier back below it, so removing and re-adding a key cannot repeat a
/// nonce. An application that persists a context stores the next counter ([#nextCounter(long)]) before it encrypts
/// with it (RFC 9605 section 9.1).
///
/// A decryption key added again under an identifier it had before starts with an empty replay window: the context
/// cannot tell a new base key from the old one, and a new base key restarts its sender's counters. Adding the same
/// base key again under the same identifier therefore lets the frames sent under it before be replayed; a new key
/// takes a new identifier, as a rotation does, or the identifier of an epoch whose old key the new one replaces (RFC
/// 9605 section 5.2).
///
/// # Rotation
///
/// A new key gets a new key identifier. The receivers take it first, then the sender switches to it, then the old
/// key goes:
///
/// {@snippet lang = java :
/// receiver.addDecryptionKey(8, nextKey);            // every receiver, before the sender uses the key
/// sender.addEncryptionKey(8, nextKey);
/// encryptor.setKeyId(8);                            // the SFrameTransform of the sender
/// sender.removeKey(7);
/// receiver.retireKey(7, Duration.ofSeconds(2));     // frames still in flight under the old key decrypt
/// }
///
/// A retired decryption key decrypts until its grace period ends, or until more ciphertexts under it fail
/// authentication than the [budget][Builder#retiredKeyFailureBudget(int)] allows, whichever comes first: an attacker
/// who floods forged frames under the old key identifier only ends the grace period early. A ciphertext under a key
/// identifier the context does not know is dropped and counted; RFC 9605 section 4.4.4 lets a receiver buffer it until
/// its key arrives, which this context leaves to the application.
///
/// # Replay
///
/// Each decryption key keeps a window of the counters it accepted (RFC 9605 section 9.3), [#DEFAULT_REPLAY_WINDOW]
/// wide unless the builder sets another width: a ciphertext whose counter was accepted before, or is older than the
/// window, is dropped, so a ciphertext an attacker captured, or forged once against a short tag, cannot be replayed.
/// The window is updated only by a ciphertext that authenticated.
///
/// # Threading
///
/// A context is thread-safe. Each key has its own lock, which serializes the frames encrypted, or decrypted, under
/// that key; frames in heap buffers under different keys run in parallel. Frames in direct buffers are copied into a
/// scratch array of the context and back under one lock the whole context shares, so they run one at a time whatever
/// their keys: a caller that needs frames under different keys worked on in parallel passes heap buffers. Adding,
/// removing and retiring keys swap an immutable key table under a lock of their own, so frames never wait for a key
/// change. No operation blocks beyond these locks, so a context may run on the network threads of the RTP streams.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html RFC 9605: Secure Frame (SFrame): Lightweight Authenticated Encryption for Real-Time Media
public final class SFrameContext implements AutoCloseable {
    /// The default width of a decryption key's replay window, in counters.
    public static final int DEFAULT_REPLAY_WINDOW = 1024;

    /// The widest replay window, in counters.
    public static final int MAX_REPLAY_WINDOW = 1 << 15;

    /// The shortest tag, in bytes, under which [Builder#disableReplayProtection()] may turn replay protection off: 80
    /// bits, the shortest tag RFC 9605 section 4.5 gives without the caveat of section 7.5.
    public static final int MIN_TAG_LENGTH_WITHOUT_REPLAY = 10;

    /// The default number of authentication failures a retired key tolerates before it is removed early.
    public static final int DEFAULT_RETIRED_KEY_FAILURE_BUDGET = 64;

    /// The metadata of a frame that has none.
    private static final byte[] NO_METADATA = new byte[0];

    /// The cipher suite.
    private final SFrameCipherSuite suite;

    /// The header codec.
    private final SFrameHeaderCodec codec;

    /// The key schedule.
    private final SFrameKeySchedule schedule;

    /// The width of each decryption key's replay window, or `0` when replay protection is disabled.
    private final int replayWindow;

    /// The clock the grace periods of retired keys run on.
    private final MonotonicClock clock;

    /// The authentication failures a retired key tolerates.
    private final int retiredKeyFailureBudget;

    /// The longest header, the headroom an encryption needs.
    private final int headroom;

    /// The tag length of the suite, the tailroom an encryption needs.
    private final int tagLength;

    /// Guards [#table], [#usedCounters], [#exhaustedKeyIds] and [#closed].
    private final Object keysLock = new Object();

    /// The keys, immutable and swapped whole under [#keysLock], read without it.
    private volatile KeyTable table = KeyTable.EMPTY;

    /// The next counter each removed encryption key had reached, by key identifier.
    private final Map<Long, Long> usedCounters = new HashMap<>();

    /// The key identifiers of removed encryption keys that had used their last counter.
    private final Set<Long> exhaustedKeyIds = new HashSet<>();

    /// Whether [#close()] ran.
    private boolean closed;

    /// Guards the scratch arrays of the operations on direct buffers.
    private final Object stagingLock = new Object();

    /// The scratch copy of a frame in a direct buffer; guarded by [#stagingLock].
    private byte[] staging = NO_METADATA;

    /// The scratch copy of metadata in a direct buffer; guarded by [#stagingLock].
    private byte[] stagingMetadata = NO_METADATA;

    /// [SFrameStatistics#encrypted()].
    private final LongAdder encrypted = new LongAdder();

    /// [SFrameStatistics#decrypted()].
    private final LongAdder decrypted = new LongAdder();

    /// [SFrameStatistics#malformed()].
    private final LongAdder malformed = new LongAdder();

    /// [SFrameStatistics#unknownKey()].
    private final LongAdder unknownKey = new LongAdder();

    /// [SFrameStatistics#authenticationFailures()].
    private final LongAdder authenticationFailures = new LongAdder();

    /// [SFrameStatistics#replays()].
    private final LongAdder replays = new LongAdder();

    /// [SFrameStatistics#expiredKeys()].
    private final LongAdder expiredKeys = new LongAdder();

    /// Creates a context from a checked builder.
    private SFrameContext(Builder builder) {
        this.suite = builder.suite;
        this.codec = builder.codec;
        this.schedule = builder.schedule;
        this.replayWindow = builder.replayWindow;
        this.clock = builder.clock;
        this.retiredKeyFailureBudget = builder.retiredKeyFailureBudget;
        this.headroom = codec.maxLength();
        this.tagLength = suite.tagLength();
    }

    /// {@return a builder of a context of `suite`, with the RFC 9605 header and key schedule and a replay window of
    /// [#DEFAULT_REPLAY_WINDOW] counters}
    ///
    /// @param suite the cipher suite
    /// @throws IllegalArgumentException if `suite` is a custom suite whose sizes break its contract
    public static Builder builder(SFrameCipherSuite suite) {
        return new Builder(suite);
    }

    /// {@return a context of `suite` with every default: the RFC 9605 header and key schedule, and a replay window of
    /// [#DEFAULT_REPLAY_WINDOW] counters}
    ///
    /// @param suite the cipher suite
    /// @throws IllegalArgumentException if `suite` is a custom suite whose sizes break its contract
    public static SFrameContext of(SFrameCipherSuite suite) {
        return builder(suite).build();
    }

    /// {@return the cipher suite}
    public SFrameCipherSuite suite() {
        return suite;
    }

    /// {@return the header codec}
    public SFrameHeaderCodec headerCodec() {
        return codec;
    }

    /// {@return the key schedule}
    public SFrameKeySchedule keySchedule() {
        return schedule;
    }

    /// {@return the width of each decryption key's replay window in counters, `0` when replay protection is disabled}
    public int replayWindow() {
        return replayWindow;
    }

    /// {@return the bytes an encryption needs before the frame: the longest header}
    public int headroom() {
        return headroom;
    }

    /// {@return the bytes an encryption needs after the frame: the tag}
    public int tailroom() {
        return tagLength;
    }

    /// Adds the encryption key of `keyId`, whose counter starts at zero.
    ///
    /// @param keyId   the key identifier, unsigned
    /// @param baseKey the base key, read and not kept
    /// @throws IllegalArgumentException if the context already has a key of `keyId`, or once had an encryption key of
    ///                                  it that used counters
    /// @throws IllegalStateException    if the context is closed
    public void addEncryptionKey(long keyId, SFrameBaseKey baseKey) {
        addEncryptionKey(keyId, baseKey, 0);
    }

    /// Adds the encryption key of `keyId`, whose first frame takes counter `firstCounter`: a context restored from
    /// storage passes the next counter it stored, so no counter is used twice.
    ///
    /// @param keyId        the key identifier, unsigned
    /// @param baseKey      the base key, read and not kept
    /// @param firstCounter the counter of the first frame, unsigned
    /// @throws IllegalArgumentException if the context already has a key of `keyId`, or once had an encryption key of
    ///                                  it that reached a counter above `firstCounter`, or used its last one
    /// @throws IllegalStateException    if the context is closed
    public void addEncryptionKey(long keyId, SFrameBaseKey baseKey, long firstCounter) {
        Objects.requireNonNull(baseKey, "baseKey cannot be null");
        synchronized (keysLock) {
            checkAdd(keyId);
            if (exhaustedKeyIds.contains(keyId)) {
                throw new IllegalArgumentException("the encryption key of " + Long.toUnsignedString(keyId)
                        + " used its last counter");
            }
            var used = usedCounters.get(keyId);
            if (used != null && Long.compareUnsigned(firstCounter, used) < 0) {
                throw new IllegalArgumentException("the encryption key of " + Long.toUnsignedString(keyId)
                        + " reached counter " + Long.toUnsignedString(used) + "; starting it at "
                        + Long.toUnsignedString(firstCounter) + " would repeat nonces");
            }
            var key = newKey(keyId, baseKey, true);
            key.nextCounter = firstCounter;
            table = table.with(key);
        }
    }

    /// Adds the decryption key of `keyId`.
    ///
    /// @param keyId   the key identifier, unsigned
    /// @param baseKey the base key, read and not kept
    /// @throws IllegalArgumentException if the context already has a key of `keyId`
    /// @throws IllegalStateException    if the context is closed
    public void addDecryptionKey(long keyId, SFrameBaseKey baseKey) {
        Objects.requireNonNull(baseKey, "baseKey cannot be null");
        synchronized (keysLock) {
            checkAdd(keyId);
            table = table.with(newKey(keyId, baseKey, false));
        }
    }

    /// Removes the key of `keyId` at once and wipes it; a frame being encrypted or decrypted under it finishes first.
    ///
    /// @param keyId the key identifier, unsigned
    /// @return whether the context had a key of `keyId`
    public boolean removeKey(long keyId) {
        Key key;
        synchronized (keysLock) {
            key = table.find(keyId);
            if (key == null) {
                return false;
            }
            table = table.without(keyId);
            if (key.encrypting) {
                synchronized (key.lock) {
                    if (key.exhausted) {
                        exhaustedKeyIds.add(keyId);
                    } else {
                        usedCounters.merge(keyId, key.nextCounter,
                                (old, next) -> Long.compareUnsigned(old, next) >= 0 ? old : next);
                    }
                }
            }
        }
        wipe(key);
        return true;
    }

    /// Retires the decryption key of `keyId`: it keeps decrypting the frames still in flight under it for `grace`,
    /// then is removed and wiped, or earlier, once more ciphertexts under it fail authentication than the
    /// [retired-key failure budget][Builder#retiredKeyFailureBudget(int)] allows. A key already retired gets the new
    /// grace period, counted from now, and a fresh budget; a zero grace period removes it at once.
    ///
    /// @param keyId the key identifier, unsigned
    /// @param grace how long the key keeps decrypting, non-negative
    /// @return whether the context had a decryption key of `keyId`
    /// @throws IllegalArgumentException if `grace` is negative, or `keyId` names an encryption key, which
    ///                                  [#removeKey(long)] removes
    public boolean retireKey(long keyId, Duration grace) {
        Objects.requireNonNull(grace, "grace cannot be null");
        if (grace.isNegative()) {
            throw new IllegalArgumentException("negative grace period: " + grace);
        }
        if (grace.isZero()) {
            var key = table.find(keyId);
            if (key != null && key.encrypting) {
                throw new IllegalArgumentException("retire applies to decryption keys; remove the encryption key of "
                        + Long.toUnsignedString(keyId));
            }
            return removeKey(keyId);
        }
        var nanos = saturatedNanos(grace);
        synchronized (keysLock) {
            var key = table.find(keyId);
            if (key == null) {
                return false;
            }
            if (key.encrypting) {
                throw new IllegalArgumentException("retire applies to decryption keys; remove the encryption key of "
                        + Long.toUnsignedString(keyId));
            }
            synchronized (key.lock) {
                key.retiring = true;
                key.retireDeadline = clock.nanos() + nanos;
                key.failures = 0;
            }
            return true;
        }
    }

    /// {@return whether the context has a key of `keyId`, for encryption or decryption}
    ///
    /// A retired key counts until it is removed, which happens at the first frame under it after its grace period.
    ///
    /// @param keyId the key identifier, unsigned
    public boolean hasKey(long keyId) {
        return table.find(keyId) != null;
    }

    /// {@return the counter the next frame encrypted under `keyId` takes, unsigned; empty when the context has no
    /// encryption key of `keyId`, or it used its last counter}
    ///
    /// @param keyId the key identifier, unsigned
    public OptionalLong nextCounter(long keyId) {
        var key = table.find(keyId);
        if (key == null || !key.encrypting) {
            return OptionalLong.empty();
        }
        synchronized (key.lock) {
            return key.wiped || key.exhausted ? OptionalLong.empty() : OptionalLong.of(key.nextCounter);
        }
    }

    /// Encrypts a frame in place under the encryption key of `keyId`, with no metadata.
    ///
    /// @param keyId  the key identifier, unsigned
    /// @param buffer the writable buffer holding the frame, with [#headroom()] bytes before it and [#tailroom()] after
    ///               it below its limit
    /// @param offset the absolute index of the first byte of the frame
    /// @param length the length of the frame
    /// @return where the ciphertext lies, as [FrameTransform#range(int, int)] packs it
    /// @throws IndexOutOfBoundsException if the frame and its room do not fit between index 0 and the buffer's limit
    /// @throws ReadOnlyBufferException   if the buffer is read-only
    /// @throws IllegalStateException     if the context has no encryption key of `keyId`, or that key used its last
    ///                                   counter
    public long encrypt(long keyId, ByteBuffer buffer, int offset, int length) {
        Objects.requireNonNull(buffer, "buffer cannot be null");
        return encrypt(keyId, buffer, offset, length, null, 0, 0);
    }

    /// Encrypts a frame in place under the encryption key of `keyId`, authenticating `metadata` with it.
    ///
    /// @param keyId          the key identifier, unsigned
    /// @param buffer         the writable buffer holding the frame, with [#headroom()] bytes before it and
    ///                       [#tailroom()] after it below its limit
    /// @param offset         the absolute index of the first byte of the frame
    /// @param length         the length of the frame
    /// @param metadata       the buffer holding the metadata, which may be read-only; it must not overlap the frame
    /// @param metadataOffset the absolute index of the first byte of the metadata
    /// @param metadataLength the length of the metadata
    /// @return where the ciphertext lies, as [FrameTransform#range(int, int)] packs it
    /// @throws IndexOutOfBoundsException if the frame and its room do not fit between index 0 and the buffer's limit,
    ///                                   or the metadata does not fit below its buffer's limit
    /// @throws ReadOnlyBufferException   if `buffer` is read-only
    /// @throws IllegalStateException     if the context has no encryption key of `keyId`, or that key used its last
    ///                                   counter
    /// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-9.4 RFC 9605 section 9.4: Metadata
    public long encrypt(long keyId, ByteBuffer buffer, int offset, int length, ByteBuffer metadata,
                        int metadataOffset, int metadataLength) {
        Objects.requireNonNull(buffer, "buffer cannot be null");
        if (offset < headroom || length < 0 || (long) offset + length + tagLength > buffer.limit()) {
            throw new IndexOutOfBoundsException("a frame of " + length + " bytes at " + offset + " needs " + headroom
                    + " bytes before it and " + tagLength + " after it within a limit of " + buffer.limit());
        }
        if (metadata != null) {
            Objects.checkFromIndexSize(metadataOffset, metadataLength, metadata.limit());
        }
        if (buffer.isReadOnly()) {
            throw new ReadOnlyBufferException();
        }
        var key = table.find(keyId);
        if (key == null || !key.encrypting) {
            throw new IllegalStateException("no encryption key of " + Long.toUnsignedString(keyId));
        }
        if (buffer.hasArray() && (metadata == null || metadata.hasArray())) {
            var base = buffer.arrayOffset();
            var range = seal(key, buffer.array(), base + offset, length,
                    metadata == null ? NO_METADATA : metadata.array(),
                    metadata == null ? 0 : metadata.arrayOffset() + metadataOffset, metadataLength);
            return FrameTransform.range(FrameTransform.offsetOf(range) - base, FrameTransform.lengthOf(range));
        }
        synchronized (stagingLock) {
            var scratch = staging(headroom + length + tagLength);
            buffer.get(offset, scratch, headroom, length);
            var range = seal(key, scratch, headroom, length, stagedMetadata(metadata, metadataOffset, metadataLength),
                    metadata == null || !metadata.hasArray() ? 0 : metadata.arrayOffset() + metadataOffset,
                    metadataLength);
            var start = FrameTransform.offsetOf(range);
            var size = FrameTransform.lengthOf(range);
            buffer.put(offset + start - headroom, scratch, start, size);
            return FrameTransform.range(offset + start - headroom, size);
        }
    }

    /// Decrypts a ciphertext in place, with no metadata.
    ///
    /// A ciphertext that is malformed, under a key identifier the context has no decryption key for, replayed, or
    /// that fails authentication is dropped and counted in the [statistics][#statistics()]; its bytes are then
    /// unspecified. The context never throws for the contents of a ciphertext.
    ///
    /// @param buffer the writable buffer holding the ciphertext
    /// @param offset the absolute index of the first byte of the ciphertext
    /// @param length the length of the ciphertext
    /// @return where the plaintext lies, as [FrameTransform#range(int, int)] packs it, or [FrameTransform#DROP]
    /// @throws IndexOutOfBoundsException if the ciphertext does not fit between index 0 and the buffer's limit
    /// @throws ReadOnlyBufferException   if the buffer is read-only
    public long decrypt(ByteBuffer buffer, int offset, int length) {
        Objects.requireNonNull(buffer, "buffer cannot be null");
        return decrypt(buffer, offset, length, null, 0, 0);
    }

    /// Decrypts a ciphertext in place, authenticating `metadata` with it.
    ///
    /// The metadata is the bytes the sender authenticated; a receiver must not act on them before this call returned
    /// a range (RFC 9605 section 9.4). A ciphertext that is malformed, under a key identifier the context has no
    /// decryption key for, replayed, or that fails authentication is dropped and counted in the
    /// [statistics][#statistics()]; its bytes are then unspecified.
    ///
    /// @param buffer         the writable buffer holding the ciphertext
    /// @param offset         the absolute index of the first byte of the ciphertext
    /// @param length         the length of the ciphertext
    /// @param metadata       the buffer holding the metadata, which may be read-only; it must not overlap the
    ///                       ciphertext
    /// @param metadataOffset the absolute index of the first byte of the metadata
    /// @param metadataLength the length of the metadata
    /// @return where the plaintext lies, as [FrameTransform#range(int, int)] packs it, or [FrameTransform#DROP]
    /// @throws IndexOutOfBoundsException if the ciphertext or the metadata does not fit below its buffer's limit
    /// @throws ReadOnlyBufferException   if `buffer` is read-only
    /// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-9.4 RFC 9605 section 9.4: Metadata
    public long decrypt(ByteBuffer buffer, int offset, int length, ByteBuffer metadata, int metadataOffset,
                        int metadataLength) {
        Objects.requireNonNull(buffer, "buffer cannot be null");
        Objects.checkFromIndexSize(offset, length, buffer.limit());
        if (metadata != null) {
            Objects.checkFromIndexSize(metadataOffset, metadataLength, metadata.limit());
        }
        if (buffer.isReadOnly()) {
            throw new ReadOnlyBufferException();
        }
        if (buffer.hasArray() && (metadata == null || metadata.hasArray())) {
            var base = buffer.arrayOffset();
            var range = open(buffer.array(), base + offset, length,
                    metadata == null ? NO_METADATA : metadata.array(),
                    metadata == null ? 0 : metadata.arrayOffset() + metadataOffset, metadataLength);
            return range == FrameTransform.DROP ? range
                    : FrameTransform.range(FrameTransform.offsetOf(range) - base, FrameTransform.lengthOf(range));
        }
        synchronized (stagingLock) {
            var scratch = staging(length);
            buffer.get(offset, scratch, 0, length);
            var range = open(scratch, 0, length, stagedMetadata(metadata, metadataOffset, metadataLength),
                    metadata == null || !metadata.hasArray() ? 0 : metadata.arrayOffset() + metadataOffset,
                    metadataLength);
            if (range == FrameTransform.DROP) {
                return range;
            }
            var start = FrameTransform.offsetOf(range);
            var size = FrameTransform.lengthOf(range);
            buffer.put(offset + start, scratch, start, size);
            return FrameTransform.range(offset + start, size);
        }
    }

    /// {@return the counters of what the context encrypted, decrypted and dropped since it was built}
    public SFrameStatistics statistics() {
        return new SFrameStatistics(encrypted.sum(), decrypted.sum(), malformed.sum(), unknownKey.sum(),
                authenticationFailures.sum(), replays.sum(), expiredKeys.sum());
    }

    /// Removes and wipes every key, and wipes the scratch copies of frames; later encryptions throw, later
    /// decryptions drop their ciphertexts as under an unknown key, and later key additions throw. A second call has
    /// no effect.
    @Override
    public void close() {
        KeyTable keys;
        synchronized (keysLock) {
            if (closed) {
                return;
            }
            closed = true;
            keys = table;
            table = KeyTable.EMPTY;
        }
        for (var key : keys.keys) {
            if (key != null) {
                wipe(key);
            }
        }
        synchronized (stagingLock) {
            Arrays.fill(staging, (byte) 0);
            Arrays.fill(stagingMetadata, (byte) 0);
        }
    }

    /// {@return the suite and the number of keys, without key material}
    @Override
    public String toString() {
        return "SFrameContext[suite=" + suite.name() + ", keys=" + table.count + "]";
    }

    /// Encrypts in an array: takes the next counter, writes the header before `at`, seals, and counts the frame.
    ///
    /// @return the ciphertext's range in the array
    private long seal(Key key, byte[] array, int at, int length, byte[] metadata, int metadataOffset,
                      int metadataLength) {
        int headerOffset;
        int headerLength;
        synchronized (key.lock) {
            if (key.wiped) {
                throw new IllegalStateException("the encryption key of " + Long.toUnsignedString(key.keyId)
                        + " was removed");
            }
            if (key.exhausted) {
                throw new IllegalStateException("the encryption key of " + Long.toUnsignedString(key.keyId)
                        + " used its last counter");
            }
            var counter = key.nextCounter;
            // The counter is claimed before the frame is sealed, so a failure below never lets it be used twice
            if (counter == -1L) {
                key.exhausted = true;
            } else {
                key.nextCounter = counter + 1;
            }
            headerLength = codec.encodedLength(key.keyId, counter);
            if (headerLength < 1 || headerLength > headroom) {
                throw new IllegalStateException("the header codec wrote " + headerLength
                        + " bytes, outside 1 to its maximum of " + headroom);
            }
            headerOffset = at - headerLength;
            codec.encode(key.keyId, counter, array, headerOffset);
            key.nonceFor(counter);
            key.cipher.seal(key.nonce, array, headerOffset, headerLength, length, metadata, metadataOffset,
                    metadataLength);
        }
        encrypted.increment();
        return FrameTransform.range(headerOffset, headerLength + length + tagLength);
    }

    /// Decrypts in an array: parses the header, finds the key, checks the replay window, opens, and counts the result.
    ///
    /// @return the plaintext's range in the array, or [FrameTransform#DROP]
    private long open(byte[] array, int at, int length, byte[] metadata, int metadataOffset, int metadataLength) {
        var headerLength = codec.decodedLength(array, at, length);
        if (headerLength < 0 || length - headerLength < tagLength) {
            malformed.increment();
            return FrameTransform.DROP;
        }
        var key = table.find(codec.keyId(array, at));
        if (key == null || key.encrypting) {
            unknownKey.increment();
            return FrameTransform.DROP;
        }
        var counter = codec.counter(array, at);
        var ciphertextLength = length - headerLength;
        var expire = false;
        var result = FrameTransform.DROP;
        synchronized (key.lock) {
            if (key.wiped || key.expired) {
                unknownKey.increment();
                return FrameTransform.DROP;
            }
            if (key.retiring && clock.nanos() - key.retireDeadline >= 0) {
                key.expired = true;
                expire = true;
                unknownKey.increment();
            } else if (key.window != null && !key.window.isFresh(counter)) {
                replays.increment();
            } else {
                key.nonceFor(counter);
                if (key.cipher.open(key.nonce, array, at, headerLength, ciphertextLength, metadata, metadataOffset,
                        metadataLength)) {
                    if (key.window != null) {
                        key.window.accept(counter);
                    }
                    decrypted.increment();
                    result = FrameTransform.range(at + headerLength, ciphertextLength - tagLength);
                } else {
                    authenticationFailures.increment();
                    if (key.retiring && ++key.failures > retiredKeyFailureBudget) {
                        key.expired = true;
                        expire = true;
                    }
                }
            }
        }
        if (expire) {
            expire(key);
        }
        return result;
    }

    /// Removes a retired key whose grace ended, unless another key of its identifier replaced it meanwhile.
    private void expire(Key key) {
        synchronized (keysLock) {
            if (table.find(key.keyId) == key) {
                table = table.without(key.keyId);
            }
        }
        wipe(key);
        expiredKeys.increment();
    }

    /// Throws unless a key of `keyId` can be added.
    private void checkAdd(long keyId) {
        if (closed) {
            throw new IllegalStateException("the context is closed");
        }
        if (table.find(keyId) != null) {
            throw new IllegalArgumentException("the context already has a key of " + Long.toUnsignedString(keyId)
                    + "; remove it first");
        }
    }

    /// {@return a new key of `keyId`, derived from `baseKey` through the key schedule and checked against the suite}
    private Key newKey(long keyId, SFrameBaseKey baseKey, boolean encrypting) {
        var derived = schedule.derive(suite, keyId, baseKey);
        try {
            if (derived.keyLength() != suite.keyLength() || derived.saltLength() != suite.nonceLength()) {
                throw new IllegalArgumentException("the key schedule derived a " + derived.keyLength()
                        + "-byte key and a " + derived.saltLength() + "-byte salt; " + suite.name() + " needs "
                        + suite.keyLength() + " and " + suite.nonceLength());
            }
            var cipher = suite.newCipher(derived);
            if (cipher.tagLength() != tagLength) {
                cipher.wipe();
                throw new IllegalArgumentException("the cipher of " + suite.name() + " has a " + cipher.tagLength()
                        + "-byte tag; the suite declares " + tagLength);
            }
            var window = encrypting || replayWindow == 0 ? null : new SFrameReplayWindow(replayWindow);
            return new Key(keyId, encrypting, cipher, derived.saltBytes(), window);
        } finally {
            derived.wipe();
        }
    }

    /// Wipes a key's cipher and salt, under its lock, so a frame in progress under it finishes first.
    private static void wipe(Key key) {
        synchronized (key.lock) {
            if (key.wiped) {
                return;
            }
            key.wiped = true;
            key.cipher.wipe();
            Arrays.fill(key.salt, (byte) 0);
            Arrays.fill(key.nonce, (byte) 0);
        }
    }

    /// {@return the frame scratch array, grown to at least `length` bytes}; called holding [#stagingLock]
    private byte[] staging(int length) {
        if (staging.length < length) {
            Arrays.fill(staging, (byte) 0);
            staging = new byte[Math.max(length, 2 * staging.length)];
        }
        return staging;
    }

    /// {@return the array to read metadata from: its own array when it has one, else a scratch copy starting at
    /// index 0}; called holding [#stagingLock]
    private byte[] stagedMetadata(ByteBuffer metadata, int offset, int length) {
        if (metadata == null) {
            return NO_METADATA;
        }
        if (metadata.hasArray()) {
            return metadata.array();
        }
        if (stagingMetadata.length < length) {
            Arrays.fill(stagingMetadata, (byte) 0);
            stagingMetadata = new byte[Math.max(length, 2 * stagingMetadata.length)];
        }
        metadata.get(offset, stagingMetadata, 0, length);
        return stagingMetadata;
    }

    /// {@return `duration` in nanoseconds, capped at about 292 years instead of overflowing}
    private static long saturatedNanos(Duration duration) {
        try {
            return Math.min(duration.toNanos(), Long.MAX_VALUE / 2);
        } catch (ArithmeticException overflow) {
            return Long.MAX_VALUE / 2;
        }
    }

    /// One key of the context, with its cipher and the state of its frames, guarded by [#lock].
    private static final class Key {
        /// The key identifier.
        final long keyId;

        /// Whether the key encrypts; otherwise it decrypts.
        final boolean encrypting;

        /// The AEAD.
        final SFrameCipher cipher;

        /// The salt the nonces are formed from, a copy the context owns.
        final byte[] salt;

        /// The nonce of the frame in progress.
        final byte[] nonce;

        /// The replay window of a decryption key, or `null` for an encryption key or when replay protection is off.
        final SFrameReplayWindow window;

        /// Guards the mutable state below, the cipher and the nonce.
        final Object lock = new Object();

        /// The counter of the next frame of an encryption key, unsigned.
        long nextCounter;

        /// Whether an encryption key used counter `2^64 - 1`.
        boolean exhausted;

        /// Whether a decryption key was retired.
        boolean retiring;

        /// When a retired key's grace ends, on the context's clock.
        long retireDeadline;

        /// The authentication failures since the key was retired.
        int failures;

        /// Whether a retired key's grace ended; it is being removed.
        boolean expired;

        /// Whether the key was wiped.
        boolean wiped;

        Key(long keyId, boolean encrypting, SFrameCipher cipher, byte[] salt, SFrameReplayWindow window) {
            this.keyId = keyId;
            this.encrypting = encrypting;
            this.cipher = cipher;
            this.salt = salt.clone();
            this.nonce = new byte[salt.length];
            this.window = window;
        }

        /// Writes into [#nonce] the salt XORed with `counter` as a big-endian integer of the nonce's length.
        void nonceFor(long counter) {
            var length = nonce.length;
            System.arraycopy(salt, 0, nonce, 0, length);
            for (var index = 0; index < 8; index++) {
                nonce[length - 1 - index] ^= (byte) (counter >>> 8 * index);
            }
        }
    }

    /// The keys by identifier: an immutable open-addressing table, rebuilt whole on every change and read without a
    /// lock, so a lookup allocates nothing.
    private static final class KeyTable {
        /// The table of no keys.
        static final KeyTable EMPTY = new KeyTable(new long[1], new Key[1], 0);

        /// The key identifiers, by slot.
        final long[] ids;

        /// The keys, by slot; `null` marks a free slot.
        final Key[] keys;

        /// The number of keys.
        final int count;

        private KeyTable(long[] ids, Key[] keys, int count) {
            this.ids = ids;
            this.keys = keys;
            this.count = count;
        }

        /// {@return a table of `keys`}
        static KeyTable of(ArrayList<Key> keys) {
            var capacity = Integer.highestOneBit(Math.max(4, keys.size() * 2 + 1)) << 1;
            var ids = new long[capacity];
            var slots = new Key[capacity];
            for (var key : keys) {
                var slot = slotOf(key.keyId, capacity - 1);
                while (slots[slot] != null) {
                    slot = (slot + 1) & (capacity - 1);
                }
                ids[slot] = key.keyId;
                slots[slot] = key;
            }
            return new KeyTable(ids, slots, keys.size());
        }

        /// {@return the key of `keyId`, or `null`}
        Key find(long keyId) {
            if (count == 0) {
                return null;
            }
            var mask = keys.length - 1;
            var slot = slotOf(keyId, mask);
            Key key;
            while ((key = keys[slot]) != null) {
                if (ids[slot] == keyId) {
                    return key;
                }
                slot = (slot + 1) & mask;
            }
            return null;
        }

        /// {@return this table with `key` added}
        KeyTable with(Key key) {
            var all = all();
            all.add(key);
            return of(all);
        }

        /// {@return this table without the key of `keyId`}
        KeyTable without(long keyId) {
            var all = all();
            all.removeIf(key -> key.keyId == keyId);
            return all.isEmpty() ? EMPTY : of(all);
        }

        /// {@return the keys of the table, in a new list}
        private ArrayList<Key> all() {
            var all = new ArrayList<Key>(count + 1);
            for (var key : keys) {
                if (key != null) {
                    all.add(key);
                }
            }
            return all;
        }

        /// {@return the home slot of `keyId` under `mask`}
        private static int slotOf(long keyId, int mask) {
            return (int) ((keyId * 0x9E3779B97F4A7C15L) >>> 40) & mask;
        }
    }

    /// Builds an [SFrameContext].
    ///
    /// The defaults are RFC 9605 throughout: its header codec and key schedule, and replay protection with a window of
    /// [#DEFAULT_REPLAY_WINDOW] counters. A builder is not thread-safe.
    public static final class Builder {
        /// The cipher suite.
        private final SFrameCipherSuite suite;

        /// The header codec.
        private SFrameHeaderCodec codec = SFrameHeaderCodec.rfc9605();

        /// The key schedule.
        private SFrameKeySchedule schedule = SFrameKeySchedule.rfc9605();

        /// The replay window, `0` when disabled.
        private int replayWindow = DEFAULT_REPLAY_WINDOW;

        /// The clock of the grace periods.
        private MonotonicClock clock = MonotonicClock.system();

        /// The failures a retired key tolerates.
        private int retiredKeyFailureBudget = DEFAULT_RETIRED_KEY_FAILURE_BUDGET;

        /// Whether [#disableReplayProtectionWithShortTag()] chose to drop replay protection under a short tag.
        private boolean shortTagWithoutReplay;

        private Builder(SFrameCipherSuite suite) {
            Objects.requireNonNull(suite, "suite cannot be null");
            checkSuite(suite);
            this.suite = suite;
        }

        /// Sets the header codec, [SFrameHeaderCodec#rfc9605()] by default.
        ///
        /// @param codec the codec
        /// @return this builder
        /// @throws IllegalArgumentException if the codec's maximum length is not from 1 to 255
        public Builder headerCodec(SFrameHeaderCodec codec) {
            Objects.requireNonNull(codec, "codec cannot be null");
            var max = codec.maxLength();
            if (max < 1 || max > 255) {
                throw new IllegalArgumentException("a header codec's maximum length must be 1 to 255: " + max);
            }
            this.codec = codec;
            return this;
        }

        /// Sets the key schedule, [SFrameKeySchedule#rfc9605()] by default.
        ///
        /// @param schedule the schedule
        /// @return this builder
        public Builder keySchedule(SFrameKeySchedule schedule) {
            this.schedule = Objects.requireNonNull(schedule, "schedule cannot be null");
            return this;
        }

        /// Sets the width of each decryption key's replay window, [#DEFAULT_REPLAY_WINDOW] counters by default.
        ///
        /// A wider window accepts frames delayed further behind the newest one (a frame of one stream behind those of
        /// another stream under the same key, a late retransmission) and costs one bit per counter per key.
        ///
        /// @param size the width in counters: a power of two from 64 to [#MAX_REPLAY_WINDOW]
        /// @return this builder
        /// @throws IllegalArgumentException if `size` is not such a power of two
        public Builder replayWindow(int size) {
            if (size < 64 || size > MAX_REPLAY_WINDOW || Integer.bitCount(size) != 1) {
                throw new IllegalArgumentException("the replay window must be a power of two from 64 to "
                        + MAX_REPLAY_WINDOW + ": " + size);
            }
            this.replayWindow = size;
            return this;
        }

        /// Turns replay protection off: every ciphertext that authenticates is decrypted, however often it arrives.
        ///
        /// This weakens the receiver. Anyone on the path who can deliver frames to it (a forwarding unit, a relay, or,
        /// without hop-by-hop protection, anyone on the network) can then replay a captured frame, making the receiver
        /// play media again, at any time, as if the sender had just sent it. RFC 9605 section 9.3 leaves replay
        /// protection optional where hop-by-hop protection already stops network replay; turn it off only there.
        ///
        /// A suite whose tag is shorter than 80 bits (see [SFrameCipherSuite]) refuses it: [#build()] throws, since a
        /// frame forged once against the short tag could then be replayed without limit.
        /// [#disableReplayProtectionWithShortTag()] is that combination's own opt-in.
        ///
        /// @return this builder
        /// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-9.3 RFC 9605 section 9.3: Anti-Replay
        public Builder disableReplayProtection() {
            this.replayWindow = 0;
            this.shortTagWithoutReplay = false;
            return this;
        }

        /// Turns replay protection off as [#disableReplayProtection()] does, under a suite whose tag is shorter than
        /// 80 bits too.
        ///
        /// This weakens the receiver further than either choice alone. A short tag is guessed once in `2^32` attempts
        /// for a 32-bit tag, or `2^64` for a 64-bit one, so an attacker who can deliver frames forges one now and then
        /// (RFC 9605 section 7.5); with the replay window on, each forgery is accepted once, while without it the
        /// forged frame, and every captured genuine one, can be replayed without limit, at any time. Use it only where
        /// hop-by-hop protection already keeps attackers off the path and stops network replay, or for a receiver
        /// that measures or tests decryption alone.
        ///
        /// @return this builder
        /// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-7.5 RFC 9605 section 7.5: Risks Due to Short Tags
        /// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-9.3 RFC 9605 section 9.3: Anti-Replay
        public Builder disableReplayProtectionWithShortTag() {
            this.replayWindow = 0;
            this.shortTagWithoutReplay = true;
            return this;
        }

        /// Sets the clock the grace periods of retired keys run on, [MonotonicClock#system()] by default.
        ///
        /// @param clock the clock
        /// @return this builder
        public Builder clock(MonotonicClock clock) {
            this.clock = Objects.requireNonNull(clock, "clock cannot be null");
            return this;
        }

        /// Sets how many ciphertexts under a retired key may fail authentication before the key is removed, ahead of
        /// its grace period; [#DEFAULT_RETIRED_KEY_FAILURE_BUDGET] by default.
        ///
        /// The budget bounds the work an attacker can make a receiver do under a key it is about to drop: past it,
        /// forged frames under the old key identifier cost one lookup each and no cryptography.
        ///
        /// @param budget the failures tolerated, non-negative
        /// @return this builder
        /// @throws IllegalArgumentException if `budget` is negative
        public Builder retiredKeyFailureBudget(int budget) {
            if (budget < 0) {
                throw new IllegalArgumentException("negative failure budget: " + budget);
            }
            this.retiredKeyFailureBudget = budget;
            return this;
        }

        /// {@return a new context with no keys}
        ///
        /// @throws IllegalStateException if replay protection was turned off through [#disableReplayProtection()]
        ///                               under a suite whose tag is shorter than [#MIN_TAG_LENGTH_WITHOUT_REPLAY]
        ///                               bytes
        public SFrameContext build() {
            if (replayWindow == 0 && !shortTagWithoutReplay && suite.tagLength() < MIN_TAG_LENGTH_WITHOUT_REPLAY) {
                throw new IllegalStateException("replay protection cannot be turned off under " + suite.name()
                        + ", whose " + suite.tagLength() * 8 + "-bit tag would let one forged frame be replayed "
                        + "without limit; disableReplayProtectionWithShortTag() is the explicit opt-in");
            }
            return new SFrameContext(this);
        }

        /// Checks the sizes a suite declares, which a custom suite could get wrong.
        private static void checkSuite(SFrameCipherSuite suite) {
            if (suite instanceof SFrameCipherSuite.Standard) {
                return;
            }
            var id = suite.id();
            if (id < 0x0001 || id > 0xFFFF) {
                throw new IllegalArgumentException("a cipher suite identifier is 0x0001 to 0xFFFF: " + id);
            }
            if (suite.keyLength() < 16) {
                throw new IllegalArgumentException("a cipher suite key needs at least 16 bytes: " + suite.keyLength());
            }
            if (suite.nonceLength() < 8) {
                throw new IllegalArgumentException("a cipher suite nonce needs at least 8 bytes, or counters would "
                        + "repeat nonces: " + suite.nonceLength());
            }
            if (suite.tagLength() < 4 || suite.tagLength() > 255) {
                throw new IllegalArgumentException("a cipher suite tag must be 4 to 255 bytes: " + suite.tagLength());
            }
            Objects.requireNonNull(suite.hmacAlgorithm(), "the suite's HMAC algorithm cannot be null");
            Objects.requireNonNull(suite.name(), "the suite's name cannot be null");
            if (suite.hashLength() < 1) {
                throw new IllegalArgumentException("a cipher suite hash needs at least one byte: "
                        + suite.hashLength());
            }
            Hkdf.mac(suite.hmacAlgorithm());
        }
    }
}
