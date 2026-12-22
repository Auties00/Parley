package com.github.auties00.parley.sframe;

import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/// The SFrame context over custom SPIs: a fixed-width header codec and a private-use suite whose cipher is a keyed
/// XOR with a 64-bit FNV tag (no real security; it isolates the cost of the context from that of AES). `roundTrip`
/// seals and opens one 1,200-byte frame under the replay window. Run with `-prof gc`: the context, the custom codec and
/// the custom cipher allocate nothing per frame, so what a real custom suite allocates is its own.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SFrameCustomBenchmark {
    private static final int FRAME = 1200;

    /// A header of the key identifier and the counter, eight big-endian bytes each.
    static final class FixedCodec implements CustomSFrameHeaderCodec {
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
            for (var index = 0; index < 8; index++) {
                buffer[offset + index] = (byte) (keyId >>> 56 - 8 * index);
                buffer[offset + 8 + index] = (byte) (counter >>> 56 - 8 * index);
            }
            return 16;
        }

        @Override
        public int decodedLength(byte[] buffer, int offset, int available) {
            return available < 16 ? -1 : 16;
        }

        @Override
        public long keyId(byte[] buffer, int offset) {
            return read(buffer, offset);
        }

        @Override
        public long counter(byte[] buffer, int offset) {
            return read(buffer, offset + 8);
        }

        private static long read(byte[] buffer, int offset) {
            var value = 0L;
            for (var index = 0; index < 8; index++) {
                value = value << 8 | buffer[offset + index] & 0xFF;
            }
            return value;
        }
    }

    /// A keyed XOR with an FNV-1a tag over the nonce, the associated data and the ciphertext.
    static final class XorCipher implements CustomSFrameCipher {
        private final byte[] key;

        XorCipher(byte[] key) {
            this.key = key;
        }

        @Override
        public int tagLength() {
            return 8;
        }

        private static long fnv(long hash, byte[] bytes, int from, int to) {
            for (var index = from; index < to; index++) {
                hash = (hash ^ (bytes[index] & 0xFF)) * 0x100000001B3L;
            }
            return hash;
        }

        private long tag(byte[] nonce, byte[] buffer, int from, int to, byte[] metadata, int offset, int length) {
            var hash = fnv(0xCBF29CE484222325L, nonce, 0, nonce.length);
            hash = fnv(hash, key, 0, key.length);
            hash = fnv(hash, buffer, from, to);
            return fnv(hash, metadata, offset, offset + length);
        }

        private void xor(byte[] buffer, int from, int length) {
            for (var index = 0; index < length; index++) {
                buffer[from + index] ^= key[index & 15];
            }
        }

        @Override
        public void seal(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int plaintextLength,
                         byte[] metadata, int metadataOffset, int metadataLength) {
            var start = headerOffset + headerLength;
            xor(buffer, start, plaintextLength);
            var tag = tag(nonce, buffer, headerOffset, start + plaintextLength, metadata, metadataOffset,
                    metadataLength);
            for (var index = 0; index < 8; index++) {
                buffer[start + plaintextLength + index] = (byte) (tag >>> 56 - 8 * index);
            }
        }

        @Override
        public boolean open(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int ciphertextLength,
                            byte[] metadata, int metadataOffset, int metadataLength) {
            var start = headerOffset + headerLength;
            var length = ciphertextLength - 8;
            if (length < 0) {
                return false;
            }
            var tag = tag(nonce, buffer, headerOffset, start + length, metadata, metadataOffset, metadataLength);
            var difference = 0;
            for (var index = 0; index < 8; index++) {
                difference |= buffer[start + length + index] ^ (byte) (tag >>> 56 - 8 * index);
            }
            if (difference != 0) {
                return false;
            }
            xor(buffer, start, length);
            return true;
        }

        @Override
        public void wipe() {
            Arrays.fill(key, (byte) 0);
        }
    }

    /// A private-use suite of [XorCipher].
    static final class XorSuite implements CustomSFrameCipherSuite {
        @Override
        public int id() {
            return 0xF0F0;
        }

        @Override
        public String name() {
            return "XOR_FNV_64";
        }

        @Override
        public int keyLength() {
            return 16;
        }

        @Override
        public int nonceLength() {
            return 12;
        }

        @Override
        public int tagLength() {
            return 8;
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

    private SFrameContext sender;
    private SFrameContext receiver;
    private ByteBuffer frame;
    private int headroom;

    @Setup
    public void setup() {
        var key = SFrameBaseKey.of("a benchmark key".getBytes(StandardCharsets.US_ASCII));
        var suite = new XorSuite();
        sender = SFrameContext.builder(suite).headerCodec(new FixedCodec()).build();
        sender.addEncryptionKey(1, key);
        receiver = SFrameContext.builder(suite).headerCodec(new FixedCodec()).build();
        receiver.addDecryptionKey(1, key);
        headroom = sender.headroom();
        frame = ByteBuffer.allocate(headroom + FRAME + sender.tailroom());
    }

    @Benchmark
    public long roundTrip() {
        var sealed = sender.encrypt(1, frame, headroom, FRAME);
        return receiver.decrypt(frame, (int) (sealed >>> 32), (int) sealed);
    }
}
