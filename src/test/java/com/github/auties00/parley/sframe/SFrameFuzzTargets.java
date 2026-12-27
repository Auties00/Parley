package com.github.auties00.parley.sframe;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.rtp.session.FrameTransform;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;

/// The fuzz targets of the SFrame (RFC 9605) receiver: the header reader and the decryption of whole frames
/// (`tools/fuzz/README.md`).
///
/// The keys are those of RFC 9605 Appendix C.3, so the ciphertexts of that appendix are valid seeds and must decrypt
/// to its plaintext.
class SFrameFuzzTargets {
    private static final HexFormat HEX = HexFormat.of();

    /// The key id, base key, metadata and plaintext of RFC 9605 Appendix C.3.
    private static final long KID = 0x123;
    private static final byte[] BASE_KEY = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
    private static final byte[] METADATA = HEX.parseHex("4945544620534672616d65205747");
    private static final byte[] PLAINTEXT = HEX.parseHex("64726166742d696574662d736672616d652d656e63");

    /// The ciphertexts of RFC 9605 Appendix C.3, in the order of [SFrameCipherSuite.Standard].
    private static final byte[][] VECTORS = {
            HEX.parseHex("9901234567449408b6f490086165b9d6f62b24ae1a59a56486b4ae8ed036b88912e24f11"),
            HEX.parseHex("99012345673f31438db4d09434e43afa0f8a2f00867a2be085046a9f5cb4f101d607"),
            HEX.parseHex("990123456717fc8af28a5a695afcfc6c8df6358a17e26b2fcb3bae32e443"),
            HEX.parseHex("9901234567b7412c2513a1b66dbb48841bbaf17f598751176ad847681a69c6d0b091c07018ce4adb34eb"),
            HEX.parseHex("990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279")};

    /// The first byte chooses the suite (its low three bits) and whether the frames are authenticated with the
    /// metadata of Appendix C.3 (bit 3); the rest is frames separated by the packet marker, decrypted one after the
    /// other by one receiver holding the key of Appendix C.3 under key ids `0x123` and `5`. The receiver never throws
    /// for the contents of a frame; a plaintext lies inside its frame; an Appendix C.3 ciphertext decrypts to its
    /// plaintext; and a frame that decrypted once is dropped when it comes again (the anti-replay rule of RFC 9605 security considerations).
    @FuzzTest
    void decrypt(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var options = input.u8();
        var suiteIndex = (options & 7) % SFrameCipherSuite.Standard.values().length;
        var suite = SFrameCipherSuite.Standard.values()[suiteIndex];
        var withMetadata = (options & 8) != 0;
        try (var context = SFrameContext.of(suite)) {
            context.addDecryptionKey(KID, SFrameBaseKey.of(BASE_KEY));
            context.addDecryptionKey(5, SFrameBaseKey.of(BASE_KEY));
            var opened = new ArrayList<byte[]>();
            for (var frame : input.packets()) {
                var buffer = ByteBuffer.wrap(frame.clone());
                var metadata = ByteBuffer.wrap(METADATA);
                var range = withMetadata
                        ? context.decrypt(buffer, 0, frame.length, metadata, 0, METADATA.length)
                        : context.decrypt(buffer, 0, frame.length);
                if (range == FrameTransform.DROP) {
                    run.reject("decrypt: dropped");
                    continue;
                }
                run.accept();
                var offset = FrameTransform.offsetOf(range);
                var length = FrameTransform.lengthOf(range);
                run.require(offset >= 0 && length >= 0 && offset + length <= frame.length, () -> "a plaintext at "
                        + offset + " of " + length + " bytes in a frame of " + frame.length);
                run.require(opened.stream().noneMatch(earlier -> Arrays.equals(earlier, frame)),
                        () -> "decrypted a frame a second time (RFC 9605 anti-replay)");
                opened.add(frame);
                if (withMetadata && Arrays.equals(frame, VECTORS[suiteIndex])) {
                    var plain = new byte[length];
                    buffer.get(offset, plain);
                    run.require(Arrays.equals(plain, PLAINTEXT), () -> "the ciphertext of RFC 9605 Appendix C.3 for "
                            + suite + " decrypted to " + HEX.formatHex(plain));
                }
                run.output("Plaintext");
            }
            context.statistics();
        }
    }

    /// Reads one SFrame header. A header the reader accepts must have the length, key id and counter of RFC 9605
    /// section 4.3, read here from its configuration byte: `X`, `K` (3 bits), `Y`, `C` (3 bits).
    @FuzzTest
    void header(byte[] data) {
        var run = Fuzz.start();
        var codec = SFrameHeaderCodec.rfc9605();
        var buffer = new byte[data.length + 2];
        System.arraycopy(data, 0, buffer, 1, data.length);
        var length = codec.decodedLength(buffer, 1, data.length);
        if (length < 0) {
            run.reject("header: not a header");
            return;
        }
        run.accept();
        run.require(data.length >= 1, () -> "a header in no bytes");
        var config = data[0] & 0xFF;
        var kidLength = (config & 0x80) != 0 ? (config >>> 4 & 7) + 1 : 0;
        var ctrLength = (config & 0x08) != 0 ? (config & 7) + 1 : 0;
        var expected = 1 + kidLength + ctrLength;
        run.require(length == expected && expected <= data.length, () -> "a header of " + length + " bytes where "
                + "RFC 9605 section 4.3 reads " + expected);
        var kid = kidLength == 0 ? config >>> 4 & 7 : read(data, 1, kidLength);
        var ctr = ctrLength == 0 ? config & 7 : read(data, 1 + kidLength, ctrLength);
        run.require(codec.keyId(buffer, 1) == kid, () -> "key id " + codec.keyId(buffer, 1) + ", RFC 9605 reads "
                + kid);
        run.require(codec.counter(buffer, 1) == ctr, () -> "counter " + codec.counter(buffer, 1) + ", RFC 9605 reads "
                + ctr);
        run.output("Header");
    }

    private static long read(byte[] data, int offset, int length) {
        var value = 0L;
        for (var i = 0; i < length; i++) {
            value = value << 8 | data[offset + i] & 0xFF;
        }
        return value;
    }


    /// {@return the seeds: the five ciphertexts of RFC 9605 Appendix C.3 with their metadata, one of them twice, and
    /// headers of Appendix C.1}
    static FuzzSeeds seeds() throws IOException {
        var seeds = new FuzzSeeds();
        var suites = SFrameCipherSuite.Standard.values();
        for (var i = 0; i < suites.length; i++) {
            seeds.add("decrypt", "valid-Plaintext-" + suites[i].name().toLowerCase(java.util.Locale.ROOT) + ".bin",
                    FuzzSeeds.concat(FuzzSeeds.u8(8 | i), VECTORS[i]));
        }
        seeds.add("decrypt", "replayed.bin", FuzzSeeds.concat(FuzzSeeds.u8(8 | 3), VECTORS[3],
                com.github.auties00.parley.fuzz.FuzzBytes.MARKER, VECTORS[3]));
        seeds.add("decrypt", "without-metadata.bin", FuzzSeeds.concat(FuzzSeeds.u8(3), VECTORS[3]));
        try (var stream = SFrameFuzzTargets.class.getResourceAsStream("rfc9605-header-vectors.txt")) {
            var lines = new String(java.util.Objects.requireNonNull(stream).readAllBytes(), StandardCharsets.US_ASCII)
                    .lines().filter(line -> !line.isBlank() && !line.startsWith("#")).toList();
            for (var index : new int[]{0, 1, 17, 100, 288}) {
                var fields = lines.get(index).trim().split(" ");
                seeds.add("header", "valid-Header-kid" + fields[0] + "-ctr" + fields[1] + ".bin", FuzzSeeds.hex(fields[2]));
            }
        }
        seeds.add("header", "not-shortest.bin", FuzzSeeds.hex("88 00 01"));
        return seeds;
    }
}
