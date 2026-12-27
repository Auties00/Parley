package com.github.auties00.parley.stun;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.nio.ByteBuffer;
import java.util.zip.CRC32;

/// The fuzz targets of the STUN message parser, which reads every datagram of ICE connectivity checks and every TURN
/// message (`tools/fuzz/README.md`).
///
/// The seeds include the four messages of RFC 5769, which must decode and verify under the RFC's passwords.
class StunFuzzTargets {
    /// The short-term password of RFC 5769 sections 2.1 to 2.3.
    private static final StunKey SHORT_TERM = StunKey.shortTerm("VOkJxbRl1RmTxUk/WvJxBt");

    /// The long-term key of RFC 5769 section 2.4: six katakana characters, realm `example.org`, password
    /// `TheMatrIX` after SASLprep.
    private static final StunKey LONG_TERM = StunKey.longTerm("\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9", "example.org",
            "TheMatrIX", StunPasswordAlgorithm.MD5);

    /// The magic cookie of RFC 8489 section 5.
    private static final int MAGIC_COOKIE = 0x2112A442;

    /// The type of `FINGERPRINT` (RFC 8489 section 18.3) and the value it is XORed with (section 14.7).
    private static final int FINGERPRINT = 0x8028;
    private static final long FINGERPRINT_XOR = 0x5354554EL;

    /// Decodes one datagram as a STUN message; a message that decodes must hold the header rules of RFC 8489
    /// section 5 and, when its last attribute is `FINGERPRINT`, carry the CRC-32 of section 14.7, which the target
    /// computes itself; its integrity is then verified under the RFC 5769 keys, which must not throw.
    @FuzzTest
    void message(byte[] data) throws Exception {
        var run = Fuzz.start();
        var decoded = run.value("decode", StunFormatException.class, () -> StunMessage.decode(ByteBuffer.wrap(data)));
        if (decoded.isEmpty()) {
            return;
        }
        var message = decoded.get();
        run.require(data.length >= 20, () -> "decoded " + data.length + " bytes, shorter than the 20-byte header");
        var length = (data[2] & 0xFF) << 8 | data[3] & 0xFF;
        run.require((data[0] & 0xC0) == 0, () -> "decoded a message whose two most significant bits are not zero"
                + " (RFC 8489 section 5)");
        run.require((length & 3) == 0, () -> "decoded a message length of " + length + ", not a multiple of 4"
                + " (RFC 8489 section 5)");
        run.require(20 + length <= data.length, () -> "decoded a message length of " + length + " past the "
                + data.length + " bytes received");
        var cookie = (data[4] & 0xFF) << 24 | (data[5] & 0xFF) << 16 | (data[6] & 0xFF) << 8 | data[7] & 0xFF;
        run.require(cookie == MAGIC_COOKIE, () -> "decoded the cookie 0x" + Integer.toHexString(cookie)
                + " in RFC 8489 (section 5: it is 0x2112A442)");
        checkFingerprint(run, data, 20 + length);
        run.output("StunMessage");
        for (var attribute : message.attributes()) {
            run.output(attribute.getClass().getSimpleName());
        }
        if (message.verifyIntegrity(SHORT_TERM) | message.verifyIntegrity(LONG_TERM)) {
            run.output("Integrity");
        }
        message.unknownComprehensionRequired();
        message.errorCode();
    }

    /// Requires the CRC-32 of RFC 8489 section 14.7 of a message whose last attribute is `FINGERPRINT`.
    private static void checkFingerprint(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int end) {
        var offset = 20;
        var last = -1;
        while (offset + 4 <= end) {
            var type = (data[offset] & 0xFF) << 8 | data[offset + 1] & 0xFF;
            var length = (data[offset + 2] & 0xFF) << 8 | data[offset + 3] & 0xFF;
            last = type == FINGERPRINT && length == 4 && offset + 8 == end ? offset : -1;
            offset += 4 + (length + 3 & ~3);
        }
        if (last < 0) {
            return;
        }
        var crc = new CRC32();
        crc.update(data, 0, last);
        var expected = crc.getValue() ^ FINGERPRINT_XOR;
        var at = last + 4;
        var actual = (data[at] & 0xFFL) << 24 | (data[at + 1] & 0xFFL) << 16 | (data[at + 2] & 0xFFL) << 8
                | data[at + 3] & 0xFFL;
        run.require(expected == actual, () -> "decoded a FINGERPRINT of 0x" + Long.toHexString(actual)
                + " where the CRC-32 of RFC 8489 section 14.7 is 0x" + Long.toHexString(expected));
    }


    /// {@return the seeds: the messages of RFC 5769 sections 2.1 to 2.4 and of RFC 8489 appendix B.1}
    static FuzzSeeds seeds() {
        var request = FuzzSeeds.hex("""
                000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74
                002400046e0001ff80290008932ff9b151263b36000600096576746a3a6836765920202000080014
                9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf""");
        var ipv4 = FuzzSeeds.hex("""
                0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f722000200008
                0001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96""");
        var ipv6 = FuzzSeeds.hex("""
                010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f722000200014
                0002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf11784c97c8292c275
                bfe3ed4180280004c8fb0b4c""");
        var longTerm = FuzzSeeds.hex("""
                000100602112a44278ad3433c6ad72c029da412e00060012e3839ee38388e383aae38383e382afe3
                82b900000015001c662f2f3439396b39353464364f4c33346f4c3946535476793634734100140
                00b6578616d706c652e6f726700000800 14f67024656dd64a3e02b8e0712e85c9a28ca89666""");
        return new FuzzSeeds()
                .add("message", "valid-Integrity-rfc5769-request.bin", request)
                .add("message", "valid-StunMessage-rfc5769-ipv4-response.bin", ipv4)
                .add("message", "valid-XorMappedAddress-rfc5769-ipv6-response.bin", ipv6)
                .add("message", "valid-Integrity-rfc5769-long-term-request.bin", longTerm)
                .add("message", "rfc5769-request-header-only.bin", java.util.Arrays.copyOf(request, 20));
    }
}
