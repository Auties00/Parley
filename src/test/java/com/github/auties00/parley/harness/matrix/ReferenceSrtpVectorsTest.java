package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Checks [ReferenceSrtp], the judge of the SRTP matrix, against the published vectors: the AES-CM keystream of
/// RFC 3711 appendix B.2 and RFC 6188 section 7.1 over the whole 65282-block segment, the key derivation of RFC 3711
/// appendix B.3 and RFC 6188 section 7.2, and the AES-GCM packets of RFC 7714 sections 16.1.1, 16.2.1 and 17.1, both
/// ways. Every value is copied from the RFC text. The run is accounted by [CaseLedger]
/// (`target/harness/srtp-reference-vectors.tsv`).
@Tag("harness")
@DisplayName("The reference SRTP of the matrix against the RFC vectors")
class ReferenceSrtpVectorsTest {
    private static final CaseLedger LEDGER = new CaseLedger("srtp-reference-vectors");
    private static final HexFormat HEX = HexFormat.of();

    /// The 16-octet key of RFC 7714 section 16: `00 01 02 ... 0f`.
    private static final byte[] GCM_KEY_128 = hex("000102030405060708090a0b0c0d0e0f");

    /// The 32-octet key of RFC 7714 section 16: `00 01 02 ... 1f`.
    private static final byte[] GCM_KEY_256 = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    /// The salt of RFC 7714 section 16, "Quid pro quo".
    private static final byte[] GCM_SALT = hex("517569642070726f2071756f");

    /// The RTP packet of RFC 7714 section 16.
    private static final byte[] GCM_RTP = hex("8040f17b8041f8d35501a0b247616c6c696120657374206f6d6e697320646976"
            + "69736120696e207061727465732074726573");

    /// The RTCP packet of RFC 7714 section 17.1, under SRTCP index `000005d4`.
    private static final byte[] GCM_RTCP = hex("81c8000d4d6172734e5450314e54503252545020" + "0000042a0000e9304c756e61"
            + "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef");

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    @TestFactory
    @DisplayName("reproduces every published vector")
    Stream<DynamicTest> vectors() {
        var tests = new ArrayList<DynamicTest>();
        tests.add(LEDGER.test("rfc3711-B.2-keystream", () -> keystream(
                hex("2B7E151628AED2A6ABF7158809CF4F3C"),
                List.of("E03EAD0935C95E80E166B16DD92B4EB4", "D23513162B02D0F72A43A2FE4A5F97AB",
                        "41E95B3BB0A2E8DD477901E4FCA894C0", "EC8CDF7398607CB0F2D21675EA9EA1E4",
                        "362B7C3C6773516318A077D7FC5073AE", "6A2CC3787889374FBEB4C81B17BA6C44"))));
        tests.add(LEDGER.test("rfc6188-7.1-keystream", () -> keystream(
                hex("57f82fe3613fd170a85ec93c40b1f0922ec4cb0dc025b58272147cc438944a98"),
                List.of("92bdd28a93c3f52511c677d08b5515a4", "9da71b2378a854f67050756ded165bac",
                        "63c4868b7096d88421b563b8c94c9a31", "cea518c90fd91ced9cbb18c078a54711",
                        "3dbc4814f4da5f00a08772b63c6a046d", "6eb246913062a16891433e97dd01a57f"))));
        tests.add(LEDGER.test("rfc3711-B.3-kdf", () -> {
            var key = hex("E1F97A0D3E018BE0D64FA32C06DE4139");
            var salt = hex("0EC675AD498AFEEBB6960B3AABE6");
            assertArrayEquals(hex("C61E7A93744F39EE10734AFE3FF7A087"),
                    ReferenceSrtp.derive(key, salt, ReferenceSrtp.LABEL_RTP_ENCRYPTION, 0, 0, 16), "cipher key");
            assertArrayEquals(hex("30CBBC08863D8C85D49DB34A9AE1"),
                    ReferenceSrtp.derive(key, salt, ReferenceSrtp.LABEL_RTP_SALT, 0, 0, 14), "cipher salt");
            assertArrayEquals(hex("CEBE321F6FF7716B6FD4AB49AF256A15" + "6D38BAA48F0A0ACF3C34E2359E6CDBCE"
                            + "E049646C43D9327AD175578EF7227098" + "6371C10C9A369AC2F94A8C5FBCDDDC25"
                            + "6D6E919A48B610EF17C2041E47403576" + "6B68642C59BBFC2F34DB60DBDFB2"),
                    ReferenceSrtp.derive(key, salt, ReferenceSrtp.LABEL_RTP_AUTHENTICATION, 0, 0, 94), "auth key");
        }));
        tests.add(LEDGER.test("rfc6188-7.2-kdf", () -> {
            var key = hex("f0f04914b513f2763a1b1fa130f10e2998f6f6e43e4309d1e622a0e332b9f1b6");
            var salt = hex("3b04803de51ee7c96423ab5b78d2");
            assertArrayEquals(hex("5ba1064e30ec51613cad926c5a28ef731ec7fb397f70a960653caf06554cd8c4"),
                    ReferenceSrtp.derive(key, salt, ReferenceSrtp.LABEL_RTP_ENCRYPTION, 0, 0, 32), "cipher key");
            assertArrayEquals(hex("fa31791685ca444a9e07c6c64e93"),
                    ReferenceSrtp.derive(key, salt, ReferenceSrtp.LABEL_RTP_SALT, 0, 0, 14), "cipher salt");
            assertArrayEquals(hex("fd9c32d39ed5fbb5a9dc96b30818454d1313dc05"),
                    ReferenceSrtp.derive(key, salt, ReferenceSrtp.LABEL_RTP_AUTHENTICATION, 0, 0, 20), "auth key");
        }));
        tests.add(LEDGER.test("rfc7714-16.1.1-aes128gcm-rtp", () -> gcmRtp(ReferenceSrtp.Suite.AEAD_AES_128_GCM,
                GCM_KEY_128, hex("8040f17b8041f8d35501a0b2f24de3a3fb34de6cacba861c9d7e4bcabe633bd5"
                        + "0d294e6f42a5f47a51c7d19b36de3adf8833899d7f27beb16a9152cf765ee4390cce"))));
        tests.add(LEDGER.test("rfc7714-16.2.1-aes256gcm-rtp", () -> gcmRtp(ReferenceSrtp.Suite.AEAD_AES_256_GCM,
                GCM_KEY_256, hex("8040f17b8041f8d35501a0b232b1de78a822fe12ef9f78fa332e33aab1801238"
                        + "9a58e2f3b50b2a0276ffae0f1ba63799b87b7aa3db36dfffd6b0f9bb7878d7a76c13"))));
        tests.add(LEDGER.test("rfc7714-17.1-aes128gcm-rtcp", () -> {
            var context = ReferenceSrtp.Context.ofSessionKeys(ReferenceSrtp.Suite.AEAD_AES_128_GCM,
                    new ReferenceSrtp.SessionKeys(GCM_KEY_128, GCM_SALT, new byte[0]), ReferenceSrtp.Options.DEFAULT);
            var expected = hex("81c8000d4d61727363e94885dcdab67ca727d7662f6b7e997ff5c0f76c06f32d"
                    + "c676a5f1730d6fda4ce09b4686303ded0bb9275bc84aa45896cf4d2fc5abf87245d9eade800005d4");
            assertArrayEquals(expected, context.protectRtcp(GCM_RTCP, 0x5d4), "protected");
            assertArrayEquals(GCM_RTCP, context.unprotectRtcp(expected), "unprotected");
            var forged = expected.clone();
            forged[12] ^= 1;
            assertThrows(ReferenceSrtp.RefusedException.class, () -> context.unprotectRtcp(forged));
        }));
        tests.add(LEDGER.test("rfc7714-17.3-aes128gcm-rtcp-tagging-only", () -> {
            var context = ReferenceSrtp.Context.ofSessionKeys(ReferenceSrtp.Suite.AEAD_AES_128_GCM,
                    new ReferenceSrtp.SessionKeys(GCM_KEY_128, GCM_SALT, new byte[0]),
                    new ReferenceSrtp.Options(true, false, true, new byte[0]));
            var expected = hex("81c8000d4d6172734e5450314e54503252545020" + "0000042a0000e9304c756e61"
                    + "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" + "841dd9683dd78ec92ae58790125f62b3000005d4");
            assertArrayEquals(expected, context.protectRtcp(GCM_RTCP, 0x5d4), "tagged");
            assertArrayEquals(GCM_RTCP, context.unprotectRtcp(expected), "verified");
            var forged = expected.clone();
            forged[20] ^= 1;
            assertThrows(ReferenceSrtp.RefusedException.class, () -> context.unprotectRtcp(forged));
        }));
        return tests.stream();
    }

    /// Checks the six listed blocks of a keystream segment of 65282 blocks from SSRC 0, index 0 and the session salt
    /// `F0F1...FCFD` of the vector.
    private static void keystream(byte[] sessionKey, List<String> blocks) {
        var stream = ReferenceSrtp.packetKeystream(sessionKey, hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD"), 0, 0,
                1044512);
        var offsets = List.of(0x0000, 0x0001, 0x0002, 0xFEFF, 0xFF00, 0xFF01);
        for (var block = 0; block < offsets.size(); block++) {
            var at = offsets.get(block) * 16;
            assertArrayEquals(hex(blocks.get(block)), Arrays.copyOfRange(stream, at, at + 16),
                    "keystream block " + Integer.toHexString(offsets.get(block)));
        }
    }

    /// Checks the RTP packet of RFC 7714 section 16 under ROC 0, protected and unprotected.
    private static void gcmRtp(ReferenceSrtp.Suite suite, byte[] key, byte[] expected) throws Exception {
        var context = ReferenceSrtp.Context.ofSessionKeys(suite,
                new ReferenceSrtp.SessionKeys(key, GCM_SALT, new byte[0]), ReferenceSrtp.Options.DEFAULT);
        assertArrayEquals(expected, context.protectRtp(GCM_RTP, 0), "protected");
        assertArrayEquals(GCM_RTP, context.unprotectRtp(expected, 0), "unprotected");
        var forged = expected.clone();
        forged[forged.length - 1] ^= 1;
        assertThrows(ReferenceSrtp.RefusedException.class, () -> context.unprotectRtp(forged, 0));
    }

    private static byte[] hex(String text) {
        return HEX.parseHex(text.toLowerCase());
    }
}
