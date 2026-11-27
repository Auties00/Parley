package com.github.auties00.parley.sdp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Typed `a=crypto` attributes: the RFC 4568 examples, the suite-derived key lengths, `tryParse` for negotiation, and a
/// fuzz of the parser that only ever yields an attribute or an [IllegalArgumentException].
@DisplayName("SdesCrypto")
class SdesCryptoTest {
    /// RFC 4568 section 4, the example of the attribute syntax.
    private static final String RFC_EXAMPLE =
            "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:32";

    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {
            "x1 AES_CM_128_HMAC_SHA1_80 inline:SENTINELKEYSENTINELKEYSENTINELKEYSENTINE|2^20",
            "1 AES_CM_128_HMAC_SHA1_80 inline:SENTINELKEYSENTINELKEYSENTINELKEYSENTINE|2^20|1:4|x",
            "1 AES_CM_128_HMAC_SHA1_80 inline:SENTINELKEY!SENTINELKEYSENTINELKEYSENTIN",
            "1 AES_CM_128_HMAC_SHA1_80 inline:SENTINELKEYSENTINELKEYSENTINELKEYSENTINE|1:4|2^20",
            "1 AES_CM_128_HMAC_SHA1_80 SENTINELKEYSENTINELKEYSENTINELKEYSENTINE",
            "1234567890 AES_CM_128_HMAC_SHA1_80 inline:SENTINELKEYSENTINELKEYSENTINELKEYSENTINE",
            "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR FEC_KEY=inline:SENTINELFEC"
                    + " FEC_KEY=inline:SENTINELFEC2",
            "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR FEC_KEY=SENTINELFEC",
            "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR UNKNOWN=inline:SENTINELFEC"})
    @DisplayName("never quotes the key of a malformed line in a message, a reason or a toString")
    void malformedKeyNotEchoed(String value) {
        var exception = assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(value));
        for (Throwable cause = exception; cause != null; cause = cause.getCause()) {
            assertFalse(String.valueOf(cause.getMessage()).contains("SENTINEL"), cause.toString());
        }
        var invalid = assertInstanceOf(SdpAttribute.Invalid.class, SdpAttribute.parse("crypto:" + value));
        assertFalse(invalid.reason().contains("SENTINEL"), invalid.reason());
        assertFalse(invalid.toString().contains("SENTINEL"), invalid.toString());
    }

    @Test
    @DisplayName("leaves the FEC_KEY master key out of toString")
    void fecKeyNotInToString() {
        var crypto = SdesCrypto.parse(RFC_EXAMPLE + " FEC_ORDER=FEC_SRTP FEC_KEY=inline:SENTINELFECKEY|2^20");
        assertEquals(List.of("FEC_ORDER=FEC_SRTP", "FEC_KEY=inline:SENTINELFECKEY|2^20"), crypto.sessionParameters());
        assertFalse(crypto.toString().contains("SENTINEL"), crypto.toString());
        assertTrue(crypto.toString().contains("FEC_ORDER=FEC_SRTP"), crypto.toString());
    }

    @Test
    @DisplayName("never quotes a malformed ICE password in a message, a reason or a toString")
    void malformedPasswordNotEchoed() {
        var exception = assertThrows(IllegalArgumentException.class,
                () -> new SdpAttribute.IcePwd("SENTINEL PASSWORD"));
        assertFalse(exception.getMessage().contains("SENTINEL"), exception.getMessage());
        var invalid = assertInstanceOf(SdpAttribute.Invalid.class, SdpAttribute.parse("ice-pwd:SENTINEL PASSWORD"));
        assertFalse(invalid.reason().contains("SENTINEL"), invalid.reason());
        assertFalse(invalid.toString().contains("SENTINEL"), invalid.toString());
    }

    @Test
    @DisplayName("parses the RFC 4568 example into a typed suite, key, salt, lifetime and MKI, and writes them back")
    void rfcExample() {
        var crypto = SdesCrypto.parse(RFC_EXAMPLE);
        assertEquals(1, crypto.tag());
        assertEquals(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, crypto.suite());
        var material = Base64.getDecoder().decode("PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR");
        assertArrayEquals(java.util.Arrays.copyOf(material, 16), crypto.masterKey());
        assertArrayEquals(java.util.Arrays.copyOfRange(material, 16, 30), crypto.masterSalt());
        assertEquals(List.of(), crypto.sessionParameters());
        assertEquals(OptionalLong.of(1L << 20), crypto.lifetime());
        assertEquals(Optional.of(new SdesCrypto.Mki(1, 32)), crypto.mki());
        assertEquals(RFC_EXAMPLE, crypto.value());
    }

    @Test
    @DisplayName("skips a line with an MKI in tryParse, so negotiation picks another line instead of failing every packet")
    void mkiSkipped() {
        assertEquals(Optional.empty(), SdesCrypto.tryParse(RFC_EXAMPLE));
        assertEquals(Optional.empty(), SdesCrypto.tryParse(
                "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|1:4"));
        var lifetimeOnly = SdesCrypto.tryParse(
                "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^31").orElseThrow();
        assertEquals(OptionalLong.of(1L << 31), lifetimeOnly.lifetime());
        assertEquals(Optional.empty(), lifetimeOnly.mki());
        assertEquals(OptionalLong.of(1000), SdesCrypto.parse(
                "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|1000").lifetime());
    }

    @Test
    @DisplayName("rejects several keys and malformed lifetimes or MKIs")
    void malformedKeyParameters() {
        var key = "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR";
        for (var suffix : List.of("|2^20|1:4;inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|2:4", "|0",
                "|2^63", "|2^", "|x", "|1:0", "|1:129", "|256:1", "|1:4|2^20", "|2^20|1:4|5", "|2^20|2^20", "|:4",
                "|1:", "|-1")) {
            assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(key + suffix), suffix);
            assertEquals(Optional.empty(), SdesCrypto.tryParse(key + suffix), suffix);
        }
    }

    @Test
    @DisplayName("keeps session parameters verbatim")
    void sessionParameters() {
        var crypto = SdesCrypto.parse("2 AES_CM_128_HMAC_SHA1_32 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR "
                + "UNENCRYPTED_SRTCP KDR=1");
        assertEquals(List.of("UNENCRYPTED_SRTCP", "KDR=1"), crypto.sessionParameters());
        assertEquals(crypto, SdesCrypto.parse(crypto.value()));
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, mode = EnumSource.Mode.MATCH_NONE, names = "NULL_.*")
    @DisplayName("generates key material of the suite's lengths that survives formatting and parsing")
    void generate(SrtpCryptoSuite suite) {
        var crypto = SdesCrypto.generate(7, suite);
        assertEquals(suite.masterKeyLength(), crypto.masterKey().length);
        assertEquals(suite.masterSaltLength(), crypto.masterSalt().length);
        var parsed = SdesCrypto.parse(crypto.value());
        assertEquals(crypto, parsed);
        assertFalse(crypto.toString().contains(Base64.getEncoder().encodeToString(crypto.keySalt())));
    }

    @Test
    @DisplayName("rejects unknown suites in parse and skips them in tryParse")
    void unknownSuite() {
        var line = "1 AES_192_CM_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR";
        var exception = assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line));
        assertTrue(exception.getMessage().contains("AES_192_CM_HMAC_SHA1_80"));
        assertEquals(Optional.empty(), SdesCrypto.tryParse(line));
        assertTrue(SdesCrypto.tryParse(RFC_EXAMPLE.substring(0, RFC_EXAMPLE.lastIndexOf('|'))).isPresent());
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, mode = EnumSource.Mode.MATCH_ALL, names = "NULL_.*")
    @DisplayName("never reads a suite without encryption from SDP, which registers no name for it")
    void nullSuites(SrtpCryptoSuite suite) {
        var line = SdesCrypto.generate(1, suite).value();
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line));
        assertEquals(Optional.empty(), SdesCrypto.tryParse(line));
    }

    @Test
    @DisplayName("reads suite names case-sensitively, as the registry spells them")
    void suiteCase() {
        var line = RFC_EXAMPLE.substring(0, RFC_EXAMPLE.indexOf('|'));
        assertTrue(SdesCrypto.tryParse(line).isPresent());
        assertThrows(IllegalArgumentException.class,
                () -> SdesCrypto.parse(line.replace("AES_CM_128_HMAC_SHA1_80", "aes_cm_128_hmac_sha1_80")));
        assertThrows(IllegalArgumentException.class,
                () -> SdesCrypto.parse(line.replace("AES_CM_128_HMAC_SHA1_80", "Aes_CM_128_HMAC_SHA1_80")));
    }

    @Test
    @DisplayName("reads a tag of one to nine decimal digits only, as RFC 4568's 1*9DIGIT")
    void tagGrammar() {
        var rest = " AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR";
        assertEquals(0, SdesCrypto.parse("0" + rest).tag());
        assertEquals(999_999_999, SdesCrypto.parse("999999999" + rest).tag());
        for (var tag : List.of("1234567890", "+1", "-1", "1a", "\u0661")) {
            assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(tag + rest), tag);
        }
        assertThrows(IllegalArgumentException.class,
                () -> new SdesCrypto(1_000_000_000, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, new byte[30]));
    }

    @Test
    @DisplayName("rejects key material of the wrong length, a negative tag and a broken key")
    void invalid() {
        assertThrows(IllegalArgumentException.class,
                () -> new SdesCrypto(1, SrtpCryptoSuite.AEAD_AES_128_GCM, new byte[30]));
        assertThrows(IllegalArgumentException.class,
                () -> new SdesCrypto(-1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, new byte[30]));
        assertThrows(IllegalArgumentException.class,
                () -> SdesCrypto.parse("1 AES_CM_128_HMAC_SHA1_80 inline:!!!"));
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse("x AES_CM_128_HMAC_SHA1_80 inline:AA=="));
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse("1 AES_CM_128_HMAC_SHA1_80"));
    }

    @Test
    @DisplayName("reads the RFC 4568 session parameters")
    void sessionParameterValues() {
        var key = "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR";
        var plain = SdesCrypto.parse(key);
        assertEquals(OptionalLong.empty(), plain.keyDerivationRate());
        assertEquals(OptionalInt.empty(), plain.windowSizeHint());
        assertFalse(plain.unencryptedSrtp() || plain.unencryptedSrtcp() || plain.unauthenticatedSrtp());
        var full = SdesCrypto.parse(key + " kdr=16 UNENCRYPTED_SRTP UNENCRYPTED_SRTCP UNAUTHENTICATED_SRTP WSH=256");
        assertEquals(OptionalLong.of(1L << 16), full.keyDerivationRate());
        assertEquals(OptionalInt.of(256), full.windowSizeHint());
        assertTrue(full.unencryptedSrtp() && full.unencryptedSrtcp() && full.unauthenticatedSrtp());
        assertTrue(full.isKeyable());
        assertTrue(SdesCrypto.tryParse(key + " -FOO=1 -BAR").isPresent());
        for (var unhonoured : List.of(" FEC_ORDER=SRTP_FEC", " FEC_KEY=inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR")) {
            assertFalse(SdesCrypto.parse(key + unhonoured).isKeyable(), unhonoured);
            assertEquals(Optional.empty(), SdesCrypto.tryParse(key + unhonoured), unhonoured);
        }
        var gcm = SdesCrypto.generate(1, SrtpCryptoSuite.AEAD_AES_128_GCM).value();
        assertTrue(SdesCrypto.tryParse(gcm + " KDR=4").isPresent());
        assertEquals(Optional.empty(), SdesCrypto.tryParse(gcm + " UNAUTHENTICATED_SRTP"));
    }

    @Test
    @DisplayName("rejects unknown mandatory, malformed and repeated session parameters")
    void invalidSessionParameters() {
        var key = "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR";
        for (var suffix : List.of(" FOO=1", " FOO", " KDR=0", " KDR=25", " KDR=", " KDR", " KDR=x", " KDR=100",
                " WSH=63", " WSH", " WSH=6x4", " UNENCRYPTED_SRTP=1", " FEC_ORDER=BOTH", " FEC_KEY=abc",
                " KDR=1 KDR=2", " UNENCRYPTED_SRTCP unencrypted_srtcp")) {
            assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(key + suffix), suffix);
            assertEquals(Optional.empty(), SdesCrypto.tryParse(key + suffix), suffix);
        }
        assertThrows(IllegalArgumentException.class, () -> new SdesCrypto(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80,
                new byte[30], List.of("FOO=1")));
    }

    /// Fails unless every parameter is optional or one RFC 4568 defines.
    private static void assertSessionParametersValid(List<String> parameters) {
        for (var parameter : parameters) {
            var name = parameter.split("=", 2)[0].toUpperCase(java.util.Locale.ROOT);
            assertTrue(parameter.startsWith("-") || List.of("KDR", "UNENCRYPTED_SRTP", "UNENCRYPTED_SRTCP",
                    "UNAUTHENTICATED_SRTP", "FEC_ORDER", "FEC_KEY", "WSH").contains(name), parameter);
        }
    }

    @Test
    @DisplayName("never throws anything but IllegalArgumentException on mutated input, quotes no key, and keeps lifetime and MKI")
    void fuzz() {
        var random = FuzzInputs.random(4568);
        var alphabet = "0123456789 _|:^;inlAESCMHSG=+/aZNUc".toCharArray();
        var seeds = List.of(RFC_EXAMPLE, "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|1:4",
                "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|1048576 KDR=1",
                "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR KDR=24 WSH=64 "
                        + "UNENCRYPTED_SRTP UNENCRYPTED_SRTCP UNAUTHENTICATED_SRTP FEC_ORDER=FEC_SRTP -FOO=1",
                "123456789 NULL_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR",
                "+12345678 aes_cm_128_hmac_sha1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR");
        for (var round = 0; round < FuzzInputs.iterations(30_000); round++) {
            var chars = seeds.get(round % seeds.size()).toCharArray();
            var mutations = 1 + random.nextInt(4);
            for (var mutation = 0; mutation < mutations; mutation++) {
                chars[random.nextInt(chars.length)] = alphabet[random.nextInt(alphabet.length)];
            }
            var text = new String(chars, 0, random.nextInt(chars.length + 1));
            try {
                var parsed = SdesCrypto.parse(text);
                assertEquals(parsed, SdesCrypto.parse(parsed.value()));
                assertEquals(parsed.isKeyable(), SdesCrypto.tryParse(text).isPresent());
                assertSessionParametersValid(parsed.sessionParameters());
                var tokens = text.trim().split("\\s+");
                assertTrue(tokens[0].matches("[0-9]{1,9}"), "tag " + tokens[0]);
                assertEquals(parsed.suite().name(), tokens[1], "the suite is spelled exactly");
                assertTrue(parsed.suite().policy().encryption() != com.github.auties00.srtp.SrtpPolicy.Encryption.NULL);
            } catch (IllegalArgumentException expected) {
                assertEquals(Optional.empty(), SdesCrypto.tryParse(text));
                // the seeds' key starts with these characters, which no message may quote
                for (Throwable cause = expected; cause != null; cause = cause.getCause()) {
                    assertFalse(String.valueOf(cause.getMessage()).contains("PS1uQCVe"), cause.toString());
                }
            }
        }
    }
}
