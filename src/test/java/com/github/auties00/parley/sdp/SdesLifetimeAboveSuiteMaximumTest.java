package com.github.auties00.parley.sdp;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// RFC 4568 section 6.1: a lifetime above the crypto suite's maximum makes the whole attribute invalid; every suite
/// Parley parses has a maximum of 2^48 SRTP packets.
@DisplayName("SdesCrypto lifetime above the suite maximum")
class SdesLifetimeAboveSuiteMaximumTest {
    private static final String KEY = "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR";

    @ParameterizedTest
    @ValueSource(strings = {"|2^49", "|2^62", "|281474976710657", "|2^49|1:4"})
    @DisplayName("a lifetime above 2^48 packets makes the whole attribute invalid")
    void rejected(String suffix) {
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(KEY + suffix), suffix);
        assertEquals(Optional.empty(), SdesCrypto.tryParse(KEY + suffix), suffix);
    }

    @ParameterizedTest
    @ValueSource(strings = {"|2^48", "|281474976710656"})
    @DisplayName("a lifetime of exactly 2^48 packets is accepted")
    void maximumAccepted(String suffix) {
        assertEquals(OptionalLong.of(1L << 48), SdesCrypto.parse(KEY + suffix).lifetime(), suffix);
    }

    @Test
    @DisplayName("the constructor rejects a lifetime above 2^48 packets")
    void constructorRejects() {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keySalt = new byte[suite.masterKeyLength() + suite.masterSaltLength()];
        assertThrows(IllegalArgumentException.class, () -> new SdesCrypto(1, suite, keySalt,
                OptionalLong.of((1L << 48) + 1), Optional.empty(), List.of()));
    }
}
