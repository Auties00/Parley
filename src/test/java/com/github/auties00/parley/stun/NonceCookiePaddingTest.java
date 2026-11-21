package com.github.auties00.parley.stun;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.DisplayName;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A nonce cookie whose four feature characters are padded base64 decodes to fewer than the 24 feature bits, so it
/// counts as a nonce without security features.
@DisplayName("NONCE cookie with padded security features")
class NonceCookiePaddingTest {
    @ParameterizedTest
    @ValueSource(strings = {"obMatJos2QQ==rest-of-nonce", "obMatJos2QUI=rest-of-nonce", "obMatJos2AAA=nonce"})
    @DisplayName("a cookie with padded base64 features carries no security features")
    void padded(String value) {
        var nonce = new StunAttribute.Nonce(value);
        assertTrue(nonce.securityFeatures().isEmpty());
        assertFalse(nonce.passwordAlgorithmsFeature());
        assertFalse(nonce.usernameAnonymityFeature());
    }
}
