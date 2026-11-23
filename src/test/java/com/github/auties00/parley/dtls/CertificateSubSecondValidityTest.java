package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;

/// A certificate encodes its validity at second precision, so the generators round the end up rather than cutting
/// off a fractional second, which would make a validity below one second expire before the certificate is returned.
@DisplayName("A generated certificate")
class CertificateSubSecondValidityTest {
    @ParameterizedTest(name = "validity {0} ms")
    @ValueSource(longs = {1, 500, 900, 999, 1_500})
    @DisplayName("stays valid for at least the requested ECDSA validity")
    void ecdsaValidity(long millis) {
        var before = Instant.now();
        var certificate = DtlsCertificate.generateEcdsa(Duration.ofMillis(millis));
        var end = before.plusMillis(millis);
        assertFalse(certificate.expires().isBefore(end),
                () -> "generated at " + before + " for " + millis + " ms, but it expires at " + certificate.expires());
    }

    @Test
    @DisplayName("stays valid for at least the requested RSA validity")
    void rsaValidity() {
        var before = Instant.now();
        var certificate = DtlsCertificate.generateRsa(Duration.ofMillis(500));
        assertFalse(certificate.expires().isBefore(before.plusMillis(500)),
                () -> "generated at " + before + " for 500 ms, but it expires at " + certificate.expires());
    }
}
