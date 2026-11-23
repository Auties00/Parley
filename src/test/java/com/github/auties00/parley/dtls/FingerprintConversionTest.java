package com.github.auties00.parley.dtls;

import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The conversions between the `a=fingerprint` attribute of the SDP model and the fingerprint a DTLS transport
/// verifies, which a SIP or plain media transport user reads from one and passes to the other.
@DisplayName("fingerprint conversions")
class FingerprintConversionTest {
    @Test
    @DisplayName("round-trips every fingerprint of a certificate through the SDP attribute")
    void roundTrip() {
        var certificate = DtlsCertificate.generateEcdsa();
        for (var fingerprint : certificate.fingerprints()) {
            var attribute = fingerprint.toSdpAttribute();
            assertEquals(fingerprint.algorithm(), attribute.hashFunction());
            assertArrayEquals(fingerprint.value(), attribute.digest());
            assertEquals(Optional.of(fingerprint), DtlsFingerprint.tryOf(attribute));
            assertEquals(fingerprint.toSdp(), attribute.attributeValue().orElseThrow());
            assertTrue(fingerprint.matches(certificate.certificate()));
        }
    }

    @Test
    @DisplayName("gives nothing for an unsupported hash function or a digest of another length")
    void unsupported() {
        assertTrue(DtlsFingerprint.tryOf(SdpAttribute.Fingerprint.of("md5", new byte[16])).isEmpty());
        assertTrue(DtlsFingerprint.tryOf(SdpAttribute.Fingerprint.of("sha-256", new byte[20])).isEmpty());
        assertTrue(DtlsFingerprint.tryOf(new SdpAttribute.Fingerprint("SHA-256", "00:".repeat(31) + "FF"))
                .isPresent(), "the hash function name is matched case-insensitively");
    }
}
