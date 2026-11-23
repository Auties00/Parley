package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Regression tests for the strength of the certificate keys a DTLS endpoint accepts from its peer and loads for
/// itself: an RSA key below 2048 bits is refused even when its fingerprint was signalled. The weak certificates are
/// built through the private self-signing helper, since [DtlsCertificate#of] refuses them. A 512-bit key is checked
/// only by [KeyType#ofAcceptable]: an endpoint cannot sign this side's suites' PSS and PKCS #1 schemes with one.
@DisplayName("DTLS certificate key strength")
class DtlsKeyStrengthTest {
    private static final DtlsCertificate ECDSA = DtlsCertificate.generateEcdsa();

    /// {@return a self-signed RSA certificate of `bits` bits that bypasses the strength check}
    private static DtlsCertificate weakRsa(int bits) throws Exception {
        var now = ZonedDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(new RSAKeyGenParameterSpec(bits, RSAKeyGenParameterSpec.F4));
        var selfSigned = DtlsCertificate.class.getDeclaredMethod("selfSigned", KeyPair.class, String.class,
                byte[].class, ZonedDateTime.class, ZonedDateTime.class);
        selfSigned.setAccessible(true);
        var identifier = DtlsCertificate.class.getDeclaredField("RSA_SHA256");
        identifier.setAccessible(true);
        return (DtlsCertificate) selfSigned.invoke(null, generator.generateKeyPair(), "SHA256withRSA",
                identifier.get(null), now, now.plusDays(1));
    }

    @ParameterizedTest(name = "DTLS {0}, RSA-{1} {2}")
    @CsvSource({
            "DTLS_1_2, 1536, SERVER",
            "DTLS_1_2, 1024, SERVER",
            "DTLS_1_3, 1024, SERVER",
            "DTLS_1_2, 1024, CLIENT",
            "DTLS_1_3, 1024, CLIENT"
    })
    @DisplayName("refuses a peer's RSA key below 2048 bits with insufficient_security, though its fingerprint matches")
    void refusesWeakPeer(DtlsVersion version, int bits, DtlsRole weakSide) throws Exception {
        var weak = weakRsa(bits);
        var clientCertificate = weakSide == DtlsRole.CLIENT ? weak : ECDSA;
        var serverCertificate = weakSide == DtlsRole.SERVER ? weak : ECDSA;
        try (var link = new MemoryLink()) {
            var client = DtlsTransport.over(link.left, DtlsConfig.of(clientCertificate).withVersions(Set.of(version)));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(serverCertificate).withVersions(Set.of(version)));
            var serverFailure = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, clientCertificate.fingerprints(), Duration.ofSeconds(5));
                } catch (Throwable throwable) {
                    serverFailure.set(throwable);
                }
            });
            Throwable clientFailure = null;
            try {
                client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(5));
            } catch (DtlsException exception) {
                clientFailure = exception;
            }
            thread.join(6000);
            var refusing = weakSide == DtlsRole.SERVER ? clientFailure : serverFailure.get();
            assertTrue(refusing instanceof DtlsException, "the handshake completed with RSA-" + bits);
            var exception = (DtlsException) refusing;
            assertFalse(exception.isRemote());
            assertEquals(DtlsAlert.INSUFFICIENT_SECURITY, exception.alert().orElseThrow());
            client.close();
            server.close();
        }
    }

    @Test
    @DisplayName("refuses to load a certificate whose RSA key is below 2048 bits")
    void refusesWeakLocal() throws Exception {
        var weak = weakRsa(1024);
        assertThrows(IllegalArgumentException.class, () -> DtlsCertificate.of(weak.privateKey(), weak.certificate()));
        var strong = DtlsCertificate.generateRsa();
        assertEquals(strong.certificate(), DtlsCertificate.of(strong.privateKey(), strong.certificate()).certificate());
    }

    @Test
    @DisplayName("accepts RSA keys of 2048 to 8192 bits and EC keys on P-256, P-384 and P-521, and nothing else")
    void bounds() throws Exception {
        var factory = KeyFactory.getInstance("RSA");
        // seed: only the modulus length is checked, never its value
        var random = new Random(11);
        for (var bits : new int[]{512, 1024, 2047, 2048, 4096, 8192, 8193, 16384}) {
            // a public key's modulus need not be a product of primes for its size to be checked
            var modulus = new BigInteger(bits, random).setBit(bits - 1).setBit(0);
            var key = factory.generatePublic(new RSAPublicKeySpec(modulus, BigInteger.valueOf(65537)));
            if (bits >= KeyType.MIN_RSA_BITS && bits <= KeyType.MAX_RSA_BITS) {
                assertEquals(KeyType.RSA, KeyType.ofAcceptable(key));
            } else if (bits < KeyType.MIN_RSA_BITS) {
                assertThrows(KeyType.WeakKeyException.class, () -> KeyType.ofAcceptable(key));
            } else {
                var failure = assertThrows(IllegalArgumentException.class, () -> KeyType.ofAcceptable(key));
                assertFalse(failure instanceof KeyType.WeakKeyException);
            }
        }
        for (var curve : new String[]{"secp256r1", "secp384r1", "secp521r1"}) {
            var generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curve));
            assertEquals(KeyType.EC, KeyType.ofAcceptable(generator.generateKeyPair().getPublic()));
        }
    }
}
