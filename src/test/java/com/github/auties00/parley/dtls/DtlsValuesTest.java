package com.github.auties00.parley.dtls;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.sdp.SetupRole;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the value types of the package: fingerprints, certificates, `a=setup`, `a=tls-id`, the restart rule of
/// [DtlsParameters], the configuration and the profile and version tables.
@DisplayName("DTLS value types")
class DtlsValuesTest {
    private static final DtlsCertificate CERTIFICATE = DtlsCertificate.generateEcdsa();

    @Nested
    @DisplayName("DtlsFingerprint")
    class Fingerprints {
        @Test
        @DisplayName("round-trips the a=fingerprint form, case-insensitively")
        void roundTrip() {
            var fingerprint = CERTIFICATE.fingerprints().getFirst();
            var sdp = fingerprint.toSdp();
            assertTrue(sdp.startsWith("sha-256 "));
            assertEquals(fingerprint, DtlsFingerprint.parse(sdp));
            assertEquals(fingerprint, DtlsFingerprint.parse("  SHA-256   " + sdp.substring(8).toLowerCase() + " "));
            assertEquals(fingerprint.hashCode(), DtlsFingerprint.parse(sdp).hashCode());
            assertTrue(fingerprint.matches(CERTIFICATE.certificate()));
            assertFalse(fingerprint.matches(DtlsCertificate.generateEcdsa().certificate()));
        }

        @Test
        @DisplayName("copies the digest in and out")
        void defensiveCopies() {
            var digest = new byte[32];
            var fingerprint = new DtlsFingerprint("sha-256", digest);
            digest[0] = 1;
            assertEquals(0, fingerprint.value()[0]);
            fingerprint.value()[0] = 2;
            assertEquals(0, fingerprint.value()[0]);
        }

        @ParameterizedTest(name = "{0}")
        @CsvSource({"md5 00:11", "sha-256 00:11", "sha-256", "sha-256 zz:zz", "foo 00"})
        @DisplayName("rejects malformed values")
        void malformed(String value) {
            assertThrows(IllegalArgumentException.class, () -> DtlsFingerprint.parse(value));
        }

        @Test
        @DisplayName("selects the strongest hash function among several")
        void select() {
            var certificate = CERTIFICATE.certificate();
            var sha1 = DtlsFingerprint.of("sha-1", certificate);
            var sha256 = DtlsFingerprint.of("sha-256", certificate);
            var sha512 = DtlsFingerprint.of("SHA-512", certificate);
            assertEquals(List.of(sha512), DtlsFingerprint.select(List.of(sha1, sha256, sha512)));
            assertEquals(List.of(sha256), DtlsFingerprint.select(List.of(sha1, sha256)));
        }

        @Test
        @DisplayName("parses random strings without unexpected exceptions")
        void fuzz() {
            var random = FuzzInputs.random(4);
            var alphabet = "sha-0123456789ABCDEFabcdef: \t";
            for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
                var builder = new StringBuilder();
                for (var index = random.nextInt(40); index > 0; index--) {
                    builder.append(alphabet.charAt(random.nextInt(alphabet.length())));
                }
                try {
                    DtlsFingerprint.parse(builder.toString());
                } catch (IllegalArgumentException expected) {
                    // malformed input is reported this way only
                }
            }
        }
    }

    @Nested
    @DisplayName("DtlsCertificate")
    class Certificates {
        @Test
        @DisplayName("generates ECDSA and RSA certificates with three fingerprints and a thirty-day expiry")
        void generate() {
            for (var certificate : List.of(DtlsCertificate.generateEcdsa(), DtlsCertificate.generateRsa())) {
                assertEquals(List.of("sha-256", "sha-384", "sha-512"),
                        certificate.fingerprints().stream().map(DtlsFingerprint::algorithm).toList());
                var days = Duration.between(Instant.now(), certificate.expires()).toDays();
                assertTrue(days >= 29 && days <= 30, "expires in " + days + " days");
                assertFalse(certificate.isExpired(Instant.now()));
                assertTrue(certificate.isExpired(certificate.expires()));
            }
            assertEquals("RSA", DtlsCertificate.generateRsa().certificate().getPublicKey().getAlgorithm());
        }

        @Test
        @DisplayName("imports an existing key and certificate, refusing a key of another certificate")
        void importExisting() {
            var imported = DtlsCertificate.of(CERTIFICATE.privateKey(), CERTIFICATE.certificate());
            assertEquals(CERTIFICATE.fingerprints(), imported.fingerprints());
            var other = DtlsCertificate.generateEcdsa();
            assertThrows(IllegalArgumentException.class, () -> DtlsCertificate.of(other.privateKey(), CERTIFICATE.certificate()));
            var rsa = DtlsCertificate.generateRsa();
            assertThrows(IllegalArgumentException.class, () -> DtlsCertificate.of(rsa.privateKey(), CERTIFICATE.certificate()));
        }

        @Test
        @DisplayName("generates with a custom validity, refusing a non-positive one")
        void validity() {
            var certificate = DtlsCertificate.generateEcdsa(Duration.ofDays(365 * 30));
            assertTrue(certificate.expires().isAfter(Instant.now().plus(Duration.ofDays(365 * 29))));
            assertThrows(IllegalArgumentException.class, () -> DtlsCertificate.generateEcdsa(Duration.ZERO));
        }

        @Test
        @DisplayName("refuses with IllegalArgumentException a validity ending after 9999-12-31T23:59:59Z, and "
                + "accepts one ending exactly then")
        void validityBound() {
            // the finding threw DateTimeException for the first and IllegalStateException for the second
            for (var validity : List.of(Duration.ofSeconds(Long.MAX_VALUE), Duration.ofDays(365L * 8100))) {
                assertThrows(IllegalArgumentException.class, () -> DtlsCertificate.generateEcdsa(validity));
                assertThrows(IllegalArgumentException.class, () -> DtlsCertificate.generateRsa(validity));
            }
            var end = Instant.parse("9999-12-31T23:59:59Z");
            var latest = DtlsCertificate.generateEcdsa(Duration.between(Instant.now(), end).minusSeconds(2));
            assertTrue(latest.expires().isAfter(end.minusSeconds(5)), latest.expires().toString());
        }
    }

    @Nested
    @DisplayName("a=setup and a=tls-id")
    class Signalling {
        @Test
        @DisplayName("maps setup values to roles")
        void setup() {
            assertEquals(Optional.of(DtlsRole.CLIENT), DtlsRole.of(SetupRole.ACTIVE));
            assertEquals(Optional.of(DtlsRole.SERVER), DtlsRole.of(SetupRole.PASSIVE));
            assertEquals(Optional.empty(), DtlsRole.of(SetupRole.ACTPASS));
            assertEquals(DtlsRole.SERVER, DtlsRole.local(SetupRole.ACTPASS, SetupRole.ACTIVE));
            assertEquals(DtlsRole.CLIENT, DtlsRole.local(SetupRole.ACTIVE, SetupRole.ACTPASS));
            assertEquals(DtlsRole.SERVER, DtlsRole.CLIENT.opposite());
            assertThrows(IllegalArgumentException.class, () -> DtlsRole.local(SetupRole.ACTIVE, SetupRole.ACTIVE));
            assertThrows(IllegalArgumentException.class, () -> DtlsRole.local(SetupRole.ACTPASS, SetupRole.ACTPASS));
            assertThrows(IllegalArgumentException.class, () -> DtlsRole.local(SetupRole.HOLDCONN, SetupRole.ACTIVE));
        }

        @Test
        @DisplayName("tryParse skips unsupported hash functions and malformed values instead of throwing")
        void tryParseFingerprint() {
            var fingerprint = CERTIFICATE.fingerprints().getFirst();
            assertEquals(Optional.of(fingerprint), DtlsFingerprint.tryParse(fingerprint.toSdp()));
            assertEquals(Optional.empty(), DtlsFingerprint.tryParse("md5 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"));
            assertEquals(Optional.empty(), DtlsFingerprint.tryParse("sha-256 zz"));
            assertEquals(Optional.empty(), DtlsFingerprint.tryParse(""));
            assertThrows(IllegalArgumentException.class,
                    () -> DtlsFingerprint.parse("md5 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"));
        }

        @Test
        @DisplayName("generates and validates tls-id values")
        void tlsId() {
            var generated = DtlsTlsId.generate();
            assertEquals(32, generated.value().length());
            assertEquals(generated, DtlsTlsId.parse(" " + generated.toSdp() + " "));
            assertNotEquals(generated, DtlsTlsId.generate());
            assertThrows(IllegalArgumentException.class, () -> new DtlsTlsId("short"));
            assertThrows(IllegalArgumentException.class, () -> new DtlsTlsId("abcdefghijklmnopqrstu!"));
        }

        @Test
        @DisplayName("requires a new association when the tls-id, the fingerprints or the role change")
        void restartRule() {
            var fingerprints = CERTIFICATE.fingerprints();
            var id = DtlsTlsId.generate();
            var current = new DtlsParameters(SetupRole.ACTIVE, fingerprints, Optional.of(id));
            assertFalse(new DtlsParameters(SetupRole.ACTIVE, fingerprints, Optional.of(id)).requiresNewAssociation(current));
            assertTrue(new DtlsParameters(SetupRole.ACTIVE, fingerprints, Optional.of(DtlsTlsId.generate()))
                    .requiresNewAssociation(current));
            var withoutId = new DtlsParameters(SetupRole.ACTIVE, fingerprints, Optional.empty());
            assertFalse(withoutId.requiresNewAssociation(new DtlsParameters(SetupRole.ACTIVE, fingerprints, Optional.empty())));
            assertTrue(new DtlsParameters(SetupRole.ACTIVE, DtlsCertificate.generateEcdsa().fingerprints(), Optional.empty())
                    .requiresNewAssociation(withoutId));
            assertTrue(new DtlsParameters(SetupRole.PASSIVE, fingerprints, Optional.empty()).requiresNewAssociation(withoutId));
            assertTrue(new DtlsParameters(SetupRole.ACTIVE, DtlsCertificate.generateEcdsa().fingerprints(), Optional.of(id))
                    .requiresNewAssociation(current));
            assertTrue(new DtlsParameters(SetupRole.PASSIVE, fingerprints, Optional.of(id)).requiresNewAssociation(current));
            assertTrue(new DtlsParameters(SetupRole.ACTIVE, DtlsCertificate.generateEcdsa().fingerprints(), Optional.empty())
                    .requiresNewAssociation(current));
            assertFalse(new DtlsParameters(SetupRole.ACTPASS, fingerprints, Optional.of(id)).requiresNewAssociation(current));
            assertThrows(IllegalArgumentException.class, () -> new DtlsParameters(SetupRole.ACTIVE, List.of(), Optional.empty()));
        }
    }

    @Nested
    @DisplayName("tables and configuration")
    class Tables {
        @Test
        @DisplayName("maps SRTP profiles, versions and alerts by their wire values")
        void lookups() {
            assertEquals(Optional.of(SrtpProfile.AEAD_AES_256_GCM), SrtpProfile.ofId(0x0008));
            assertEquals(32, SrtpProfile.AEAD_AES_256_GCM.keyLength());
            assertEquals(Optional.empty(), SrtpProfile.ofId(0x0003));
            assertEquals(Optional.of(DtlsVersion.DTLS_1_3), DtlsVersion.ofWireValue(0xFEFC));
            assertEquals(Optional.of(DtlsAlert.NO_RENEGOTIATION), DtlsAlert.ofCode(100));
            assertEquals(Optional.empty(), DtlsAlert.ofCode(255));
        }

        @ParameterizedTest(name = "includeLegacy {0}")
        @CsvSource({"true", "false"})
        @DisplayName("never offers or knows the SHA-1 signature schemes, as RFC 9155 requires")
        void noSha1Schemes(boolean includeLegacy) throws DtlsException {
            var offered = Handshake.readSignatureAlgorithms(Handshake.signatureAlgorithms(List.of(DtlsSignatureScheme.values()), includeLegacy));
            assertFalse(offered.contains(0x0203));
            assertFalse(offered.contains(0x0201));
            assertEquals(Optional.empty(), DtlsSignatureScheme.ofId(0x0203));
            assertEquals(Optional.empty(), DtlsSignatureScheme.ofId(0x0201));
        }

        @Test
        @DisplayName("validates the configuration and copies its collections")
        void config() {
            var config = DtlsConfig.of(CERTIFICATE);
            assertEquals(Set.of(DtlsVersion.values()), config.versions());
            assertEquals(DtlsConfig.DEFAULT_INITIAL_RETRANSMIT, config.initialRetransmit());
            assertTrue(config.cookieExchange());
            assertFalse(config.withCookieExchange(false).cookieExchange());
            assertThrows(IllegalArgumentException.class, () -> config.withVersions(Set.of()));
            assertThrows(IllegalArgumentException.class, () -> config.withCertificates(List.of()));
            assertThrows(IllegalArgumentException.class, () -> config.withInitialRetransmit(Duration.ZERO));
            assertThrows(UnsupportedOperationException.class, () -> config.srtpProfiles().clear());
        }

        @Test
        @DisplayName("redacts key material from DtlsSrtpKeys and copies it")
        void keys() {
            var key = new byte[16];
            var keys = new DtlsSrtpKeys(SrtpProfile.AES128_CM_HMAC_SHA1_80, key, new byte[14], new byte[16], new byte[14]);
            key[0] = 5;
            assertEquals(0, keys.localKey()[0]);
            assertFalse(keys.toString().contains("0, 0"));
        }

        @Test
        @DisplayName("hashes DtlsSrtpKeys by profile alone, leaving the key material out")
        void keysHashWithoutMaterial() {
            // seed: any key material shows the hash leaves it out
            var random = new Random(9);
            var profile = SrtpProfile.AEAD_AES_128_GCM;
            var hashes = new java.util.HashSet<Integer>();
            for (var i = 0; i < 16; i++) {
                var key = new byte[16];
                var salt = new byte[12];
                random.nextBytes(key);
                random.nextBytes(salt);
                var keys = new DtlsSrtpKeys(profile, key, salt, key, salt);
                hashes.add(keys.hashCode());
            }
            assertEquals(Set.of(profile.hashCode()), hashes);
        }
    }
}
