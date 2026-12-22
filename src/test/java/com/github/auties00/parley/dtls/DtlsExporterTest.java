package com.github.auties00.parley.dtls;

import org.bouncycastle.tls.crypto.CryptoHashAlgorithm;
import org.bouncycastle.tls.crypto.TlsCryptoUtils;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the keying material exporter: both endpoints agree in each version, the material matches the SRTP keys
/// under `EXTRACTOR-dtls_srtp`, only configured labels export, every secret the labels do not need is gone after the
/// handshake and all of them after close, and the DTLS 1.3 construction matches independent HKDF implementations
/// (BouncyCastle's TLS 1.3 `HKDF-Expand-Label`, the JDK's HKDF).
@DisplayName("DtlsTransport keying material exporter")
class DtlsExporterTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final String LABEL = "EXPERIMENTAL-parley-test";
    private static final String OTHER = "EXPERIMENTAL-parley-other";
    private static final String SRTP = "EXTRACTOR-dtls_srtp";

    private static DtlsTransportTest.Pair connect(DtlsVersion version, Set<String> labels) throws Exception {
        return DtlsTransportTest.connect(new MemoryLink(),
                DtlsConfig.of(CLIENT).withVersions(Set.of(version)).withExporterLabels(labels),
                DtlsConfig.of(SERVER).withVersions(Set.of(version)).withExporterLabels(labels));
    }

    @Nested
    @DisplayName("between two endpoints of this library")
    class Agreement {
        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("gives both endpoints the same material for each label, context and length")
        void agree(DtlsVersion version) throws Exception {
            try (var pair = connect(version, Set.of(LABEL, OTHER))) {
                var contexts = new byte[][]{null, new byte[0], "context".getBytes(StandardCharsets.US_ASCII),
                        new byte[KeyingMaterialExporter.MAX_CONTEXT_LENGTH]};
                for (var context : contexts) {
                    for (var length : new int[]{1, 16, 32, 33, 100, 8160}) {
                        var client = pair.client().exportKeyingMaterial(LABEL, context, length);
                        var server = pair.server().exportKeyingMaterial(LABEL, context, length);
                        assertEquals(length, client.length);
                        assertArrayEquals(client, server);
                    }
                }
                var label = pair.client().exportKeyingMaterial(LABEL, null, 32);
                var other = pair.client().exportKeyingMaterial(OTHER, null, 32);
                assertFalse(Arrays.equals(label, other), "two labels give unrelated material");
                var shorter = pair.client().exportKeyingMaterial(LABEL, null, 16);
                if (version == DtlsVersion.DTLS_1_2) {
                    // the PRF output does not depend on the requested length
                    assertArrayEquals(Arrays.copyOf(label, 16), shorter);
                } else {
                    // the HKDF label binds the length
                    assertFalse(Arrays.equals(Arrays.copyOf(label, 16), shorter));
                }
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("tells a null context from an empty one only in DTLS 1.2, as RFC 5705 and RFC 8446 define")
        void nullContext(DtlsVersion version) throws Exception {
            try (var pair = connect(version, Set.of(LABEL))) {
                var none = pair.client().exportKeyingMaterial(LABEL, null, 32);
                var empty = pair.client().exportKeyingMaterial(LABEL, new byte[0], 32);
                assertEquals(version == DtlsVersion.DTLS_1_3, Arrays.equals(none, empty));
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("exports under EXTRACTOR-dtls_srtp the SRTP keys the handshake returned")
        void srtpLabel(DtlsVersion version) throws Exception {
            try (var pair = connect(version, Set.of(SRTP))) {
                var keys = pair.clientKeys();
                var profile = keys.profile();
                var material = pair.server().exportKeyingMaterial(SRTP, null,
                        2 * (profile.keyLength() + profile.saltLength()));
                var expected = new ByteArrayOutputStream();
                expected.writeBytes(keys.localKey());
                expected.writeBytes(keys.remoteKey());
                expected.writeBytes(keys.localSalt());
                expected.writeBytes(keys.remoteSalt());
                assertArrayEquals(expected.toByteArray(), material);
            }
        }

        @Test
        @DisplayName("gives two associations between the same endpoints unrelated material")
        void perAssociation() throws Exception {
            byte[] first;
            try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(LABEL))) {
                first = pair.client().exportKeyingMaterial(LABEL, null, 32);
            }
            try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(LABEL))) {
                assertFalse(Arrays.equals(first, pair.client().exportKeyingMaterial(LABEL, null, 32)));
            }
        }

        @Test
        @DisplayName("returns a new array on each call")
        void freshArrays() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(LABEL))) {
                var first = pair.client().exportKeyingMaterial(LABEL, null, 32);
                Arrays.fill(first, (byte) 0);
                assertFalse(Arrays.equals(first, pair.client().exportKeyingMaterial(LABEL, null, 32)));
            }
        }
    }

    @Nested
    @DisplayName("refuses")
    class Refusals {
        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("a label the configuration does not list, whatever the state")
        void unlisted(DtlsVersion version) throws Exception {
            try (var pair = connect(version, Set.of(LABEL))) {
                assertThrows(IllegalArgumentException.class, () -> pair.client().exportKeyingMaterial(OTHER, null, 32));
                assertThrows(IllegalArgumentException.class, () -> pair.client().exportKeyingMaterial(SRTP, null, 32));
            }
            try (var pair = connect(version, Set.of())) {
                assertThrows(IllegalArgumentException.class, () -> pair.client().exportKeyingMaterial(LABEL, null, 32));
            }
        }

        @Test
        @DisplayName("before the handshake completed and after the association closed")
        void lifecycle() throws Exception {
            var link = new MemoryLink();
            var transport = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withExporterLabels(Set.of(LABEL)));
            assertThrows(IllegalStateException.class, () -> transport.exportKeyingMaterial(LABEL, null, 32));
            transport.close();
            link.close();
            var pair = connect(DtlsVersion.DTLS_1_3, Set.of(LABEL));
            pair.close();
            assertThrows(IllegalStateException.class, () -> pair.client().exportKeyingMaterial(LABEL, null, 32));
            assertThrows(IllegalStateException.class, () -> pair.server().exportKeyingMaterial(LABEL, null, 32));
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("a length outside 1 to 255 hash lengths and a context above 65,535 bytes")
        void bounds(DtlsVersion version) throws Exception {
            try (var pair = connect(version, Set.of(LABEL))) {
                var client = pair.client();
                assertThrows(IllegalArgumentException.class, () -> client.exportKeyingMaterial(LABEL, null, 0));
                assertThrows(IllegalArgumentException.class, () -> client.exportKeyingMaterial(LABEL, null, -1));
                assertThrows(IllegalArgumentException.class, () -> client.exportKeyingMaterial(LABEL, null, 255 * 32 + 1));
                assertThrows(IllegalArgumentException.class, () -> client.exportKeyingMaterial(LABEL, null,
                        Integer.MAX_VALUE));
                assertThrows(IllegalArgumentException.class, () -> client.exportKeyingMaterial(LABEL,
                        new byte[KeyingMaterialExporter.MAX_CONTEXT_LENGTH + 1], 32));
                assertThrows(NullPointerException.class, () -> client.exportKeyingMaterial(null, null, 32));
                assertDoesNotThrow(() -> client.exportKeyingMaterial(LABEL, null, 255 * 32));
            }
        }

        @Test
        @DisplayName("labels that are empty, too long, not printable ASCII, or a DTLS 1.2 PRF label")
        void labels() {
            var config = DtlsConfig.of(CLIENT);
            for (var label : List.of("", "x".repeat(250), "caf\u00e9", "tab\there", "master secret", "key expansion",
                    "extended master secret", "client finished", "server finished")) {
                assertThrows(IllegalArgumentException.class, () -> config.withExporterLabels(Set.of(label)), label);
            }
            assertDoesNotThrow(() -> config.withExporterLabels(Set.of("x".repeat(249), "EXPERIMENTAL x")));
        }
    }

    @Nested
    @DisplayName("keeps")
    class Secrets {
        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("no handshake secret, and in DTLS 1.3 only one derived secret per listed label")
        void minimal(DtlsVersion version) throws Exception {
            try (var pair = connect(version, Set.of(LABEL, OTHER))) {
                for (var transport : List.of(pair.client(), pair.server())) {
                    var handshake = field(transport, DtlsConnection.class, "handshake");
                    assertNull(field(handshake, Handshake.class, "exporterSecret"));
                    assertNull(field(handshake, Handshake.class, "clientHandshakeSecret"));
                    assertNull(field(handshake, Handshake.class, "serverHandshakeSecret"));
                    var exporter = field(transport, DtlsConnection.class, "exporter");
                    @SuppressWarnings("unchecked")
                    var secrets = (Map<String, byte[]>) field(exporter, KeyingMaterialExporter.class, "labelSecrets");
                    if (version == DtlsVersion.DTLS_1_3) {
                        assertNull(field(handshake, Handshake.class, "masterSecret"));
                        assertNull(field(exporter, KeyingMaterialExporter.class, "masterSecret"));
                        assertEquals(Set.of(LABEL, OTHER), secrets.keySet());
                    } else {
                        assertNull(secrets);
                        assertEquals(48, ((byte[]) field(exporter, KeyingMaterialExporter.class, "masterSecret")).length);
                    }
                }
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("nothing for the exporter when no label is listed")
        void nothing(DtlsVersion version) throws Exception {
            try (var pair = connect(version, Set.of())) {
                assertNull(field(pair.client(), DtlsConnection.class, "exporter"));
                var handshake = field(pair.client(), DtlsConnection.class, "handshake");
                assertNull(field(handshake, Handshake.class, "masterSecret"));
                assertNull(field(handshake, Handshake.class, "exporterSecret"));
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("nothing once the association closed: every exporter secret is overwritten with zeros")
        void wipedOnClose(DtlsVersion version) throws Exception {
            var pair = connect(version, Set.of(LABEL));
            var exporter = field(pair.client(), DtlsConnection.class, "exporter");
            byte[] secret;
            if (version == DtlsVersion.DTLS_1_3) {
                @SuppressWarnings("unchecked")
                var secrets = (Map<String, byte[]>) field(exporter, KeyingMaterialExporter.class, "labelSecrets");
                secret = secrets.get(LABEL);
            } else {
                secret = (byte[]) field(exporter, KeyingMaterialExporter.class, "masterSecret");
            }
            assertFalse(Arrays.equals(secret, new byte[secret.length]));
            pair.close();
            assertArrayEquals(new byte[secret.length], secret);
        }
    }

    @Nested
    @DisplayName("computes the DTLS 1.3 exporter of RFC 8446 section 7.5")
    class Construction {
        // seed: a fixed set of secrets, contexts and lengths that two independent implementations must agree on
        private static final java.util.Random RANDOM = new java.util.Random(0x6578706FL);

        @ParameterizedTest(name = "{0}")
        @EnumSource(HashAlgorithm.class)
        @DisplayName("as BouncyCastle's TLS 1.3 HKDF-Expand-Label does, with the tls13 prefix")
        void bouncyCastle(HashAlgorithm hash) throws Exception {
            var crypto = new JcaTlsCryptoProvider().setProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider())
                    .create(new SecureRandom());
            var bcHash = hash == HashAlgorithm.SHA256 ? CryptoHashAlgorithm.sha256 : CryptoHashAlgorithm.sha384;
            for (var trial = 0; trial < 8; trial++) {
                var exporterMaster = new byte[hash.length()];
                RANDOM.nextBytes(exporterMaster);
                var context = trial % 2 == 0 ? null : new byte[trial * 7];
                if (context != null) {
                    RANDOM.nextBytes(context);
                }
                var length = 1 + RANDOM.nextInt(200);
                var parley = KeyingMaterialExporter.dtls13(hash, "tls13 ", exporterMaster, Set.of(LABEL))
                        .export(LABEL, context, length);
                var emptyHash = MessageDigest.getInstance(hash == HashAlgorithm.SHA256 ? "SHA-256" : "SHA-384")
                        .digest();
                var derived = TlsCryptoUtils.hkdfExpandLabel(crypto.createSecret(exporterMaster), bcHash, LABEL,
                        emptyHash, hash.length());
                var contextHash = MessageDigest.getInstance(hash == HashAlgorithm.SHA256 ? "SHA-256" : "SHA-384")
                        .digest(context == null ? new byte[0] : context);
                var expected = TlsCryptoUtils.hkdfExpandLabel(derived, bcHash, "exporter", contextHash, length)
                        .extract();
                assertArrayEquals(expected, parley);
            }
        }

        @ParameterizedTest(name = "{0}")
        @ValueSource(strings = {"dtls13", "tls13 "})
        @DisplayName("as the JDK's HKDF does over a hand-built HkdfLabel, with either prefix")
        void jdk(String prefix) throws Exception {
            var exporterMaster = new byte[32];
            RANDOM.nextBytes(exporterMaster);
            var context = "binding".getBytes(StandardCharsets.US_ASCII);
            var parley = KeyingMaterialExporter.dtls13(HashAlgorithm.SHA256, prefix, exporterMaster, Set.of(LABEL))
                    .export(LABEL, context, 42);
            var sha256 = MessageDigest.getInstance("SHA-256");
            var derived = jdkExpandLabel(exporterMaster, prefix + LABEL, sha256.digest(new byte[0]), 32);
            var expected = jdkExpandLabel(derived, prefix + "exporter", sha256.digest(context), 42);
            assertArrayEquals(expected, parley);
        }

        /// `HKDF-Expand-Label` of RFC 8446 section 7.1 through the JDK's HKDF, with the full label given.
        private static byte[] jdkExpandLabel(byte[] secret, String fullLabel, byte[] context, int length)
                throws Exception {
            var label = fullLabel.getBytes(StandardCharsets.US_ASCII);
            var info = new ByteArrayOutputStream();
            info.write(length >>> 8);
            info.write(length);
            info.write(label.length);
            info.writeBytes(label);
            info.write(context.length);
            info.writeBytes(context);
            var kdf = KDF.getInstance("HKDF-SHA256");
            return kdf.deriveData(HKDFParameterSpec.expandOnly(new SecretKeySpec(secret, "HKDF-PRK"),
                    info.toByteArray(), length));
        }

        @Test
        @DisplayName("from one derived secret per label, never the exporter master secret")
        void perLabel() throws Exception {
            var exporterMaster = new byte[32];
            RANDOM.nextBytes(exporterMaster);
            var exporter = KeyingMaterialExporter.dtls13(HashAlgorithm.SHA256, Hkdf.DTLS13, exporterMaster,
                    Set.of(LABEL));
            Arrays.fill(exporterMaster, (byte) 0);
            assertEquals(32, exporter.export(LABEL, null, 32).length);
            exporter.wipe();
            assertThrows(IllegalStateException.class, () -> exporter.export(LABEL, null, 32));
            assertDoesNotThrow(exporter::wipe);
        }
    }

    /// {@return the value of a private field of `owner`, declared by `type`}
    static Object field(Object owner, Class<?> type, String name) throws Exception {
        Field field = type.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(owner);
    }
}
