package com.github.auties00.parley.harness.matrix;

import java.util.List;
import java.util.Optional;

/// The DTLS 1.2 and DTLS-SRTP values the matrix varies over, each with the IANA code point of the RFC that defines
/// it, never one of Parley's constants: a peer is configured with the code point, and Parley with its enum constant of
/// the same RFC name, so a wrong constant in Parley shows as a disagreement with the peer.
final class DtlsMatrixVocabulary {
    private DtlsMatrixVocabulary() {
    }

    /// A DTLS 1.2 cipher suite.
    ///
    /// @param name       the RFC name
    /// @param code       the IANA code point
    /// @param ecdsa      whether it authenticates with ECDSA or EdDSA (`ECDHE_ECDSA`, RFC 8422), else with RSA
    /// @param openssl    OpenSSL's name of the suite
    /// @param gnutls     GnuTLS's priority keyword of its cipher and MAC
    record Suite(String name, int code, boolean ecdsa, String openssl, String gnutls) {
    }

    /// The suites both Parley and the peers implement: RFC 5289 section 3.2 and RFC 7905 section 2.
    static final List<Suite> SUITES = List.of(
            new Suite("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02B, true, "ECDHE-ECDSA-AES128-GCM-SHA256",
                    "+AES-128-GCM:+AEAD"),
            new Suite("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xC02C, true, "ECDHE-ECDSA-AES256-GCM-SHA384",
                    "+AES-256-GCM:+AEAD"),
            new Suite("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9, true,
                    "ECDHE-ECDSA-CHACHA20-POLY1305", "+CHACHA20-POLY1305:+AEAD"),
            new Suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC02F, false, "ECDHE-RSA-AES128-GCM-SHA256",
                    "+AES-128-GCM:+AEAD"),
            new Suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xC030, false, "ECDHE-RSA-AES256-GCM-SHA384",
                    "+AES-256-GCM:+AEAD"),
            new Suite("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA8, false, "ECDHE-RSA-CHACHA20-POLY1305",
                    "+CHACHA20-POLY1305:+AEAD"));

    /// An ECDHE group.
    ///
    /// @param name    the RFC 8422 name
    /// @param code    the IANA code point (RFC 8422 section 5.1.1, RFC 7748)
    /// @param openssl OpenSSL's name
    /// @param gnutls  GnuTLS's priority keyword
    record Group(String name, int code, String openssl, String gnutls) {
    }

    /// The groups both Parley and the peers implement.
    static final List<Group> GROUPS = List.of(
            new Group("X25519", 29, "X25519", "GROUP-X25519"),
            new Group("SECP256R1", 23, "P-256", "GROUP-SECP256R1"),
            new Group("SECP384R1", 24, "P-384", "GROUP-SECP384R1"),
            new Group("SECP521R1", 25, "P-521", "GROUP-SECP521R1"));

    /// A DTLS-SRTP protection profile.
    ///
    /// @param name      the RFC name
    /// @param code      the IANA code point (RFC 5764 section 4.1.2, RFC 7714 section 14.2)
    /// @param suite     the SRTP transform the profile keys
    /// @param openssl   OpenSSL's name
    /// @param gnutls    GnuTLS's name
    record Profile(String name, int code, ReferenceSrtp.Suite suite, String openssl, String gnutls) {
        /// {@return the length of `EXTRACTOR-dtls_srtp` keying material: `2 * (key + salt)` (RFC 5764 section 4.2)}
        int materialLength() {
            return 2 * (suite.keyLength + suite.saltLength);
        }
    }

    /// The profiles both Parley and the peers implement.
    static final List<Profile> PROFILES = List.of(
            new Profile("SRTP_AES128_CM_HMAC_SHA1_80", 0x0001, ReferenceSrtp.Suite.AES_CM_128_HMAC_SHA1_80,
                    "SRTP_AES128_CM_SHA1_80", "SRTP_AES128_CM_HMAC_SHA1_80"),
            new Profile("SRTP_AES128_CM_HMAC_SHA1_32", 0x0002, ReferenceSrtp.Suite.AES_CM_128_HMAC_SHA1_32,
                    "SRTP_AES128_CM_SHA1_32", "SRTP_AES128_CM_HMAC_SHA1_32"),
            new Profile("SRTP_AEAD_AES_128_GCM", 0x0007, ReferenceSrtp.Suite.AEAD_AES_128_GCM,
                    "SRTP_AEAD_AES_128_GCM", "SRTP_AEAD_AES_128_GCM"),
            new Profile("SRTP_AEAD_AES_256_GCM", 0x0008, ReferenceSrtp.Suite.AEAD_AES_256_GCM,
                    "SRTP_AEAD_AES_256_GCM", "SRTP_AEAD_AES_256_GCM"));

    /// {@return the profile of a code point}
    static Optional<Profile> profile(int code) {
        return PROFILES.stream().filter(profile -> profile.code() == code).findFirst();
    }

    /// A signature scheme (RFC 8446 section 4.2.3, usable in DTLS 1.2 through RFC 8422 and RFC 8446 section 1.3).
    ///
    /// @param name    the RFC name, upper case as Parley spells it
    /// @param code    the IANA code point
    /// @param keyType the key type it signs with
    /// @param openssl OpenSSL's name
    record Scheme(String name, int code, MatrixIdentity.KeyType keyType, String openssl) {
    }

    /// The schemes both Parley and the peers implement.
    static final List<Scheme> SCHEMES = List.of(
            new Scheme("ECDSA_SECP256R1_SHA256", 0x0403, MatrixIdentity.KeyType.P256, "ecdsa_secp256r1_sha256"),
            new Scheme("ECDSA_SECP384R1_SHA384", 0x0503, MatrixIdentity.KeyType.P384, "ecdsa_secp384r1_sha384"),
            new Scheme("ECDSA_SECP521R1_SHA512", 0x0603, MatrixIdentity.KeyType.P521, "ecdsa_secp521r1_sha512"),
            new Scheme("ED25519", 0x0807, MatrixIdentity.KeyType.ED25519, "ed25519"),
            new Scheme("RSA_PSS_RSAE_SHA256", 0x0804, MatrixIdentity.KeyType.RSA, "rsa_pss_rsae_sha256"),
            new Scheme("RSA_PSS_RSAE_SHA384", 0x0805, MatrixIdentity.KeyType.RSA, "rsa_pss_rsae_sha384"),
            new Scheme("RSA_PSS_RSAE_SHA512", 0x0806, MatrixIdentity.KeyType.RSA, "rsa_pss_rsae_sha512"),
            new Scheme("RSA_PKCS1_SHA256", 0x0401, MatrixIdentity.KeyType.RSA, "rsa_pkcs1_sha256"),
            new Scheme("RSA_PKCS1_SHA384", 0x0501, MatrixIdentity.KeyType.RSA, "rsa_pkcs1_sha384"),
            new Scheme("RSA_PKCS1_SHA512", 0x0601, MatrixIdentity.KeyType.RSA, "rsa_pkcs1_sha512"));

    /// {@return the default scheme a key type signs with: the curve's own for ECDSA (RFC 8446 section 4.2.3),
    /// `ed25519`, or `rsa_pss_rsae_sha256`}
    static Scheme defaultScheme(MatrixIdentity.KeyType keyType) {
        return switch (keyType) {
            case P256 -> SCHEMES.get(0);
            case P384 -> SCHEMES.get(1);
            case P521 -> SCHEMES.get(2);
            case ED25519 -> SCHEMES.get(3);
            case RSA -> SCHEMES.get(4);
        };
    }

    /// The label of the DTLS-SRTP exporter (RFC 5764 section 4.2).
    static final String SRTP_LABEL = "EXTRACTOR-dtls_srtp";

    /// A private exporter label (RFC 5705 section 4 reserves the `EXPERIMENTAL` prefix).
    static final String PRIVATE_LABEL = "EXPERIMENTAL-parley-matrix";

    /// One RFC 5705 export: the context (`null` for none, which differs from an empty one) and the length.
    ///
    /// @param context the context value, or `null`
    /// @param length  the length in octets
    record Export(byte[] context, int length) {
    }

    /// The exports every case compares.
    static final List<Export> EXPORTS = List.of(new Export(null, 32), new Export(new byte[0], 32),
            new Export("matrix context".getBytes(java.nio.charset.StandardCharsets.US_ASCII), 48),
            new Export(null, 1), new Export(new byte[64], 300));

    /// The keys of both directions, cut from `EXTRACTOR-dtls_srtp` material by RFC 5764 section 4.2:
    /// `client_key || server_key || client_salt || server_salt`.
    ///
    /// @param clientKey  the client's write key
    /// @param serverKey  the server's write key
    /// @param clientSalt the client's write salt
    /// @param serverSalt the server's write salt
    record SrtpMaterial(byte[] clientKey, byte[] serverKey, byte[] clientSalt, byte[] serverSalt) {
        /// {@return the material of `profile` cut from `exported`}
        static SrtpMaterial of(Profile profile, byte[] exported) {
            var key = profile.suite().keyLength;
            var salt = profile.suite().saltLength;
            if (exported.length != 2 * (key + salt)) {
                throw new IllegalArgumentException("keying material of " + exported.length + " octets for "
                        + profile.name());
            }
            return new SrtpMaterial(java.util.Arrays.copyOfRange(exported, 0, key),
                    java.util.Arrays.copyOfRange(exported, key, 2 * key),
                    java.util.Arrays.copyOfRange(exported, 2 * key, 2 * key + salt),
                    java.util.Arrays.copyOfRange(exported, 2 * key + salt, 2 * key + 2 * salt));
        }
    }
}
