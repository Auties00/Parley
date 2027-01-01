package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsFingerprint;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/// A key pair and a self-signed X.509 v3 certificate the matrix builds itself (RFC 5280, DER written here, signed
/// through the JDK), so no identity of a peer comes from Parley's own certificate generator; the same identity is
/// written as PEM for the command-line peers.
///
/// @param type        the key type
/// @param keyPair     the key pair
/// @param certificate the certificate
record MatrixIdentity(KeyType type, KeyPair keyPair, X509Certificate certificate) {
    /// The key types of the matrix, with the signature algorithm a self-signed certificate of each carries.
    enum KeyType {
        /// ECDSA on P-256, `ecdsa-with-SHA256` (RFC 5758 section 3.2).
        P256("p256", "1.2.840.10045.4.3.2", "SHA256withECDSA"),
        /// ECDSA on P-384, `ecdsa-with-SHA384`.
        P384("p384", "1.2.840.10045.4.3.3", "SHA384withECDSA"),
        /// ECDSA on P-521, `ecdsa-with-SHA512`.
        P521("p521", "1.2.840.10045.4.3.4", "SHA512withECDSA"),
        /// RSA of 2048 bits, `sha256WithRSAEncryption` (RFC 4055 section 5).
        RSA("rsa2048", "1.2.840.113549.1.1.11", "SHA256withRSA"),
        /// Ed25519 (RFC 8410 section 3).
        ED25519("ed25519", "1.3.101.112", "Ed25519");

        final String id;
        final String signatureOid;
        final String signatureAlgorithm;

        KeyType(String id, String signatureOid, String signatureAlgorithm) {
            this.id = id;
            this.signatureOid = signatureOid;
            this.signatureAlgorithm = signatureAlgorithm;
        }

        /// {@return whether a certificate of this type serves the `ECDHE_ECDSA` suites (RFC 8422 sections 2, 5.1.1),
        /// rather than the `ECDHE_RSA` ones}
        boolean ecdsaSuites() {
            return this != RSA;
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    /// Two identities of each type, generated once per JVM: the RSA key generation is slow.
    private static final Map<KeyType, List<MatrixIdentity>> CACHE = new EnumMap<>(KeyType.class);

    /// {@return the identity `which` (0 or 1) of a key type}
    static synchronized MatrixIdentity of(KeyType type, int which) {
        return CACHE.computeIfAbsent(type, key -> List.of(generate(key), generate(key))).get(which);
    }

    /// {@return a new identity of a key type}
    static MatrixIdentity generate(KeyType type) {
        try {
            var generator = switch (type) {
                case P256, P384, P521 -> {
                    var ec = KeyPairGenerator.getInstance("EC");
                    ec.initialize(new ECGenParameterSpec(switch (type) {
                        case P256 -> "secp256r1";
                        case P384 -> "secp384r1";
                        default -> "secp521r1";
                    }));
                    yield ec;
                }
                case RSA -> {
                    var rsa = KeyPairGenerator.getInstance("RSA");
                    rsa.initialize(2048);
                    yield rsa;
                }
                case ED25519 -> KeyPairGenerator.getInstance("Ed25519");
            };
            var keyPair = generator.generateKeyPair();
            return new MatrixIdentity(type, keyPair, selfSigned(type, keyPair));
        } catch (GeneralSecurityException exception) {
            throw new AssertionError(exception);
        }
    }

    /// {@return the identity as Parley takes it}
    DtlsCertificate parley() {
        return DtlsCertificate.of(keyPair.getPrivate(), certificate);
    }

    /// {@return the certificate's DER encoding}
    byte[] encoded() {
        try {
            return certificate.getEncoded();
        } catch (GeneralSecurityException exception) {
            throw new AssertionError(exception);
        }
    }

    /// {@return the SHA-256 fingerprint of the certificate (RFC 8122 section 5), hashed here}
    DtlsFingerprint fingerprint() {
        return new DtlsFingerprint("sha-256", sha256(encoded()));
    }

    /// {@return the SHA-256 digest of `bytes`}
    static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (GeneralSecurityException exception) {
            throw new AssertionError(exception);
        }
    }

    /// Writes the certificate and the PKCS #8 private key as PEM (RFC 7468) into `directory`.
    ///
    /// @return the certificate file and the key file
    Path[] writePem(Path directory, String name) throws IOException {
        var certificateFile = directory.resolve(name + "-cert.pem");
        var keyFile = directory.resolve(name + "-key.pem");
        Files.writeString(certificateFile, pem("CERTIFICATE", encoded()), StandardCharsets.US_ASCII);
        Files.writeString(keyFile, pem("PRIVATE KEY", pkcs8()), StandardCharsets.US_ASCII);
        return new Path[]{certificateFile, keyFile};
    }

    /// {@return the private key as PKCS #8 (RFC 5208): the JDK's encoding, except for an EC key, which is written
    /// with the curve and the public key in its `ECPrivateKey` (RFC 5915 section 3), since GnuTLS refuses one without
    /// the public key, which the JDK leaves out}
    private byte[] pkcs8() {
        if (!(keyPair.getPrivate() instanceof java.security.interfaces.ECPrivateKey ec)) {
            return keyPair.getPrivate().getEncoded();
        }
        var publicKey = (java.security.interfaces.ECPublicKey) keyPair.getPublic();
        var size = (publicKey.getParams().getCurve().getField().getFieldSize() + 7) / 8;
        var curve = oid(switch (type) {
            case P256 -> "1.2.840.10045.3.1.7";
            case P384 -> "1.3.132.0.34";
            default -> "1.3.132.0.35";
        });
        var point = new ByteArrayOutputStream();
        point.write(0x00);
        point.write(0x04);
        point.writeBytes(unsigned(publicKey.getW().getAffineX(), size));
        point.writeBytes(unsigned(publicKey.getW().getAffineY(), size));
        var ecPrivateKey = sequence(new byte[]{0x02, 0x01, 0x01}, tlv(0x04, unsigned(ec.getS(), size)),
                tlv(0xA0, curve), tlv(0xA1, tlv(0x03, point.toByteArray())));
        return sequence(new byte[]{0x02, 0x01, 0x00}, sequence(oid("1.2.840.10045.2.1"), curve),
                tlv(0x04, ecPrivateKey));
    }

    /// {@return `value` as exactly `size` big-endian octets}
    private static byte[] unsigned(BigInteger value, int size) {
        var bytes = value.toByteArray();
        var out = new byte[size];
        var copied = Math.min(bytes.length, size);
        System.arraycopy(bytes, bytes.length - copied, out, size - copied, copied);
        return out;
    }

    /// {@return a PEM block}
    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der)
                + "\n-----END " + label + "-----\n";
    }

    /// {@return a self-signed certificate valid from a day ago for 30 days, subject and issuer `CN=parley-matrix`}
    private static X509Certificate selfSigned(KeyType type, KeyPair keyPair) throws GeneralSecurityException {
        var algorithm = type == KeyType.RSA
                ? sequence(oid(type.signatureOid), new byte[]{0x05, 0x00})
                : sequence(oid(type.signatureOid));
        var name = sequence(tlv(0x31, sequence(oid("2.5.4.3"),
                tlv(0x0C, "parley-matrix".getBytes(StandardCharsets.UTF_8)))));
        var now = ZonedDateTime.now(ZoneOffset.UTC);
        var format = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'");
        var validity = sequence(tlv(0x17, now.minusDays(1).format(format).getBytes(StandardCharsets.US_ASCII)),
                tlv(0x17, now.plusDays(30).format(format).getBytes(StandardCharsets.US_ASCII)));
        var serial = new BigInteger(63, RANDOM).add(BigInteger.ONE);
        var tbs = sequence(new byte[]{(byte) 0xA0, 0x03, 0x02, 0x01, 0x02}, tlv(0x02, serial.toByteArray()),
                algorithm, name, validity, name, keyPair.getPublic().getEncoded());
        var signer = Signature.getInstance(type.signatureAlgorithm);
        signer.initSign(keyPair.getPrivate());
        signer.update(tbs);
        var signature = signer.sign();
        var bits = new byte[signature.length + 1];
        System.arraycopy(signature, 0, bits, 1, signature.length);
        var der = sequence(tbs, algorithm, tlv(0x03, bits));
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
    }

    /// {@return the DER encoding of an object identifier (X.690 section 8.19)}
    static byte[] oid(String dotted) {
        var arcs = dotted.split("\\.");
        var body = new ByteArrayOutputStream();
        body.write(Integer.parseInt(arcs[0]) * 40 + Integer.parseInt(arcs[1]));
        for (var index = 2; index < arcs.length; index++) {
            var value = Long.parseLong(arcs[index]);
            var groups = new ByteArrayOutputStream();
            var stack = new java.util.ArrayDeque<Integer>();
            do {
                stack.push((int) (value & 0x7F));
                value >>>= 7;
            } while (value != 0);
            while (!stack.isEmpty()) {
                var group = stack.pop();
                groups.write(stack.isEmpty() ? group : group | 0x80);
            }
            body.writeBytes(groups.toByteArray());
        }
        return tlv(0x06, body.toByteArray());
    }

    private static byte[] sequence(byte[]... elements) {
        var body = new ByteArrayOutputStream();
        for (var element : elements) {
            body.writeBytes(element);
        }
        return tlv(0x30, body.toByteArray());
    }

    private static byte[] tlv(int tag, byte[] value) {
        var out = new ByteArrayOutputStream();
        out.write(tag);
        if (value.length < 0x80) {
            out.write(value.length);
        } else if (value.length < 0x100) {
            out.write(0x81);
            out.write(value.length);
        } else {
            out.write(0x82);
            out.write(value.length >>> 8);
            out.write(value.length);
        }
        out.writeBytes(value);
        return out.toByteArray();
    }
}
