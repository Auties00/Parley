package com.github.auties00.parley.dtls;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.CipherSuite;
import org.bouncycastle.tls.ClientCertificateType;
import org.bouncycastle.tls.DTLSServerProtocol;
import org.bouncycastle.tls.DatagramTransport;
import org.bouncycastle.tls.DefaultTlsServer;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SRTPProtectionProfile;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.TlsCredentialedSigner;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsSRTPUtils;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.UseSRTPData;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Hashtable;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A DTLS 1.2 client of this library advertises `ed25519` in `signature_algorithms` and documents that it accepts
/// Ed25519 keys from peers, so an `ECDHE_ECDSA` server presenting an Ed25519 certificate and signing its
/// `ServerKeyExchange` with `ed25519` (RFC 8422 sections 2 and 5.1.1) must be accepted. BouncyCastle's DTLS 1.2 server
/// is such a server.
@DisplayName("A DTLS 1.2 client facing an Ed25519 server certificate")
class ClientEd25519ServerCertificate12Test {
    private static final BouncyCastleProvider PROVIDER = new BouncyCastleProvider();

    private static final JcaTlsCrypto CRYPTO = new JcaTlsCryptoProvider().setProvider(PROVIDER).create(new SecureRandom());

    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("completes the handshake with a BouncyCastle server signing with ed25519 (RFC 8422)")
    void accepted() throws Exception {
        var keyPair = KeyPairGenerator.getInstance("Ed25519", PROVIDER).generateKeyPair();
        var encoded = selfSigned(keyPair);
        var link = new MemoryLink();
        var server = new Ed25519Server(keyPair, encoded);
        var result = new AtomicReference<Object>();
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                result.set(new DTLSServerProtocol().accept(server, side(link.right)));
            } catch (Throwable throwable) {
                result.set(throwable);
            }
        });
        var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
        try {
            var keys = client.handshake(DtlsRole.CLIENT, java.util.List.of(DtlsFingerprint.of("sha-256", encoded)),
                    Duration.ofSeconds(5));
            assertEquals(SrtpProfile.AES128_CM_HMAC_SHA1_80, keys.profile());
            assertEquals(DtlsState.CONNECTED, client.state());
            // the server's accept returns after the client's handshake does, on its own thread
            assertTrue(serverThread.join(Duration.ofSeconds(5)), "BouncyCastle's handshake returned");
        } finally {
            client.close();
            link.close();
        }
        assertTrue(result.get() instanceof org.bouncycastle.tls.DTLSTransport, "BouncyCastle: " + result.get());
    }

    /// {@return a self-signed X.509 certificate of an Ed25519 key, DER encoded}
    static byte[] selfSigned(KeyPair keyPair) throws Exception {
        var algorithm = new byte[]{0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
        var name = seq(tlv(0x31, seq(new byte[]{0x06, 0x03, 0x55, 0x04, 0x03},
                tlv(0x0C, "WebRTC".getBytes(StandardCharsets.UTF_8)))));
        var validity = seq(tlv(0x17, "250101000000Z".getBytes(StandardCharsets.US_ASCII)),
                tlv(0x17, "491231235959Z".getBytes(StandardCharsets.US_ASCII)));
        var tbs = seq(new byte[]{(byte) 0xA0, 0x03, 0x02, 0x01, 0x02}, tlv(0x02, BigInteger.valueOf(4242).toByteArray()),
                algorithm, name, validity, name, keyPair.getPublic().getEncoded());
        var signer = Signature.getInstance("Ed25519", PROVIDER);
        signer.initSign(keyPair.getPrivate());
        signer.update(tbs);
        var signature = signer.sign();
        var bits = new byte[signature.length + 1];
        System.arraycopy(signature, 0, bits, 1, signature.length);
        var der = seq(tbs, algorithm, tlv(0x03, bits));
        // parsed by the JDK, as the client parses it
        CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        return der;
    }

    private static byte[] seq(byte[]... elements) {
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

    private static DatagramTransport side(MemoryLink.Endpoint endpoint) {
        return new DatagramTransport() {
            @Override
            public int getReceiveLimit() {
                return 1500;
            }

            @Override
            public int getSendLimit() {
                return 1200;
            }

            @Override
            public int receive(byte[] buf, int off, int len, int waitMillis) throws IOException {
                try {
                    var datagram = endpoint.poll(waitMillis);
                    if (datagram == null) {
                        return -1;
                    }
                    var length = Math.min(len, datagram.length);
                    System.arraycopy(datagram, 0, buf, off, length);
                    return length;
                } catch (InterruptedException exception) {
                    throw new IOException(exception);
                }
            }

            @Override
            public void send(byte[] buf, int off, int len) throws IOException {
                endpoint.send(ByteBuffer.wrap(buf, off, len));
            }

            @Override
            public void close() {
            }
        };
    }

    private static final class Ed25519Server extends DefaultTlsServer {
        private final KeyPair keyPair;

        private final byte[] encoded;

        Ed25519Server(KeyPair keyPair, byte[] encoded) {
            super(CRYPTO);
            this.keyPair = keyPair;
            this.encoded = encoded;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.only();
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            return new int[]{CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};
        }

        @Override
        protected TlsCredentialedSigner getECDSASignerCredentials() throws IOException {
            var chain = new Certificate(new TlsCertificate[]{CRYPTO.createCertificate(encoded)});
            return new JcaDefaultTlsCredentialedSigner(new TlsCryptoParameters(context), CRYPTO, keyPair.getPrivate(),
                    chain, SignatureAndHashAlgorithm.ed25519);
        }

        @Override
        public CertificateRequest getCertificateRequest() {
            return new CertificateRequest(new short[]{ClientCertificateType.ecdsa_sign},
                    TlsUtils.getDefaultSupportedSignatureAlgorithms(context), null);
        }

        @Override
        public void notifyClientCertificate(Certificate clientCertificate) throws IOException {
            if (clientCertificate.isEmpty()) {
                throw new TlsFatalAlert(AlertDescription.bad_certificate);
            }
        }

        @Override
        @SuppressWarnings({"rawtypes", "unchecked"})
        public Hashtable getServerExtensions() throws IOException {
            var result = super.getServerExtensions();
            if (result == null) {
                result = new Hashtable();
            }
            TlsSRTPUtils.addUseSRTPExtension(result,
                    new UseSRTPData(new int[]{SRTPProtectionProfile.SRTP_AES128_CM_HMAC_SHA1_80}, TlsUtils.EMPTY_BYTES));
            return result;
        }
    }
}
