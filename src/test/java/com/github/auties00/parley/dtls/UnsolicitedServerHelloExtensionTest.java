package com.github.auties00.parley.dtls;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.ClientCertificateType;
import org.bouncycastle.tls.DTLSServerProtocol;
import org.bouncycastle.tls.DatagramTransport;
import org.bouncycastle.tls.DefaultTlsServer;
import org.bouncycastle.tls.HashAlgorithm;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SRTPProtectionProfile;
import org.bouncycastle.tls.SignatureAlgorithm;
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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.Hashtable;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A ServerHello that carries an extension the client never offered makes the client abort with `unsupported_extension`
/// (RFC 5246 section 7.4.1.4 for DTLS 1.2, RFC 8446 section 4.2 for DTLS 1.3).
@DisplayName("A ServerHello with an unsolicited extension")
class UnsolicitedServerHelloExtensionTest {
    private static final JcaTlsCrypto CRYPTO = new JcaTlsCryptoProvider()
            .setProvider(new BouncyCastleProvider()).create(new SecureRandom());

    @Test
    @DisplayName("is refused by the DTLS 1.2 client with unsupported_extension")
    void refused() throws Exception {
        var serverCertificate = DtlsCertificate.generateEcdsa();
        var clientCertificate = DtlsCertificate.generateEcdsa();
        try (var link = new MemoryLink()) {
            var server = new Server(serverCertificate);
            Thread.ofVirtual().start(() -> {
                try {
                    new DTLSServerProtocol().accept(server, bouncyCastleSide(link.right));
                } catch (Throwable ignored) {
                }
            });
            var client = DtlsTransport.over(link.left, DtlsConfig.of(clientCertificate)
                    .withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            var failure = assertThrows(DtlsException.class,
                    () -> client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(10)),
                    "the client completed a handshake whose ServerHello carried extension 0x1234, which it never offered");
            assertEquals(Optional.of(DtlsAlert.UNSUPPORTED_EXTENSION), failure.alert());
            client.close();
        }
    }

    // The ServerHello of a DTLS 1.3 server is rewritten on the path to carry extension 0x1234. The client refuses it as
    // an epoch 0 message, so the failure surfaces at the timeout carrying the refused alert.
    @Test
    @DisplayName("is refused by the DTLS 1.3 client with unsupported_extension")
    void refused13() throws Exception {
        var serverCertificate = DtlsCertificate.generateEcdsa();
        var clientCertificate = DtlsCertificate.generateEcdsa();
        try (var link = new MemoryLink()) {
            var rewritten = new AtomicInteger();
            link.right.dropFilter = datagram -> {
                var modified = withExtraExtension(datagram);
                if (modified == null) {
                    return false;
                }
                rewritten.incrementAndGet();
                link.right.inject(modified);
                return true;
            };
            var config = DtlsConfig.of(clientCertificate).withVersions(Set.of(DtlsVersion.DTLS_1_3))
                    .withInitialRetransmit(Duration.ofMillis(100));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(serverCertificate)
                    .withVersions(Set.of(DtlsVersion.DTLS_1_3)).withInitialRetransmit(Duration.ofMillis(100)));
            Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, clientCertificate.fingerprints(), Duration.ofSeconds(3));
                } catch (Exception ignored) {
                }
            });
            var client = DtlsTransport.over(link.left, config);
            var failure = assertThrows(DtlsException.class,
                    () -> client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(3)));
            assertTrue(rewritten.get() > 0, "no ServerHello was rewritten");
            assertEquals(Optional.of(DtlsAlert.UNSUPPORTED_EXTENSION), failure.alert(),
                    failure.getMessage());
            client.close();
            server.close();
        }
    }

    /// {@return the datagram with extension 0x1234 appended to the ServerHello its first record carries, or `null`
    /// when the first record is not an unfragmented epoch 0 ServerHello}
    private static byte[] withExtraExtension(byte[] datagram) {
        if (datagram.length < 25 || datagram[0] != 22 || datagram[3] != 0 || datagram[4] != 0 || datagram[13] != 2) {
            return null;
        }
        var recordLength = (datagram[11] & 0xFF) << 8 | (datagram[12] & 0xFF);
        var bodyLength = (datagram[14] & 0xFF) << 16 | (datagram[15] & 0xFF) << 8 | (datagram[16] & 0xFF);
        var fragmentLength = (datagram[22] & 0xFF) << 16 | (datagram[23] & 0xFF) << 8 | (datagram[24] & 0xFF);
        if (fragmentLength != bodyLength) {
            return null;
        }
        var body = Arrays.copyOfRange(datagram, 25, 25 + bodyLength);
        // legacy_version(2) random(32) session_id(1+n) suite(2) compression(1) extensions(2+m)
        var at = 2 + 32;
        at += 1 + (body[at] & 0xFF);
        at += 3;
        var extensionsLength = (body[at] & 0xFF) << 8 | (body[at + 1] & 0xFF);
        var extra = new byte[]{0x12, 0x34, 0, 0};
        var newBody = new byte[body.length + extra.length];
        System.arraycopy(body, 0, newBody, 0, body.length);
        System.arraycopy(extra, 0, newBody, body.length, extra.length);
        newBody[at] = (byte) ((extensionsLength + 4) >>> 8);
        newBody[at + 1] = (byte) (extensionsLength + 4);
        var rest = Arrays.copyOfRange(datagram, 13 + recordLength, datagram.length);
        var out = new ByteArrayOutputStream();
        out.write(datagram, 0, 11);
        var newRecordLength = recordLength + 4;
        out.write(newRecordLength >>> 8);
        out.write(newRecordLength);
        out.write(2);
        writeU24(out, newBody.length);
        out.write(datagram[17]);
        out.write(datagram[18]);
        writeU24(out, 0);
        writeU24(out, newBody.length);
        out.writeBytes(newBody);
        out.writeBytes(rest);
        return out.toByteArray();
    }

    private static void writeU24(ByteArrayOutputStream out, int value) {
        out.write(value >>> 16);
        out.write(value >>> 8);
        out.write(value);
    }

    private static final class Server extends DefaultTlsServer {
        private final DtlsCertificate certificate;

        Server(DtlsCertificate certificate) {
            super(CRYPTO);
            this.certificate = certificate;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.only();
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            return new int[]{org.bouncycastle.tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};
        }

        @Override
        protected TlsCredentialedSigner getECDSASignerCredentials() throws IOException {
            var chain = new Certificate(new TlsCertificate[]{CRYPTO.createCertificate(certificate.encoded())});
            return new JcaDefaultTlsCredentialedSigner(new TlsCryptoParameters(context), CRYPTO,
                    certificate.privateKey(), chain,
                    SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa));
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
            var extensions = super.getServerExtensions();
            var result = extensions == null ? new Hashtable() : extensions;
            TlsSRTPUtils.addUseSRTPExtension(result,
                    new UseSRTPData(new int[]{SRTPProtectionProfile.SRTP_AES128_CM_HMAC_SHA1_80}, TlsUtils.EMPTY_BYTES));
            // an extension type no client of this library ever offers
            result.put(0x1234, new byte[0]);
            return result;
        }
    }

    private static DatagramTransport bouncyCastleSide(MemoryLink.Endpoint endpoint) {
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
}
