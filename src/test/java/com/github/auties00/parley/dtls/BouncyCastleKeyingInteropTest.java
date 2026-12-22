package com.github.auties00.parley.dtls;

import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.ClientCertificateType;
import org.bouncycastle.tls.DTLSClientProtocol;
import org.bouncycastle.tls.DTLSServerProtocol;
import org.bouncycastle.tls.DTLSTransport;
import org.bouncycastle.tls.DatagramTransport;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.DefaultTlsServer;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SRTPProtectionProfile;
import org.bouncycastle.tls.SignatureAlgorithm;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsCredentialedSigner;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsSRTPUtils;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.UseSRTPData;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs the exporter, the cipher suite policy and the hello extensions of the application's own against
/// BouncyCastle's independent DTLS 1.2 implementation, in both roles.
///
/// BouncyCastle 1.80 implements no DTLS 1.3; the DTLS 1.3 exporter is checked against BouncyCastle's TLS 1.3
/// `HKDF-Expand-Label` in [DtlsExporterTest].
@DisplayName("DtlsTransport keying, policy and extensions against BouncyCastle")
class BouncyCastleKeyingInteropTest {
    private static final JcaTlsCrypto CRYPTO = new JcaTlsCryptoProvider()
            .setProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider()).create(new SecureRandom());
    private static final DtlsCertificate BC_CERTIFICATE = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate PARLEY = DtlsCertificate.generateEcdsa();
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final String LABEL = "EXPERIMENTAL-parley-interop";
    private static final int CUSTOM_TYPE = 0xFE01;
    private static final byte[] OFFER = "offer-from-client".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ANSWER = "answer-from-server".getBytes(StandardCharsets.US_ASCII);

    /// The exports both sides compute, in this order: context and length.
    private static final List<Export> EXPORTS = List.of(new Export(null, 32), new Export(new byte[0], 32),
            new Export("context value".getBytes(StandardCharsets.US_ASCII), 32), new Export(null, 1),
            new Export(new byte[300], 1000));

    private record Export(byte[] context, int length) {
    }

    /// The settings of a BouncyCastle peer.
    private static final class Peer {
        int suite = org.bouncycastle.tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        boolean extendedMasterSecret = true;
        int handshakeTimeoutMillis = (int) TIMEOUT.toMillis();
        /// The custom extension data a client offers or a server answers with, or `null` for none.
        byte[] customData;
        final List<byte[]> exported = new ArrayList<>();
        /// The custom extension data the peer received, or `null`.
        volatile byte[] customReceived;
        volatile boolean customSeen;
    }

    @Nested
    @DisplayName("the RFC 5705 exporter")
    class Exporter {
        @ParameterizedTest(name = "suite {0}")
        @EnumSource(value = DtlsCipherSuite.class, names = {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"})
        @DisplayName("matches a BouncyCastle server for each context and length, the SHA-384 PRF included")
        void asClient(DtlsCipherSuite suite) throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            peer.suite = suite.id();
            var result = startServer(peer, link);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY).withExporterLabels(Set.of(LABEL)));
            client.handshake(DtlsRole.CLIENT, BC_CERTIFICATE.fingerprints(), TIMEOUT);
            await(result);
            assertEquals(DtlsVersion.DTLS_1_2, client.negotiatedVersion().orElseThrow());
            assertExports(client, peer);
            client.close();
            link.close();
        }

        @Test
        @DisplayName("matches a BouncyCastle client for each context and length")
        void asServer() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            var result = startClient(peer, link);
            var server = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY).withExporterLabels(Set.of(LABEL)));
            server.handshake(DtlsRole.SERVER, BC_CERTIFICATE.fingerprints(), TIMEOUT);
            await(result);
            assertExports(server, peer);
            server.close();
            link.close();
        }

        @Test
        @DisplayName("refuses to export when the peer did not negotiate the extended master secret, SRTP still keyed")
        void withoutExtendedMasterSecret() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            peer.extendedMasterSecret = false;
            var result = startServer(peer, link);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY).withExporterLabels(Set.of(LABEL)));
            var keys = client.handshake(DtlsRole.CLIENT, BC_CERTIFICATE.fingerprints(), TIMEOUT);
            await(result);
            assertNotNull(keys);
            assertThrows(IllegalStateException.class, () -> client.exportKeyingMaterial(LABEL, null, 32));
            client.close();
            link.close();
        }

        private static void assertExports(DtlsTransport transport, Peer peer) {
            assertEquals(EXPORTS.size(), peer.exported.size());
            for (var index = 0; index < EXPORTS.size(); index++) {
                var export = EXPORTS.get(index);
                assertArrayEquals(peer.exported.get(index),
                        transport.exportKeyingMaterial(LABEL, export.context(), export.length()), "export " + index);
            }
        }
    }

    @Nested
    @DisplayName("the cipher suite policy")
    class Policy {
        @Test
        @DisplayName("as a client, fails within its timeout when no restricted suite overlaps, which the server confirms")
        void clientNoOverlap() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            var result = startServer(peer, link);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY)
                    .withCipherSuites(List.of(DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384))
                    .withInitialRetransmit(Duration.ofMillis(100)));
            // BouncyCastle drops a hello it cannot serve without an answer, so only the timeout ends this side
            assertThrows(DtlsException.class,
                    () -> client.handshake(DtlsRole.CLIENT, BC_CERTIFICATE.fingerprints(), Duration.ofSeconds(2)));
            assertEquals(DtlsState.FAILED, client.state());
            var bc = assertInstanceOf(TlsFatalAlert.class, awaitFailure(result));
            assertEquals(AlertDescription.handshake_failure, bc.getAlertDescription());
            link.close();
        }

        @Test
        @DisplayName("as a client, negotiates the one restricted suite the server shares")
        void clientOverlap() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            peer.suite = DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256.id();
            var result = startServer(peer, link);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY)
                    .withCipherSuites(List.of(DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                            DtlsCipherSuite.TLS_AES_128_GCM_SHA256)));
            client.handshake(DtlsRole.CLIENT, BC_CERTIFICATE.fingerprints(), TIMEOUT);
            await(result);
            assertEquals("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
                    client.statistics().cipherSuite().orElseThrow());
            client.close();
            link.close();
        }

        @Test
        @DisplayName("as a server, refuses a client that offers none of the restricted suites")
        void serverNoOverlap() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            peer.handshakeTimeoutMillis = 4000;
            var result = startClient(peer, link);
            var server = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY)
                    .withCipherSuites(List.of(DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)));
            var failure = assertThrows(DtlsException.class,
                    () -> server.handshake(DtlsRole.SERVER, BC_CERTIFICATE.fingerprints(), Duration.ofSeconds(2)));
            assertEquals(DtlsAlert.HANDSHAKE_FAILURE, failure.alert().orElseThrow());
            assertEquals(DtlsState.FAILED, server.state());
            var alerts = link.left.sent.stream().filter(datagram -> datagram[0] == 21).count();
            var bc = awaitFailure(result);
            assertEquals(1, alerts, () -> "alerts sent; BouncyCastle " + bc);
            link.close();
        }
    }

    @Nested
    @DisplayName("a hello extension of the application's own")
    class Extension {
        @Test
        @DisplayName("is offered to a BouncyCastle server, which ignores it, and its absent answer is reported")
        void ignoredByServer() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            var result = startServer(peer, link);
            var recorder = new Recorder(OFFER, null);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY).withExtensions(List.of(recorder)));
            client.handshake(DtlsRole.CLIENT, BC_CERTIFICATE.fingerprints(), TIMEOUT);
            await(result);
            assertTrue(peer.customSeen, "BouncyCastle received the offer");
            assertArrayEquals(OFFER, peer.customReceived);
            assertTrue(recorder.decoded);
            assertNull(recorder.answered);
            assertEquals(DtlsVersion.DTLS_1_2, recorder.decodedVersion);
            client.close();
            link.close();
        }

        @Test
        @DisplayName("round-trips with a BouncyCastle server that answers it")
        void answeredByServer() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            peer.customData = ANSWER;
            var result = startServer(peer, link);
            var recorder = new Recorder(OFFER, null);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY).withExtensions(List.of(recorder)));
            client.handshake(DtlsRole.CLIENT, BC_CERTIFICATE.fingerprints(), TIMEOUT);
            await(result);
            assertArrayEquals(ANSWER, recorder.answered);
            client.close();
            link.close();
        }

        @Test
        @DisplayName("round-trips with a BouncyCastle client that offers it")
        void offeredByClient() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            peer.customData = OFFER;
            var result = startClient(peer, link);
            var recorder = new Recorder(null, ANSWER);
            var server = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY).withExtensions(List.of(recorder)));
            server.handshake(DtlsRole.SERVER, BC_CERTIFICATE.fingerprints(), TIMEOUT);
            await(result);
            assertArrayEquals(OFFER, recorder.offered);
            assertEquals(DtlsVersion.DTLS_1_2, recorder.negotiatedVersion);
            assertArrayEquals(ANSWER, peer.customReceived);
            server.close();
            link.close();
        }

        @Test
        @DisplayName("is not answered to a BouncyCastle client that did not offer it")
        void notOffered() throws Exception {
            var link = new MemoryLink();
            var peer = new Peer();
            var result = startClient(peer, link);
            var recorder = new Recorder(null, null);
            var server = DtlsTransport.over(link.left, DtlsConfig.of(PARLEY).withExtensions(List.of(recorder)));
            server.handshake(DtlsRole.SERVER, BC_CERTIFICATE.fingerprints(), TIMEOUT);
            await(result);
            assertTrue(recorder.negotiated);
            assertNull(recorder.offered);
            assertNull(peer.customReceived);
            server.close();
            link.close();
        }
    }

    /// An extension of type [#CUSTOM_TYPE] that records what it saw.
    static final class Recorder implements DtlsExtension {
        private final byte[] offer;
        private final byte[] answer;
        volatile byte[] offered;
        volatile boolean negotiated;
        volatile DtlsVersion negotiatedVersion;
        volatile byte[] answered;
        volatile boolean decoded;
        volatile DtlsVersion decodedVersion;

        Recorder(byte[] offer, byte[] answer) {
            this.offer = offer;
            this.answer = answer;
        }

        @Override
        public int type() {
            return CUSTOM_TYPE;
        }

        @Override
        public byte[] encodeClientHello(Set<DtlsVersion> versions) {
            return offer;
        }

        @Override
        public byte[] negotiate(DtlsVersion version, byte[] offered) {
            this.offered = offered;
            this.negotiatedVersion = version;
            this.negotiated = true;
            return offered == null ? null : answer;
        }

        @Override
        public void decodeServerResponse(DtlsVersion version, byte[] answered) {
            this.answered = answered;
            this.decodedVersion = version;
            this.decoded = true;
        }
    }

    private static AtomicReference<Object> startServer(Peer peer, MemoryLink link) {
        var result = new AtomicReference<>();
        Thread.ofVirtual().start(() -> {
            try {
                result.set(new DTLSServerProtocol().accept(new Server(peer), side(link.right)));
            } catch (Throwable throwable) {
                result.set(throwable);
            }
        });
        return result;
    }

    private static AtomicReference<Object> startClient(Peer peer, MemoryLink link) {
        var result = new AtomicReference<>();
        Thread.ofVirtual().start(() -> {
            try {
                result.set(new DTLSClientProtocol().connect(new Client(peer), side(link.right)));
            } catch (Throwable throwable) {
                result.set(throwable);
            }
        });
        return result;
    }

    private static DTLSTransport await(AtomicReference<Object> result) throws Exception {
        var value = waitFor(result);
        if (value instanceof Throwable throwable) {
            throw new AssertionError("BouncyCastle failed", throwable);
        }
        assertNotNull(value, "BouncyCastle did not finish");
        return (DTLSTransport) value;
    }

    private static Throwable awaitFailure(AtomicReference<Object> result) throws Exception {
        var value = waitFor(result);
        return assertInstanceOf(Throwable.class, value, "BouncyCastle completed");
    }

    private static Object waitFor(AtomicReference<Object> result) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (result.get() == null && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        return result.get();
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

    private static TlsCredentialedSigner signer(TlsCryptoParameters parameters) throws IOException {
        var chain = new Certificate(new TlsCertificate[]{CRYPTO.createCertificate(BC_CERTIFICATE.encoded())});
        var algorithm = SignatureAndHashAlgorithm.getInstance(org.bouncycastle.tls.HashAlgorithm.sha256,
                SignatureAlgorithm.ecdsa);
        return new JcaDefaultTlsCredentialedSigner(parameters, CRYPTO, BC_CERTIFICATE.privateKey(), chain, algorithm);
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static Hashtable withSrtp(Hashtable extensions) throws IOException {
        var result = extensions == null ? new Hashtable() : extensions;
        TlsSRTPUtils.addUseSRTPExtension(result,
                new UseSRTPData(new int[]{SRTPProtectionProfile.SRTP_AES128_CM_HMAC_SHA1_80}, TlsUtils.EMPTY_BYTES));
        return result;
    }

    private static void export(org.bouncycastle.tls.TlsContext context, Peer peer) {
        if (!context.getSecurityParametersConnection().isExtendedMasterSecret()) {
            return;
        }
        for (var export : EXPORTS) {
            peer.exported.add(context.exportKeyingMaterial(LABEL, export.context(), export.length()));
        }
    }

    private static final class Server extends DefaultTlsServer {
        private final Peer peer;

        Server(Peer peer) {
            super(CRYPTO);
            this.peer = peer;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.only();
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            return new int[]{peer.suite};
        }

        @Override
        public int getHandshakeTimeoutMillis() {
            return peer.handshakeTimeoutMillis;
        }

        @Override
        public boolean shouldUseExtendedMasterSecret() {
            return peer.extendedMasterSecret;
        }

        @Override
        protected TlsCredentialedSigner getECDSASignerCredentials() throws IOException {
            return signer(new TlsCryptoParameters(context));
        }

        @Override
        public CertificateRequest getCertificateRequest() {
            return new CertificateRequest(new short[]{ClientCertificateType.ecdsa_sign},
                    TlsUtils.getDefaultSupportedSignatureAlgorithms(context), null);
        }

        @Override
        public void notifyClientCertificate(Certificate clientCertificate) throws IOException {
            if (clientCertificate.isEmpty()
                    || !PARLEY.fingerprints().getFirst().matches(clientCertificate.getCertificateAt(0).getEncoded())) {
                throw new TlsFatalAlert(AlertDescription.bad_certificate);
            }
        }

        @Override
        @SuppressWarnings("rawtypes")
        public void processClientExtensions(Hashtable clientExtensions) throws IOException {
            super.processClientExtensions(clientExtensions);
            var data = (byte[]) clientExtensions.get(CUSTOM_TYPE);
            peer.customSeen = data != null;
            peer.customReceived = data;
        }

        @Override
        @SuppressWarnings({"rawtypes", "unchecked"})
        public Hashtable getServerExtensions() throws IOException {
            var extensions = withSrtp(super.getServerExtensions());
            if (peer.customData != null && peer.customSeen) {
                extensions.put(CUSTOM_TYPE, peer.customData);
            }
            return extensions;
        }

        @Override
        public void notifyHandshakeComplete() throws IOException {
            super.notifyHandshakeComplete();
            export(context, peer);
        }
    }

    private static final class Client extends DefaultTlsClient {
        private final Peer peer;

        Client(Peer peer) {
            super(CRYPTO);
            this.peer = peer;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.only();
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            return new int[]{peer.suite};
        }

        @Override
        public int getHandshakeTimeoutMillis() {
            return peer.handshakeTimeoutMillis;
        }

        @Override
        @SuppressWarnings({"rawtypes", "unchecked"})
        public Hashtable getClientExtensions() throws IOException {
            var extensions = withSrtp(super.getClientExtensions());
            if (peer.customData != null) {
                extensions.put(CUSTOM_TYPE, peer.customData);
            }
            return extensions;
        }

        @Override
        @SuppressWarnings("rawtypes")
        public void processServerExtensions(Hashtable serverExtensions) throws IOException {
            super.processServerExtensions(serverExtensions);
            peer.customReceived = serverExtensions == null ? null : (byte[]) serverExtensions.get(CUSTOM_TYPE);
        }

        @Override
        public TlsAuthentication getAuthentication() {
            return new TlsAuthentication() {
                @Override
                public void notifyServerCertificate(TlsServerCertificate serverCertificate) throws IOException {
                    var chain = serverCertificate.getCertificate();
                    if (chain.isEmpty()
                            || !PARLEY.fingerprints().getFirst().matches(chain.getCertificateAt(0).getEncoded())) {
                        throw new TlsFatalAlert(AlertDescription.bad_certificate);
                    }
                }

                @Override
                public TlsCredentials getClientCredentials(CertificateRequest certificateRequest) throws IOException {
                    return signer(new TlsCryptoParameters(context));
                }
            };
        }

        @Override
        public void notifyHandshakeComplete() throws IOException {
            super.notifyHandshakeComplete();
            export(context, peer);
        }
    }
}
