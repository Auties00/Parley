package com.github.auties00.parley.dtls;

import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.CipherSuite;
import org.bouncycastle.tls.ClientCertificateType;
import org.bouncycastle.tls.DTLSClientProtocol;
import org.bouncycastle.tls.DTLSServerProtocol;
import org.bouncycastle.tls.DTLSTransport;
import org.bouncycastle.tls.DatagramTransport;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.DefaultTlsServer;
import org.bouncycastle.tls.ExporterLabel;
import org.bouncycastle.tls.HashAlgorithm;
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
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.Hashtable;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Re-verifies the DTLS-SRTP surface of [DtlsTransport] against BouncyCastle's DTLS 1.2: the `EXTRACTOR-dtls_srtp`
/// keys of every SRTP profile in both roles, the refusal of an SRTP MKI in both directions, `close_notify` both ways,
/// a certificate that does not match the signalled fingerprint as a server, and peers whose certificates have
/// different key types.
@DisplayName("DTLS-SRTP against BouncyCastle")
class BouncyCastleSrtpInteropTest {
    private static final JcaTlsCrypto CRYPTO = new JcaTlsCryptoProvider()
            .setProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider()).create(new SecureRandom());
    private static final DtlsCertificate ECDSA = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate ECDSA_PEER = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate RSA = DtlsCertificate.generateRsa();
    private static final DtlsCertificate RSA_PEER = DtlsCertificate.generateRsa();
    private static final DtlsCertificate STRANGER = DtlsCertificate.generateEcdsa();
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final int[] ECDSA_SUITE = {CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};
    private static final int[] RSA_SUITE = {CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256};

    /// The longest exporter output a profile needs: two AES-256 keys and two 12-byte salts.
    private static final int EXPORT_LENGTH = 2 * (32 + 14);

    /// The settings of a BouncyCastle peer.
    ///
    /// @param certificate      the certificate it authenticates with
    /// @param peerFingerprint  the fingerprint it expects of this library's certificate
    /// @param suites           the cipher suites it supports
    /// @param profiles         the SRTP profile ids it supports, in preference order
    /// @param mki              the `srtp_mki` it sends
    record Peer(DtlsCertificate certificate, DtlsFingerprint peerFingerprint, int[] suites, int[] profiles, byte[] mki) {
        static Peer of(DtlsCertificate certificate, DtlsCertificate peer, int[] suites, SrtpProfile profile) {
            return new Peer(certificate, peer.fingerprints().getFirst(), suites, new int[]{profile.id()}, new byte[0]);
        }
    }

    /// What a BouncyCastle peer observed.
    static final class Observed {
        volatile byte[] exported;
        volatile UseSRTPData peerUseSrtp;
        final List<Short> alertsReceived = new CopyOnWriteArrayList<>();
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(SrtpProfile.class)
    @DisplayName("as a client, exports the keys of every SRTP profile the BouncyCastle server picks")
    void clientProfiles(SrtpProfile profile) throws Exception {
        var link = new MemoryLink();
        var observed = new Observed();
        var server = startServer(Peer.of(ECDSA, ECDSA_PEER, ECDSA_SUITE, profile), observed, link, false);
        var client = DtlsTransport.over(link.left, DtlsConfig.of(ECDSA_PEER).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
        var keys = client.handshake(DtlsRole.CLIENT, ECDSA.fingerprints(), TIMEOUT);
        await(server);
        assertEquals(profile, keys.profile());
        assertKeys(observed.exported, profile, keys, true);
        client.close();
        link.close();
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(SrtpProfile.class)
    @DisplayName("as a server, exports the keys of every SRTP profile a BouncyCastle client offers alone")
    void serverProfiles(SrtpProfile profile) throws Exception {
        var link = new MemoryLink();
        var observed = new Observed();
        var client = startClient(Peer.of(ECDSA_PEER, ECDSA, ECDSA_SUITE, profile), observed, link);
        var server = DtlsTransport.over(link.left, DtlsConfig.of(ECDSA));
        var keys = server.handshake(DtlsRole.SERVER, ECDSA_PEER.fingerprints(), TIMEOUT);
        await(client);
        assertEquals(profile, keys.profile());
        assertKeys(observed.exported, profile, keys, false);
        assertEquals(1, observed.peerUseSrtp.getProtectionProfiles().length);
        assertEquals(profile.id(), observed.peerUseSrtp.getProtectionProfiles()[0]);
        server.close();
        link.close();
    }

    @Nested
    @DisplayName("SRTP master key identifiers")
    class Mki {
        @Test
        @DisplayName("as a server, accepts a client that offers an MKI and answers with an empty one, declining it")
        void declinesClientMki() throws Exception {
            var link = new MemoryLink();
            var observed = new Observed();
            var peer = new Peer(ECDSA_PEER, ECDSA.fingerprints().getFirst(), ECDSA_SUITE,
                    new int[]{SrtpProfile.AES128_CM_HMAC_SHA1_80.id()}, new byte[]{1, 2, 3, 4});
            var client = startClient(peer, observed, link);
            var server = DtlsTransport.over(link.left, DtlsConfig.of(ECDSA));
            var keys = server.handshake(DtlsRole.SERVER, ECDSA_PEER.fingerprints(), TIMEOUT);
            await(client);
            assertEquals(SrtpProfile.AES128_CM_HMAC_SHA1_80, keys.profile());
            assertEquals(0, observed.peerUseSrtp.getMki().length);
            server.close();
            link.close();
        }

        @Test
        @DisplayName("as a client, refuses a server that answers with an MKI it did not offer")
        void refusesServerMki() throws Exception {
            var link = new MemoryLink();
            var observed = new Observed();
            var peer = new Peer(ECDSA, ECDSA_PEER.fingerprints().getFirst(), ECDSA_SUITE,
                    new int[]{SrtpProfile.AES128_CM_HMAC_SHA1_80.id()}, new byte[]{9});
            var server = startServer(peer, observed, link, false);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(ECDSA_PEER).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            // the refused ServerHello is unauthenticated, so the client drops it and reports it once it gives up
            var exception = assertThrows(DtlsException.class,
                    () -> client.handshake(DtlsRole.CLIENT, ECDSA.fingerprints(), Duration.ofSeconds(2)));
            assertEquals(DtlsAlert.ILLEGAL_PARAMETER, exception.alert().orElseThrow());
            assertTrue(awaitFailure(server) instanceof Throwable);
            client.close();
            link.close();
        }
    }

    @Nested
    @DisplayName("close_notify")
    class CloseNotify {
        @Test
        @DisplayName("sends close_notify to BouncyCastle on close")
        void sends() throws Exception {
            var link = new MemoryLink();
            var observed = new Observed();
            var server = startServer(Peer.of(ECDSA, ECDSA_PEER, ECDSA_SUITE, SrtpProfile.AES128_CM_HMAC_SHA1_80),
                    observed, link, true);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(ECDSA_PEER));
            client.handshake(DtlsRole.CLIENT, ECDSA.fingerprints(), TIMEOUT);
            await(server);
            client.close();
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!observed.alertsReceived.contains(AlertDescription.close_notify) && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(observed.alertsReceived.contains(AlertDescription.close_notify), observed.alertsReceived::toString);
            assertEquals(DtlsState.CLOSED, client.state());
            link.close();
        }

        @Test
        @DisplayName("moves to CLOSED when BouncyCastle sends close_notify")
        void receives() throws Exception {
            var link = new MemoryLink();
            var observed = new Observed();
            var server = startServer(Peer.of(ECDSA, ECDSA_PEER, ECDSA_SUITE, SrtpProfile.AES128_CM_HMAC_SHA1_80),
                    observed, link, false);
            var client = DtlsTransport.over(link.left, DtlsConfig.of(ECDSA_PEER));
            client.handshake(DtlsRole.CLIENT, ECDSA.fingerprints(), TIMEOUT);
            await(server).close();
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (client.state() != DtlsState.CLOSED && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(DtlsState.CLOSED, client.state());
            assertThrows(java.nio.channels.ClosedChannelException.class,
                    () -> client.applicationData().send(ByteBuffer.wrap(new byte[]{1})));
            client.close();
            link.close();
        }
    }

    @Test
    @DisplayName("as a server, fails with bad_certificate when the BouncyCastle client's certificate matches no fingerprint")
    void serverFingerprintMismatch() throws Exception {
        var link = new MemoryLink();
        var observed = new Observed();
        var client = startClient(Peer.of(STRANGER, ECDSA, ECDSA_SUITE, SrtpProfile.AES128_CM_HMAC_SHA1_80), observed, link);
        var server = DtlsTransport.over(link.left, DtlsConfig.of(ECDSA));
        var exception = assertThrows(DtlsException.class,
                () -> server.handshake(DtlsRole.SERVER, ECDSA_PEER.fingerprints(), TIMEOUT));
        assertEquals(DtlsAlert.BAD_CERTIFICATE, exception.alert().orElseThrow());
        assertNotNull(awaitFailure(client));
        server.close();
        link.close();
    }

    static Stream<Object[]> mixedKeyTypes() {
        return Stream.of(
                new Object[]{"ECDSA client, RSA server", ECDSA_PEER, RSA, RSA_SUITE},
                new Object[]{"RSA client, ECDSA server", RSA_PEER, ECDSA, ECDSA_SUITE});
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("mixedKeyTypes")
    @DisplayName("completes with peers whose certificates have different key types, in both roles")
    void mixedKeyTypes(String name, DtlsCertificate clientCertificate, DtlsCertificate serverCertificate, int[] suites)
            throws Exception {
        // this library as the client against a BouncyCastle server
        var link = new MemoryLink();
        var observed = new Observed();
        var server = startServer(Peer.of(serverCertificate, clientCertificate, suites, SrtpProfile.AES128_CM_HMAC_SHA1_80),
                observed, link, false);
        var client = DtlsTransport.over(link.left, DtlsConfig.of(clientCertificate));
        var keys = client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), TIMEOUT);
        await(server);
        assertKeys(observed.exported, keys.profile(), keys, true);
        assertEquals(serverCertificate.certificate(), client.remoteCertificate().orElseThrow());
        client.close();
        link.close();

        // this library as the server against a BouncyCastle client
        var link2 = new MemoryLink();
        var observed2 = new Observed();
        var bcClient = startClient(Peer.of(clientCertificate, serverCertificate, suites, SrtpProfile.AES128_CM_HMAC_SHA1_80),
                observed2, link2);
        var ownServer = DtlsTransport.over(link2.left, DtlsConfig.of(serverCertificate));
        var serverKeys = ownServer.handshake(DtlsRole.SERVER, clientCertificate.fingerprints(), TIMEOUT);
        await(bcClient);
        assertKeys(observed2.exported, serverKeys.profile(), serverKeys, false);
        assertEquals(clientCertificate.certificate(), ownServer.remoteCertificate().orElseThrow());
        ownServer.close();
        link2.close();
    }

    /// Checks this library's keys against BouncyCastle's `EXTRACTOR-dtls_srtp` output, split as RFC 5764 section 4.2
    /// lays it out: `client_key || server_key || client_salt || server_salt`.
    private static void assertKeys(byte[] exported, SrtpProfile profile, DtlsSrtpKeys keys, boolean asClient) {
        assertNotNull(exported, "BouncyCastle exported no keys");
        var keyLength = profile.keyLength();
        var saltLength = profile.saltLength();
        var clientKey = Arrays.copyOfRange(exported, 0, keyLength);
        var serverKey = Arrays.copyOfRange(exported, keyLength, 2 * keyLength);
        var clientSalt = Arrays.copyOfRange(exported, 2 * keyLength, 2 * keyLength + saltLength);
        var serverSalt = Arrays.copyOfRange(exported, 2 * keyLength + saltLength, 2 * (keyLength + saltLength));
        assertArrayEquals(asClient ? clientKey : serverKey, keys.localKey());
        assertArrayEquals(asClient ? serverKey : clientKey, keys.remoteKey());
        assertArrayEquals(asClient ? clientSalt : serverSalt, keys.localSalt());
        assertArrayEquals(asClient ? serverSalt : clientSalt, keys.remoteSalt());
        assertEquals(profile.suite().masterKeyLength(), keyLength);
        assertEquals(profile.suite().masterSaltLength(), saltLength);
    }

    private static AtomicReference<Object> startServer(Peer peer, Observed observed, MemoryLink link, boolean pump) {
        var result = new AtomicReference<>();
        Thread.ofVirtual().start(() -> {
            try {
                var transport = new DTLSServerProtocol().accept(new Server(peer, observed), side(link.right));
                result.set(transport);
                var buffer = new byte[2048];
                var until = System.nanoTime() + TIMEOUT.toNanos();
                while (pump && System.nanoTime() < until) {
                    if (transport.receive(buffer, 0, buffer.length, 100) < -1) {
                        return;
                    }
                }
            } catch (Throwable throwable) {
                result.set(throwable);
            }
        });
        return result;
    }

    private static AtomicReference<Object> startClient(Peer peer, Observed observed, MemoryLink link) {
        var result = new AtomicReference<>();
        Thread.ofVirtual().start(() -> {
            try {
                result.set(new DTLSClientProtocol().connect(new Client(peer, observed), side(link.right)));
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
        return assertInstanceOf(DTLSTransport.class, value, "BouncyCastle did not finish");
    }

    private static Throwable awaitFailure(AtomicReference<Object> result) throws Exception {
        return assertInstanceOf(Throwable.class, waitFor(result), "BouncyCastle should have failed");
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

    private static TlsCredentialedSigner signer(TlsCryptoParameters parameters, DtlsCertificate certificate)
            throws IOException {
        var chain = new Certificate(new TlsCertificate[]{CRYPTO.createCertificate(certificate.encoded())});
        var algorithm = certificate.certificate().getPublicKey().getAlgorithm().equals("EC")
                ? SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa)
                : SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha256, SignatureAlgorithm.rsa);
        return new JcaDefaultTlsCredentialedSigner(parameters, CRYPTO, certificate.privateKey(), chain, algorithm);
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static Hashtable withSrtp(Hashtable extensions, int[] profiles, byte[] mki) throws IOException {
        var result = extensions == null ? new Hashtable() : extensions;
        TlsSRTPUtils.addUseSRTPExtension(result, new UseSRTPData(profiles, mki));
        return result;
    }

    private static final class Server extends DefaultTlsServer {
        private final Peer peer;
        private final Observed observed;

        Server(Peer peer, Observed observed) {
            super(CRYPTO);
            this.peer = peer;
            this.observed = observed;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.only();
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            return peer.suites();
        }

        @Override
        protected TlsCredentialedSigner getECDSASignerCredentials() throws IOException {
            return signer(new TlsCryptoParameters(context), peer.certificate());
        }

        @Override
        protected TlsCredentialedSigner getRSASignerCredentials() throws IOException {
            return signer(new TlsCryptoParameters(context), peer.certificate());
        }

        @Override
        public CertificateRequest getCertificateRequest() {
            return new CertificateRequest(new short[]{ClientCertificateType.ecdsa_sign, ClientCertificateType.rsa_sign},
                    TlsUtils.getDefaultSupportedSignatureAlgorithms(context), null);
        }

        @Override
        public void notifyClientCertificate(Certificate clientCertificate) throws IOException {
            if (clientCertificate.isEmpty() || !peer.peerFingerprint().matches(clientCertificate.getCertificateAt(0).getEncoded())) {
                throw new TlsFatalAlert(AlertDescription.bad_certificate);
            }
        }

        @Override
        @SuppressWarnings({"rawtypes"})
        public void processClientExtensions(Hashtable clientExtensions) throws IOException {
            super.processClientExtensions(clientExtensions);
            observed.peerUseSrtp = TlsSRTPUtils.getUseSRTPExtension(clientExtensions);
        }

        @Override
        @SuppressWarnings({"rawtypes"})
        public Hashtable getServerExtensions() throws IOException {
            return withSrtp(super.getServerExtensions(), new int[]{peer.profiles()[0]}, peer.mki());
        }

        @Override
        public void notifyAlertReceived(short alertLevel, short alertDescription) {
            observed.alertsReceived.add(alertDescription);
        }

        @Override
        public void notifyHandshakeComplete() throws IOException {
            super.notifyHandshakeComplete();
            observed.exported = context.exportKeyingMaterial(ExporterLabel.dtls_srtp, null, EXPORT_LENGTH);
        }
    }

    private static final class Client extends DefaultTlsClient {
        private final Peer peer;
        private final Observed observed;

        Client(Peer peer, Observed observed) {
            super(CRYPTO);
            this.peer = peer;
            this.observed = observed;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.DTLSv12.only();
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            return peer.suites();
        }

        @Override
        @SuppressWarnings({"rawtypes"})
        public Hashtable getClientExtensions() throws IOException {
            return withSrtp(super.getClientExtensions(), peer.profiles(), peer.mki());
        }

        @Override
        @SuppressWarnings({"rawtypes"})
        public void processServerExtensions(Hashtable serverExtensions) throws IOException {
            super.processServerExtensions(serverExtensions);
            observed.peerUseSrtp = TlsSRTPUtils.getUseSRTPExtension(serverExtensions);
        }

        @Override
        public void notifyAlertReceived(short alertLevel, short alertDescription) {
            observed.alertsReceived.add(alertDescription);
        }

        @Override
        public TlsAuthentication getAuthentication() {
            return new TlsAuthentication() {
                @Override
                public void notifyServerCertificate(TlsServerCertificate serverCertificate) throws IOException {
                    var chain = serverCertificate.getCertificate();
                    if (chain.isEmpty() || !peer.peerFingerprint().matches(chain.getCertificateAt(0).getEncoded())) {
                        throw new TlsFatalAlert(AlertDescription.bad_certificate);
                    }
                }

                @Override
                public TlsCredentials getClientCredentials(CertificateRequest certificateRequest) throws IOException {
                    return signer(new TlsCryptoParameters(context), peer.certificate());
                }
            };
        }

        @Override
        public void notifyHandshakeComplete() throws IOException {
            super.notifyHandshakeComplete();
            observed.exported = context.exportKeyingMaterial(ExporterLabel.dtls_srtp, null, EXPORT_LENGTH);
        }
    }
}
