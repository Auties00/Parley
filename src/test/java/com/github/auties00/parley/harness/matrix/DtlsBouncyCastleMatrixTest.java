package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.dtls.DtlsCipherSuite;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsNamedGroup;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsSignatureScheme;
import com.github.auties00.parley.dtls.DtlsSrtpKeys;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.transport.SrtpTransport;
import org.bouncycastle.jcajce.util.ProviderJcaJceHelper;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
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
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsContext;
import org.bouncycastle.tls.TlsCredentialedSigner;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsSRTPUtils;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.UseSRTPData;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.TlsECConfig;
import org.bouncycastle.tls.crypto.TlsECDomain;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.Vector;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// DTLS 1.2 and DTLS-SRTP against BouncyCastle 1.80, a DTLS implementation written independently of Parley, run in
/// process over [MatrixLink] in both roles.
///
/// The matrix crosses:
/// - every cipher suite with every ECDHE group and every SRTP protection profile both implement;
/// - every key type of the server certificate with every key type of the client certificate;
/// - every signature scheme, with Parley allowed to sign and accept only that one;
/// - the cookie exchange on and off, without loss and over a path that loses handshake datagrams.
///
/// In each case the handshake must complete on both sides with the suite, the group and the profile under test (as
/// BouncyCastle saw them: the suite it negotiated, the ECDHE domain its crypto created, the profile of `use_srtp`),
/// the SRTP keys Parley returns must be BouncyCastle's `EXTRACTOR-dtls_srtp` export cut by RFC 5764 section 4.2, five
/// RFC 5705 exports under a private label must agree, application data must pass both ways, and SRTP and SRTCP must
/// pass both ways over the DTLS transport's media path byte for byte as [ReferenceSrtp] protects them with
/// BouncyCastle's keys. BouncyCastle 1.80 implements no DTLS 1.3. The run is accounted by [CaseLedger]
/// (`target/harness/dtls-matrix-bouncycastle.tsv`).
@Tag("harness")
@DisplayName("DTLS 1.2 and DTLS-SRTP against BouncyCastle")
class DtlsBouncyCastleMatrixTest {
    private static final CaseLedger LEDGER = new CaseLedger("dtls-matrix-bouncycastle");
    private static final Duration TIMEOUT = Duration.ofSeconds(30);
    private static final BouncyCastleProvider PROVIDER = new BouncyCastleProvider();

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// One case.
    ///
    /// @param id          the case identifier
    /// @param parleyRole  Parley's role
    /// @param suite       the only suite either side offers
    /// @param group       the ECDHE group both sides prefer
    /// @param profile     the SRTP profile BouncyCastle offers alone (as a client) or picks (as a server)
    /// @param serverKey   the server certificate's key type
    /// @param clientKey   the client certificate's key type
    /// @param scheme      the only signature scheme Parley may use, or `null` for all
    /// @param cookie      whether the server demands a cookie
    /// @param loss        the handshake datagrams lost
    record Case(String id, DtlsRole parleyRole, DtlsMatrixVocabulary.Suite suite, DtlsMatrixVocabulary.Group group,
                DtlsMatrixVocabulary.Profile profile, MatrixIdentity.KeyType serverKey,
                MatrixIdentity.KeyType clientKey, DtlsMatrixVocabulary.Scheme scheme, boolean cookie,
                MatrixLink.Loss loss) {
    }

    /// {@return the planned cases}
    static List<Case> cases() {
        var cases = new ArrayList<Case>();
        var p256 = MatrixIdentity.KeyType.P256;
        var rsa = MatrixIdentity.KeyType.RSA;
        var defaultProfile = DtlsMatrixVocabulary.PROFILES.getFirst();
        var defaultGroup = DtlsMatrixVocabulary.GROUPS.getFirst();
        for (var role : DtlsRole.values()) {
            var roleName = role == DtlsRole.CLIENT ? "parley-client" : "parley-server";
            for (var suite : DtlsMatrixVocabulary.SUITES) {
                var key = suite.ecdsa() ? p256 : rsa;
                for (var group : DtlsMatrixVocabulary.GROUPS) {
                    for (var profile : DtlsMatrixVocabulary.PROFILES) {
                        cases.add(new Case("suite-group-profile/" + roleName + "/" + suite.name() + "/" + group.name()
                                + "/" + profile.name(), role, suite, group, profile, key, key, null, true,
                                MatrixLink.Loss.NONE));
                    }
                }
            }
            for (var serverKey : MatrixIdentity.KeyType.values()) {
                for (var clientKey : MatrixIdentity.KeyType.values()) {
                    var suite = DtlsMatrixVocabulary.SUITES.get(serverKey.ecdsaSuites() ? 0 : 3);
                    cases.add(new Case("key-types/" + roleName + "/server-" + serverKey.id + "/client-"
                            + clientKey.id, role, suite, defaultGroup, defaultProfile, serverKey, clientKey, null,
                            true, MatrixLink.Loss.NONE));
                }
            }
            for (var scheme : DtlsMatrixVocabulary.SCHEMES) {
                var suite = DtlsMatrixVocabulary.SUITES.get(scheme.keyType().ecdsaSuites() ? 0 : 3);
                cases.add(new Case("scheme/" + roleName + "/" + scheme.name(), role, suite, defaultGroup,
                        defaultProfile, scheme.keyType(), scheme.keyType(), scheme, true, MatrixLink.Loss.NONE));
            }
            for (var suite : List.of(DtlsMatrixVocabulary.SUITES.get(0), DtlsMatrixVocabulary.SUITES.get(5))) {
                var key = suite.ecdsa() ? p256 : rsa;
                for (var cookie : List.of(true, false)) {
                    for (var lossy : List.of(false, true)) {
                        var loss = lossy ? new MatrixLink.Loss(Set.of(0, 3), Set.of(1, 2)) : MatrixLink.Loss.NONE;
                        cases.add(new Case("cookie-loss/" + roleName + "/" + suite.name() + "/"
                                + (cookie ? "cookie" : "no-cookie") + "/" + (lossy ? "lossy" : "clean"), role, suite,
                                defaultGroup, defaultProfile, key, key, null, cookie, loss));
                    }
                }
            }
        }
        return cases;
    }

    @TestFactory
    @DisplayName("completes, agrees on suite, group, profile and keys, and carries data and SRTP both ways")
    Stream<DynamicTest> matrix() {
        var tests = new ArrayList<DynamicTest>();
        for (var c : cases()) {
            var parleyKey = c.parleyRole() == DtlsRole.CLIENT ? c.clientKey() : c.serverKey();
            if (parleyKey == MatrixIdentity.KeyType.ED25519) {
                LEDGER.reject(c.id(), "Parley documents that its own certificate is an EC or RSA key "
                        + "(DtlsCertificate#of); it accepts an Ed25519 certificate only from the peer");
                continue;
            }
            tests.add(LEDGER.test(c.id(), () -> run(c)));
        }
        return tests.stream();
    }

    /// Runs one case.
    private static void run(Case c) throws Exception {
        var parleyClient = c.parleyRole() == DtlsRole.CLIENT;
        var parleyIdentity = MatrixIdentity.of(parleyClient ? c.clientKey() : c.serverKey(), 0);
        var peerIdentity = MatrixIdentity.of(parleyClient ? c.serverKey() : c.clientKey(), 1);
        var groups = groupsOffered(c);
        var config = DtlsConfig.of(parleyIdentity.parley())
                .withVersions(Set.of(DtlsVersion.DTLS_1_2))
                .withCipherSuites(List.of(DtlsCipherSuite.valueOf(c.suite().name())))
                .withNamedGroups(groups.stream().map(group -> DtlsNamedGroup.valueOf(group.name())).toList())
                .withExporterLabels(Set.of(DtlsMatrixVocabulary.PRIVATE_LABEL))
                .withCookieExchange(c.cookie());
        if (c.scheme() != null) {
            config = config.withSignatureSchemes(List.of(DtlsSignatureScheme.valueOf(c.scheme().name())));
        }
        var crypto = new RecordingCrypto();
        var peer = new Peer(c, peerIdentity, parleyIdentity.encoded(), groups, crypto);
        try (var link = new MatrixLink(c.loss())) {
            var dtls = DtlsTransport.over(link.parley, config);
            var srtp = SrtpTransport.dtlsSrtp(dtls);
            var result = new AtomicReference<Object>();
            var parleyDone = new java.util.concurrent.atomic.AtomicBoolean();
            var peerThread = Thread.ofVirtual().name("matrix-bouncycastle").start(() -> {
                try {
                    var transport = parleyClient
                            ? server(c.cookie()).accept(peer.server(), side(link))
                            : new DTLSClientProtocol().connect(peer.client(), side(link));
                    // keeps reading until Parley's handshake returns, which is how BouncyCastle answers a final
                    // flight Parley sends again because BouncyCastle's own last flight was lost
                    var buffer = new byte[2048];
                    while (!parleyDone.get()) {
                        transport.receive(buffer, 0, buffer.length, 20);
                    }
                    result.set(transport);
                } catch (Throwable throwable) {
                    result.set(throwable);
                }
            });
            DtlsSrtpKeys keys;
            try {
                keys = dtls.handshake(c.parleyRole(), List.of(peerIdentity.fingerprint()), TIMEOUT);
            } finally {
                parleyDone.set(true);
            }
            assertTrue(peerThread.join(TIMEOUT), "BouncyCastle's handshake did not return");
            if (result.get() instanceof Throwable throwable) {
                throw new AssertionError("BouncyCastle failed", throwable);
            }
            var transport = (DTLSTransport) result.get();
            try {
                assertEquals(DtlsVersion.DTLS_1_2, dtls.negotiatedVersion().orElseThrow(), "version");
                assertEquals(c.suite().code(), peer.cipherSuite, "the suite BouncyCastle negotiated");
                assertTrue(peer.peerCertificateMatched, "BouncyCastle saw Parley's certificate");
                assertEquals(List.of(c.group().code()), List.copyOf(new LinkedHashSet<>(crypto.groups)),
                        "the ECDHE groups BouncyCastle's crypto created");
                assertEquals(c.profile().code(), peer.profile, "the profile of use_srtp");
                DtlsMatrixChecks.keys(keys, c.parleyRole(), c.profile(), peer.srtpMaterial);
                for (var index = 0; index < DtlsMatrixVocabulary.EXPORTS.size(); index++) {
                    var export = DtlsMatrixVocabulary.EXPORTS.get(index);
                    assertArrayEquals(DtlsMatrixChecks.hex(peer.exports.get(index)),
                            DtlsMatrixChecks.hex(dtls.exportKeyingMaterial(DtlsMatrixVocabulary.PRIVATE_LABEL,
                                    export.context(), export.length())),
                            "RFC 5705 export " + index + " (context " + (export.context() == null ? "absent"
                                    : export.context().length + " octets") + ", " + export.length() + " octets)");
                }
                applicationData(dtls, transport, c.id());
                DtlsMatrixChecks.media(srtp, new DtlsMatrixChecks.PeerMedia() {
                    @Override
                    public void send(byte[] datagram) {
                        link.peerSend(datagram);
                    }

                    @Override
                    public byte[] receive(int millis) throws InterruptedException {
                        return link.peerReceiveMedia(millis);
                    }
                }, c.parleyRole(), c.profile(), peer.srtpMaterial, c.id().hashCode());
            } finally {
                srtp.close();
                dtls.close();
                transport.close();
            }
        }
    }

    /// {@return the groups both sides list: the group under test first, then the curve of each ECDSA certificate,
    /// which an `ECDHE_ECDSA` handshake in DTLS 1.2 needs listed (RFC 8422 section 5.1.1)}
    private static List<DtlsMatrixVocabulary.Group> groupsOffered(Case c) {
        var groups = new LinkedHashSet<DtlsMatrixVocabulary.Group>();
        groups.add(c.group());
        for (var key : List.of(c.serverKey(), c.clientKey())) {
            var curve = switch (key) {
                case P256 -> "SECP256R1";
                case P384 -> "SECP384R1";
                case P521 -> "SECP521R1";
                default -> null;
            };
            if (curve != null) {
                DtlsMatrixVocabulary.GROUPS.stream().filter(group -> group.name().equals(curve)).forEach(groups::add);
            }
        }
        return List.copyOf(groups);
    }

    /// {@return a server protocol with the cookie exchange on or off}
    private static DTLSServerProtocol server(boolean cookie) {
        var protocol = new DTLSServerProtocol();
        protocol.setVerifyRequests(cookie);
        return protocol;
    }

    /// Exchanges one application data record each way.
    private static void applicationData(DtlsTransport dtls, DTLSTransport peer, String id) throws Exception {
        var received = new LinkedBlockingQueue<byte[]>();
        dtls.applicationData().setReceiver((packet, arrival) -> received.add(MatrixPackets.bytes(packet)));
        var toPeer = ("to-peer " + id).getBytes(StandardCharsets.UTF_8);
        dtls.applicationData().send(ByteBuffer.wrap(toPeer));
        var buffer = new byte[2048];
        var length = -1;
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (length < 0 && System.nanoTime() < deadline) {
            length = peer.receive(buffer, 0, buffer.length, 200);
        }
        assertTrue(length >= 0, "BouncyCastle received no application data");
        assertEquals(new String(toPeer, StandardCharsets.UTF_8), new String(buffer, 0, length, StandardCharsets.UTF_8));
        var toParley = ("to-parley " + id).getBytes(StandardCharsets.UTF_8);
        peer.send(toParley, 0, toParley.length);
        var got = received.poll(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
        assertNotNull(got, "Parley received no application data");
        assertEquals(new String(toParley, StandardCharsets.UTF_8), new String(got, StandardCharsets.UTF_8));
    }

    /// {@return BouncyCastle's datagram transport over the peer side of the link}
    private static DatagramTransport side(MatrixLink link) {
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
                    var datagram = link.peerReceiveDtls(waitMillis);
                    if (datagram == null) {
                        return -1;
                    }
                    var length = Math.min(len, datagram.length);
                    System.arraycopy(datagram, 0, buf, off, length);
                    return length;
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    throw new InterruptedIOException();
                }
            }

            @Override
            public void send(byte[] buf, int off, int len) {
                link.peerSend(java.util.Arrays.copyOfRange(buf, off, off + len));
            }

            @Override
            public void close() {
            }
        };
    }

    /// BouncyCastle's crypto on the BouncyCastle provider, recording the ECDHE domains it creates.
    static final class RecordingCrypto extends JcaTlsCrypto {
        /// The named groups of the ECDHE domains created, in order.
        final List<Integer> groups = new CopyOnWriteArrayList<>();

        RecordingCrypto() {
            super(new ProviderJcaJceHelper(PROVIDER), new SecureRandom(), new SecureRandom());
        }

        @Override
        public TlsECDomain createECDomain(TlsECConfig ecConfig) {
            groups.add(ecConfig.getNamedGroup());
            return super.createECDomain(ecConfig);
        }
    }

    /// The BouncyCastle side of a case and what it observed.
    static final class Peer {
        private final Case c;
        private final MatrixIdentity identity;
        private final byte[] parleyCertificate;
        private final int[] groups;
        private final RecordingCrypto crypto;
        volatile int cipherSuite = -1;
        volatile int profile = -1;
        volatile boolean peerCertificateMatched;
        volatile byte[] srtpMaterial;
        final List<byte[]> exports = new CopyOnWriteArrayList<>();

        Peer(Case c, MatrixIdentity identity, byte[] parleyCertificate, List<DtlsMatrixVocabulary.Group> groups,
             RecordingCrypto crypto) {
            this.c = c;
            this.identity = identity;
            this.parleyCertificate = parleyCertificate;
            this.groups = groups.stream().mapToInt(DtlsMatrixVocabulary.Group::code).toArray();
            this.crypto = crypto;
        }

        /// Records what the completed handshake negotiated and exports.
        void completed(TlsContext context) {
            cipherSuite = context.getSecurityParametersConnection().getCipherSuite();
            srtpMaterial = context.exportKeyingMaterial(DtlsMatrixVocabulary.SRTP_LABEL, null,
                    c.profile().materialLength());
            for (var export : DtlsMatrixVocabulary.EXPORTS) {
                exports.add(context.exportKeyingMaterial(DtlsMatrixVocabulary.PRIVATE_LABEL, export.context(),
                        export.length()));
            }
        }

        /// Fails with `bad_certificate` unless the leaf is Parley's certificate (RFC 8122 section 5).
        void checkPeerCertificate(Certificate chain) throws IOException {
            if (chain.isEmpty() || !MessageDigest.isEqual(MatrixIdentity.sha256(chain.getCertificateAt(0)
                    .getEncoded()), MatrixIdentity.sha256(parleyCertificate))) {
                throw new TlsFatalAlert(AlertDescription.bad_certificate);
            }
            peerCertificateMatched = true;
        }

        /// {@return the signer of this side's certificate, with the scheme under test or the key's default}
        TlsCredentialedSigner signer(TlsContext context) throws IOException {
            var scheme = c.scheme() != null ? c.scheme() : DtlsMatrixVocabulary.defaultScheme(identity.type());
            var chain = new Certificate(new TlsCertificate[]{crypto.createCertificate(identity.encoded())});
            return new JcaDefaultTlsCredentialedSigner(new TlsCryptoParameters(context), crypto, bouncyCastleKey(),
                    chain, SignatureScheme.getSignatureAndHashAlgorithm(scheme.code()));
        }

        /// {@return the private key as BouncyCastle's provider holds it: an Ed25519 key of the JDK is converted,
        /// since BouncyCastle's signer recognises its own}
        private PrivateKey bouncyCastleKey() throws IOException {
            var key = identity.keyPair().getPrivate();
            if (identity.type() != MatrixIdentity.KeyType.ED25519) {
                return key;
            }
            try {
                return KeyFactory.getInstance("Ed25519", PROVIDER).generatePrivate(
                        new PKCS8EncodedKeySpec(key.getEncoded()));
            } catch (java.security.GeneralSecurityException exception) {
                throw new IOException(exception);
            }
        }

        /// {@return the BouncyCastle server}
        DefaultTlsServer server() {
            return new DefaultTlsServer(crypto) {
                @Override
                protected ProtocolVersion[] getSupportedVersions() {
                    return ProtocolVersion.DTLSv12.only();
                }

                @Override
                protected int[] getSupportedCipherSuites() {
                    return new int[]{c.suite().code()};
                }

                @Override
                public int[] getSupportedGroups() {
                    return groups.clone();
                }

                @Override
                protected TlsCredentialedSigner getECDSASignerCredentials() throws IOException {
                    return signer(context);
                }

                @Override
                protected TlsCredentialedSigner getRSASignerCredentials() throws IOException {
                    return signer(context);
                }

                @Override
                public CertificateRequest getCertificateRequest() {
                    return new CertificateRequest(new short[]{ClientCertificateType.ecdsa_sign,
                            ClientCertificateType.rsa_sign}, TlsUtils.getDefaultSupportedSignatureAlgorithms(context),
                            null);
                }

                @Override
                public void notifyClientCertificate(Certificate clientCertificate) throws IOException {
                    checkPeerCertificate(clientCertificate);
                }

                @Override
                @SuppressWarnings("rawtypes")
                public void processClientExtensions(Hashtable clientExtensions) throws IOException {
                    super.processClientExtensions(clientExtensions);
                    var offered = TlsSRTPUtils.getUseSRTPExtension(clientExtensions);
                    if (offered == null || java.util.Arrays.stream(offered.getProtectionProfiles())
                            .noneMatch(code -> code == c.profile().code())) {
                        throw new TlsFatalAlert(AlertDescription.handshake_failure);
                    }
                    profile = c.profile().code();
                }

                @Override
                @SuppressWarnings({"rawtypes", "unchecked"})
                public Hashtable getServerExtensions() throws IOException {
                    var extensions = super.getServerExtensions();
                    var result = extensions == null ? new Hashtable() : extensions;
                    TlsSRTPUtils.addUseSRTPExtension(result, new UseSRTPData(new int[]{c.profile().code()},
                            TlsUtils.EMPTY_BYTES));
                    return result;
                }

                @Override
                public void notifyHandshakeComplete() throws IOException {
                    super.notifyHandshakeComplete();
                    completed(context);
                }
            };
        }

        /// {@return the BouncyCastle client}
        DefaultTlsClient client() {
            return new DefaultTlsClient(crypto) {
                @Override
                protected ProtocolVersion[] getSupportedVersions() {
                    return ProtocolVersion.DTLSv12.only();
                }

                @Override
                protected int[] getSupportedCipherSuites() {
                    return new int[]{c.suite().code()};
                }

                @Override
                @SuppressWarnings({"rawtypes", "unchecked"})
                protected Vector getSupportedGroups(Vector namedGroupRoles) {
                    var vector = new Vector();
                    for (var group : groups) {
                        vector.add(group);
                    }
                    return vector;
                }

                @Override
                @SuppressWarnings({"rawtypes", "unchecked"})
                public Hashtable getClientExtensions() throws IOException {
                    var extensions = super.getClientExtensions();
                    var result = extensions == null ? new Hashtable() : extensions;
                    TlsSRTPUtils.addUseSRTPExtension(result, new UseSRTPData(new int[]{c.profile().code()},
                            TlsUtils.EMPTY_BYTES));
                    return result;
                }

                @Override
                @SuppressWarnings("rawtypes")
                public void processServerExtensions(Hashtable serverExtensions) throws IOException {
                    super.processServerExtensions(serverExtensions);
                    var answered = TlsSRTPUtils.getUseSRTPExtension(serverExtensions);
                    if (answered == null || answered.getProtectionProfiles().length != 1) {
                        throw new TlsFatalAlert(AlertDescription.illegal_parameter);
                    }
                    profile = answered.getProtectionProfiles()[0];
                }

                @Override
                public TlsAuthentication getAuthentication() {
                    return new TlsAuthentication() {
                        @Override
                        public void notifyServerCertificate(TlsServerCertificate serverCertificate)
                                throws IOException {
                            checkPeerCertificate(serverCertificate.getCertificate());
                        }

                        @Override
                        public TlsCredentials getClientCredentials(CertificateRequest certificateRequest)
                                throws IOException {
                            return signer(context);
                        }
                    };
                }

                @Override
                public void notifyHandshakeComplete() throws IOException {
                    super.notifyHandshakeComplete();
                    completed(context);
                }
            };
        }
    }
}
