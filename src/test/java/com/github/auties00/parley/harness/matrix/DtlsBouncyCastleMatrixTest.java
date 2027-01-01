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
import org.bouncycastle.tls.DTLSVerifier;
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
/// - every signature scheme, with Parley allowed to sign and accept only that one, and with BouncyCastle listing only
///   that one;
/// - the cookie exchange on and off, without loss and over a path that loses handshake datagrams by position;
/// - in both roles, with the cookie exchange on and off, each flight of RFC 6347 section 4.2.4 lost once in its
///   first transmission, the final flight of each side included, and each side's `ChangeCipherSpec` and first
///   encrypted record lost alone, chosen by what the records carry ([DtlsFlights]) so the loss does not depend on how
///   either side packs its messages into datagrams;
/// - a path that delivers every DTLS datagram twice in each direction and every media datagram twice to Parley,
///   which must deliver each SRTP and SRTCP packet once (RFC 3711 section 3.3.2).
///
/// A control runs every loss plan and the duplication between two BouncyCastle peers over the same link, so a plan
/// that no pair of implementations survives is told from a failure of Parley's.
///
/// In each case the handshake must complete on both sides with the suite, the group and the profile under test (as
/// BouncyCastle saw them: the suite it negotiated, the ECDHE domain its crypto created, the profile of `use_srtp`)
/// and with the extended master secret (RFC 7627, in BouncyCastle's parameters and in both hellos on the wire), the
/// SRTP keys Parley returns must be BouncyCastle's `EXTRACTOR-dtls_srtp` export cut by RFC 5764 section 4.2, five
/// RFC 5705 exports under a private label must agree, application data records from empty to the largest the path
/// allows must pass both ways, each once and in order, and SRTP and SRTCP must pass both ways over the DTLS
/// transport's media path byte for byte as [ReferenceSrtp] protects them with BouncyCastle's keys. In the signature
/// scheme cases the scheme of Parley's `CertificateVerify` or `ServerKeyExchange` on the wire must be the scheme under
/// test, whether Parley is restricted to it among BouncyCastle's defaults or BouncyCastle lists only it, in its
/// `CertificateRequest` and its `signature_algorithms`. Under an AES-GCM suite no two records of an epoch Parley sends may carry the same explicit nonce (RFC 5288
/// section 3). BouncyCastle 1.80 implements no DTLS 1.3. The run is accounted by [CaseLedger]
/// (`target/harness/dtls-matrix-bouncycastle.tsv`); the DTLS datagrams Parley sent in each case without loss or
/// duplication, and the records among them it sent again, are written to
/// `target/harness/dtls-matrix-bouncycastle-datagrams.tsv` for the cost limit the owner has yet to approve.
@Tag("harness")
@DisplayName("DTLS 1.2 and DTLS-SRTP against BouncyCastle")
class DtlsBouncyCastleMatrixTest {
    private static final CaseLedger LEDGER = new CaseLedger("dtls-matrix-bouncycastle");
    private static final Duration TIMEOUT = Duration.ofSeconds(30);
    private static final BouncyCastleProvider PROVIDER = new BouncyCastleProvider();

    /// The datagram counts of the clean cases, one TSV line each.
    private static final List<String> DATAGRAMS = new CopyOnWriteArrayList<>();

    @AfterAll
    static void account() throws IOException {
        var lines = new ArrayList<String>();
        lines.add("case\tparley DTLS datagrams\tparley records sent again");
        lines.addAll(DATAGRAMS.stream().sorted().toList());
        var file = java.nio.file.Path.of("target", "harness", "dtls-matrix-bouncycastle-datagrams.tsv");
        java.nio.file.Files.createDirectories(file.getParent());
        java.nio.file.Files.write(file, lines, StandardCharsets.UTF_8);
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
    /// @param loss        the handshake datagrams lost by position
    /// @param plan        the records lost by content, or `null` for none
    /// @param duplicate   whether the link delivers every DTLS datagram, and every media datagram to Parley, twice
    /// @param peerScheme  the only signature scheme BouncyCastle lists, or `null` for its defaults
    record Case(String id, DtlsRole parleyRole, DtlsMatrixVocabulary.Suite suite, DtlsMatrixVocabulary.Group group,
                DtlsMatrixVocabulary.Profile profile, MatrixIdentity.KeyType serverKey,
                MatrixIdentity.KeyType clientKey, DtlsMatrixVocabulary.Scheme scheme, boolean cookie,
                MatrixLink.Loss loss, DtlsFlights.Plan plan, boolean duplicate,
                DtlsMatrixVocabulary.Scheme peerScheme) {
        /// Creates a case in which BouncyCastle lists its default signature schemes.
        Case(String id, DtlsRole parleyRole, DtlsMatrixVocabulary.Suite suite, DtlsMatrixVocabulary.Group group,
             DtlsMatrixVocabulary.Profile profile, MatrixIdentity.KeyType serverKey, MatrixIdentity.KeyType clientKey,
             DtlsMatrixVocabulary.Scheme scheme, boolean cookie, MatrixLink.Loss loss, DtlsFlights.Plan plan,
             boolean duplicate) {
            this(id, parleyRole, suite, group, profile, serverKey, clientKey, scheme, cookie, loss, plan, duplicate,
                    null);
        }

        /// {@return the scheme Parley must sign with, or `null` when the case does not fix one}
        DtlsMatrixVocabulary.Scheme signedScheme() {
            return scheme != null ? scheme : peerScheme;
        }

        /// {@return whether the link neither loses nor duplicates anything}
        boolean clean() {
            return loss.equals(MatrixLink.Loss.NONE) && plan == null && !duplicate;
        }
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
                                MatrixLink.Loss.NONE, null, false));
                    }
                }
            }
            for (var serverKey : MatrixIdentity.KeyType.values()) {
                for (var clientKey : MatrixIdentity.KeyType.values()) {
                    var suite = DtlsMatrixVocabulary.SUITES.get(serverKey.ecdsaSuites() ? 0 : 3);
                    cases.add(new Case("key-types/" + roleName + "/server-" + serverKey.id + "/client-"
                            + clientKey.id, role, suite, defaultGroup, defaultProfile, serverKey, clientKey, null,
                            true, MatrixLink.Loss.NONE, null, false));
                }
            }
            for (var scheme : DtlsMatrixVocabulary.SCHEMES) {
                var suite = DtlsMatrixVocabulary.SUITES.get(scheme.keyType().ecdsaSuites() ? 0 : 3);
                cases.add(new Case("scheme/" + roleName + "/" + scheme.name(), role, suite, defaultGroup,
                        defaultProfile, scheme.keyType(), scheme.keyType(), scheme, true, MatrixLink.Loss.NONE, null,
                        false));
                cases.add(new Case("peer-scheme/" + roleName + "/" + scheme.name(), role, suite, defaultGroup,
                        defaultProfile, scheme.keyType(), scheme.keyType(), null, true, MatrixLink.Loss.NONE, null,
                        false, scheme));
            }
            for (var suite : List.of(DtlsMatrixVocabulary.SUITES.get(0), DtlsMatrixVocabulary.SUITES.get(5))) {
                var key = suite.ecdsa() ? p256 : rsa;
                for (var cookie : List.of(true, false)) {
                    for (var lossy : List.of(false, true)) {
                        var loss = lossy ? new MatrixLink.Loss(Set.of(0, 3), Set.of(1, 2)) : MatrixLink.Loss.NONE;
                        cases.add(new Case("cookie-loss/" + roleName + "/" + suite.name() + "/"
                                + (cookie ? "cookie" : "no-cookie") + "/" + (lossy ? "lossy" : "clean"), role, suite,
                                defaultGroup, defaultProfile, key, key, null, cookie, loss, null, false));
                    }
                }
                for (var cookie : List.of(true, false)) {
                    for (var plan : DtlsFlights.Plan.all(cookie)) {
                        cases.add(new Case("flight-loss/" + roleName + "/" + suite.name() + "/"
                                + (cookie ? "cookie" : "no-cookie") + "/" + plan.name(), role, suite, defaultGroup,
                                defaultProfile, key, key, null, cookie, MatrixLink.Loss.NONE, plan, false));
                    }
                    cases.add(new Case("duplicate/" + roleName + "/" + suite.name() + "/"
                            + (cookie ? "cookie" : "no-cookie"), role, suite, defaultGroup, defaultProfile, key, key,
                            null, cookie, MatrixLink.Loss.NONE, null, true));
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

    @TestFactory
    @DisplayName("control: two BouncyCastle peers complete the handshake under the loss plans and duplication")
    Stream<DynamicTest> control() {
        var tests = new ArrayList<DynamicTest>();
        for (var c : cases()) {
            // one control per suite, cookie choice and plan: the BouncyCastle client stands where Parley stands
            // as the client
            if ((c.plan() == null && !c.duplicate()) || c.parleyRole() != DtlsRole.CLIENT) {
                continue;
            }
            tests.add(LEDGER.test("control/" + c.id().replace("/parley-client/", "/"), () -> control(c)));
        }
        return tests.stream();
    }

    /// Runs the handshake of a case between a BouncyCastle client on Parley's side of the link and a BouncyCastle
    /// server on the peer's side: a plan two BouncyCastle peers do not survive says nothing about Parley, and one
    /// they survive that Parley does not is Parley's.
    private static void control(Case c) throws Exception {
        var clientIdentity = MatrixIdentity.of(c.clientKey(), 0);
        var serverIdentity = MatrixIdentity.of(c.serverKey(), 1);
        var groups = groupsOffered(c);
        var clientCrypto = new RecordingCrypto();
        var serverCrypto = new RecordingCrypto();
        var client = new Peer(c, clientIdentity, serverIdentity.encoded(), groups, clientCrypto);
        var server = new Peer(c, serverIdentity, clientIdentity.encoded(), groups, serverCrypto);
        var losing = c.plan() == null ? null : new DtlsFlights.Losing(c.plan());
        MatrixLink.DtlsPath toServer;
        MatrixLink.DtlsPath toClient;
        if (losing != null) {
            toServer = c.plan().sender() == DtlsFlights.Side.CLIENT ? losing : MatrixLink.DtlsPath.clean();
            toClient = c.plan().sender() == DtlsFlights.Side.CLIENT ? MatrixLink.DtlsPath.clean() : losing;
        } else {
            toServer = MatrixLink.DtlsPath.duplicating();
            toClient = MatrixLink.DtlsPath.duplicating();
        }
        try (var link = new MatrixLink(toServer, toClient, false)) {
            var done = new java.util.concurrent.CountDownLatch(2);
            var clientResult = new AtomicReference<Object>();
            var serverResult = new AtomicReference<Object>();
            var clientSide = parleySide(link);
            var clientThread = Thread.ofVirtual().name("matrix-control-client").start(() -> serve(done,
                    clientResult, () -> new DTLSClientProtocol().connect(client.client(), clientSide)));
            var serverThread = Thread.ofVirtual().name("matrix-control-server").start(() -> serve(done,
                    serverResult, () -> accept(server.server(), side(link), c.cookie(), serverCrypto)));
            var joined = clientThread.join(TIMEOUT.plusSeconds(5)) & serverThread.join(TIMEOUT.plusSeconds(5));
            if (!joined || clientResult.get() instanceof Throwable || serverResult.get() instanceof Throwable) {
                throw new AssertionError("two BouncyCastle peers did not complete the handshake: client "
                        + clientResult.get() + ", server " + serverResult.get() + "\nDTLS on the link:\n"
                        + link.trace());
            }
            if (losing != null) {
                assertTrue(losing.lost() > 0, "the loss plan " + c.plan().name() + " lost no record");
            }
            assertArrayEquals(DtlsMatrixChecks.hex(client.srtpMaterial), DtlsMatrixChecks.hex(server.srtpMaterial),
                    "the EXTRACTOR-dtls_srtp material of the two BouncyCastle peers");
            ((DTLSTransport) clientResult.get()).close();
            ((DTLSTransport) serverResult.get()).close();
        }
    }

    /// The handshake of one BouncyCastle peer of the control.
    @FunctionalInterface
    private interface Handshake {
        DTLSTransport run() throws IOException;
    }

    /// Runs a control peer's handshake, then answers what the other peer sends again until both handshakes
    /// returned, as the matrix's peer does for Parley.
    private static void serve(java.util.concurrent.CountDownLatch done, AtomicReference<Object> result,
                              Handshake handshake) {
        try {
            var transport = handshake.run();
            done.countDown();
            var buffer = new byte[2048];
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (done.getCount() > 0 && System.nanoTime() < deadline) {
                transport.receive(buffer, 0, buffer.length, 20);
            }
            result.set(transport);
        } catch (Throwable throwable) {
            done.countDown();
            result.set(throwable);
        }
    }

    /// {@return BouncyCastle's datagram transport over Parley's side of the link}
    private static DatagramTransport parleySide(MatrixLink link) {
        var received = new LinkedBlockingQueue<byte[]>();
        link.parley.setReceiver((packet, arrival) -> received.add(MatrixPackets.bytes(packet)));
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
                    var datagram = received.poll(waitMillis, TimeUnit.MILLISECONDS);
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
            public void send(byte[] buf, int off, int len) throws IOException {
                link.parley.send(ByteBuffer.wrap(java.util.Arrays.copyOfRange(buf, off, off + len)));
            }

            @Override
            public void close() {
            }
        };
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
        var parleySide = parleyClient ? DtlsFlights.Side.CLIENT : DtlsFlights.Side.SERVER;
        var losing = c.plan() == null ? null : new DtlsFlights.Losing(c.plan());
        MatrixLink.DtlsPath toPeer;
        MatrixLink.DtlsPath toParley;
        if (losing != null) {
            toPeer = c.plan().sender() == parleySide ? losing : MatrixLink.DtlsPath.clean();
            toParley = c.plan().sender() == parleySide ? MatrixLink.DtlsPath.clean() : losing;
        } else if (c.duplicate()) {
            toPeer = MatrixLink.DtlsPath.duplicating();
            toParley = MatrixLink.DtlsPath.duplicating();
        } else {
            toPeer = MatrixLink.DtlsPath.losing(c.loss().toPeer());
            toParley = MatrixLink.DtlsPath.losing(c.loss().toParley());
        }
        try (var link = new MatrixLink(toPeer, toParley, c.duplicate())) {
            var result = new AtomicReference<Object>();
            try {
                handshakeAndExchange(c, link, config, peer, peerIdentity, crypto, losing, result);
            } catch (Throwable failure) {
                if (c.clean()) {
                    throw failure;
                }
                // what each side sent, and what the link lost or duplicated, names the side that did not answer
                var message = new StringBuilder().append(failure).append("\nDTLS on the link (")
                        .append(parleyClient ? "Parley is the client" : "Parley is the server").append("):\n")
                        .append(link.trace());
                if (result.get() instanceof Throwable peerFailure) {
                    message.append("\nBouncyCastle's failure: ").append(peerFailure);
                }
                var wrapped = new AssertionError(message.toString(), failure);
                throw wrapped;
            }
        }
    }

    /// Runs the handshake of a case over `link` and checks what it agreed and carries.
    private static void handshakeAndExchange(Case c, MatrixLink link, DtlsConfig config, Peer peer,
                                             MatrixIdentity peerIdentity, RecordingCrypto crypto,
                                             DtlsFlights.Losing losing, AtomicReference<Object> result)
            throws Exception {
        var parleyClient = c.parleyRole() == DtlsRole.CLIENT;
        {
            var dtls = DtlsTransport.over(link.parley, config);
            var srtp = SrtpTransport.dtlsSrtp(dtls);
            var parleyDone = new java.util.concurrent.atomic.AtomicBoolean();
            var peerThread = Thread.ofVirtual().name("matrix-bouncycastle").start(() -> {
                try {
                    var transport = parleyClient
                            ? accept(peer.server(), side(link), c.cookie(), crypto)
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
            var clientMessages = parleyClient ? link.parleyMessages() : link.peerMessages();
            var serverMessages = parleyClient ? link.peerMessages() : link.parleyMessages();
            if (result.get() instanceof Throwable throwable) {
                // BouncyCastle 1.80 refuses an export without the extended master secret, so its absence surfaces
                // as a failure of BouncyCastle's: name it when the handshake says so
                if (Boolean.FALSE.equals(peer.extendedMasterSecret)) {
                    throw new AssertionError("the handshake negotiated no extended master secret (RFC 7627 section "
                            + "5.2), which BouncyCastle implements; BouncyCastle failed: " + causes(throwable),
                            throwable);
                }
                throw new AssertionError("BouncyCastle failed: " + causes(throwable), throwable);
            }
            var transport = (DTLSTransport) result.get();
            if (losing != null) {
                // the check of the plan itself: a plan that lost nothing tested no retransmission
                assertTrue(losing.lost() > 0, "the loss plan " + c.plan().name() + " lost no record");
            }
            // the check of the case itself: RFC 6347 section 4.2.1, the cookie exchange is the server's
            // HelloVerifyRequest
            var serverTypes = parleyClient ? link.peerHandshakeTypes() : link.parleyHandshakeTypes();
            assertEquals(c.cookie(), serverTypes.contains(3), "whether the server sent a HelloVerifyRequest");
            if (c.clean()) {
                DATAGRAMS.add(c.id() + "\t" + link.parleyDtlsDatagrams() + "\t" + link.parleyRepeatedRecords());
            }
            try {
                assertEquals(Boolean.TRUE, peer.extendedMasterSecret,
                        "whether BouncyCastle's handshake negotiated the extended master secret (RFC 7627)");
                DtlsMatrixChecks.extendedMasterSecret(clientMessages, serverMessages);
                if (c.signedScheme() != null) {
                    // with Parley allowed only the scheme under test, it signs with it while BouncyCastle lists its
                    // defaults; with BouncyCastle listing only it, RFC 5246 section 7.4.1.4.1 has Parley sign with a
                    // pair the peer listed; as the client Parley signs its CertificateVerify, as the server its
                    // ServerKeyExchange
                    var type = parleyClient ? DtlsFlights.CERTIFICATE_VERIFY : DtlsFlights.SERVER_KEY_EXCHANGE;
                    var signed = link.parleyMessages().last(type);
                    assertTrue(signed.isPresent(), "Parley sent no whole handshake message of type " + type);
                    var scheme = DtlsFlights.signatureScheme(type, signed.get());
                    assertTrue(scheme.isPresent(), "Parley's handshake message of type " + type + " does not parse");
                    assertEquals(String.format("0x%04x", c.signedScheme().code()),
                            String.format("0x%04x", scheme.getAsInt()), "the signature scheme Parley signed with");
                }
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
                if (c.suite().name().contains("_GCM_")) {
                    DtlsMatrixChecks.explicitNonces(link.parleySent());
                }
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

    /// Runs BouncyCastle's server handshake, after its cookie exchange when `cookie` is set: BouncyCastle's
    /// `DTLSServerProtocol` sends no `HelloVerifyRequest` of its own, its `DTLSVerifier` answers each `ClientHello`
    /// without a valid cookie with one (RFC 6347 section 4.2.1) and hands the server the hello that carries it.
    private static DTLSTransport accept(DefaultTlsServer server, DatagramTransport transport, boolean cookie,
                                        RecordingCrypto crypto) throws IOException {
        var protocol = new DTLSServerProtocol();
        if (!cookie) {
            protocol.setVerifyRequests(false);
            return protocol.accept(server, transport);
        }
        var verifier = new DTLSVerifier(crypto);
        var clientId = "parley-matrix".getBytes(StandardCharsets.US_ASCII);
        var buffer = new byte[2048];
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (System.nanoTime() < deadline) {
            var length = transport.receive(buffer, 0, buffer.length, 100);
            if (length < 0) {
                continue;
            }
            var request = verifier.verifyRequest(clientId, buffer, 0, length, transport);
            if (request != null) {
                return protocol.accept(server, transport, request);
            }
        }
        throw new IOException("no ClientHello with a valid cookie within " + TIMEOUT);
    }

    /// The application data lengths sent each way, besides the largest record the direction allows: an empty
    /// record, which RFC 5246 section 6.2.1 lets a sender send and a receiver need not surface, and lengths around
    /// 256, where a length field of one octet or a buffer of that size would cut a record.
    static final List<Integer> DATA_LENGTHS = List.of(0, 1, 255, 256, 257, 1100);

    /// How long a receiver waits for the records of an exchange, over a link that delivers at once.
    private static final Duration DATA_WAIT = Duration.ofSeconds(5);

    /// How long a receiver keeps reading after the last expected record, to see a duplicate or an extra one.
    private static final Duration DATA_QUIET = Duration.ofMillis(200);

    /// Sends records of [#DATA_LENGTHS] and of the largest length each way, and checks that each side receives
    /// exactly the non-empty ones, in order, each once (RFC 6347 section 4.1.2.6 discards a duplicate record).
    private static void applicationData(DtlsTransport dtls, DTLSTransport peer, String id) throws Exception {
        // seed: fixed per case, so a mismatch replays with the same payloads
        var random = new java.util.Random(id.hashCode());
        var received = new LinkedBlockingQueue<byte[]>();
        dtls.applicationData().setReceiver((packet, arrival) -> received.add(MatrixPackets.bytes(packet)));
        var toPeer = payloads(random, Math.min(dtls.applicationData().maxDatagramSize(), peer.getReceiveLimit()));
        for (var payload : toPeer) {
            dtls.applicationData().send(ByteBuffer.wrap(payload.clone()));
        }
        var atPeer = new ArrayList<byte[]>();
        var buffer = new byte[Math.max(peer.getReceiveLimit(), 2048)];
        var expected = nonEmpty(toPeer).size();
        var deadline = System.nanoTime() + DATA_WAIT.toNanos();
        while (atPeer.size() < expected && System.nanoTime() < deadline) {
            var length = peer.receive(buffer, 0, buffer.length, 50);
            if (length > 0) {
                atPeer.add(java.util.Arrays.copyOf(buffer, length));
            }
        }
        var quiet = System.nanoTime() + DATA_QUIET.toNanos();
        while (System.nanoTime() < quiet) {
            var length = peer.receive(buffer, 0, buffer.length, 20);
            if (length > 0) {
                atPeer.add(java.util.Arrays.copyOf(buffer, length));
            }
        }
        assertEquals(describe(nonEmpty(toPeer)), describe(atPeer),
                "the application data records BouncyCastle received from Parley, in order, each once");
        var toParley = payloads(random, peer.getSendLimit());
        for (var payload : toParley) {
            // BouncyCastle refuses an offset that is not inside the array, even for an empty record
            peer.send(java.util.Arrays.copyOf(payload, Math.max(1, payload.length)), 0, payload.length);
        }
        var atParley = new ArrayList<byte[]>();
        expected = nonEmpty(toParley).size();
        deadline = System.nanoTime() + DATA_WAIT.toNanos();
        while (atParley.size() < expected && System.nanoTime() < deadline) {
            var got = received.poll(50, TimeUnit.MILLISECONDS);
            if (got != null && got.length > 0) {
                atParley.add(got);
            }
        }
        quiet = System.nanoTime() + DATA_QUIET.toNanos();
        while (System.nanoTime() < quiet) {
            var got = received.poll(20, TimeUnit.MILLISECONDS);
            if (got != null && got.length > 0) {
                atParley.add(got);
            }
        }
        assertEquals(describe(nonEmpty(toParley)), describe(atParley),
                "the application data records Parley received from BouncyCastle, in order, each once");
    }

    /// {@return random payloads of [#DATA_LENGTHS] no longer than `largest`, then one of `largest` octets}
    private static List<byte[]> payloads(java.util.Random random, int largest) {
        var lengths = new LinkedHashSet<Integer>();
        for (var length : DATA_LENGTHS) {
            if (length < largest) {
                lengths.add(length);
            }
        }
        lengths.add(largest);
        var payloads = new ArrayList<byte[]>();
        for (var length : lengths) {
            var payload = new byte[length];
            random.nextBytes(payload);
            payloads.add(payload);
        }
        return payloads;
    }

    /// {@return the payloads that are not empty}
    private static List<byte[]> nonEmpty(List<byte[]> payloads) {
        return payloads.stream().filter(payload -> payload.length > 0).toList();
    }

    /// {@return each payload as its length and a digest of its bytes, so a mismatch prints readably}
    private static List<String> describe(List<byte[]> payloads) {
        var described = new ArrayList<String>();
        for (var payload : payloads) {
            described.add(payload.length + " octets " + DtlsMatrixChecks.digest(payload));
        }
        return described;
    }

    /// {@return a throwable and its causes, each as its class and message}
    static String causes(Throwable throwable) {
        var text = new StringBuilder();
        for (var cause = throwable; cause != null; cause = cause.getCause()) {
            if (!text.isEmpty()) {
                text.append(" <- caused by ");
            }
            text.append(cause);
            if (cause.getCause() == cause) {
                break;
            }
        }
        return text.toString();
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

        /// Whether the completed handshake negotiated the extended master secret, or `null` before it completed.
        volatile Boolean extendedMasterSecret;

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
            extendedMasterSecret = context.getSecurityParametersConnection().isExtendedMasterSecret();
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

        /// {@return the signature algorithms this side lists: only the scheme under test in a peer scheme case, so
        /// a signature of Parley's with any other breaks RFC 5246 section 7.4.1.4.1 and draws an alert, else
        /// BouncyCastle's defaults, among which Parley must pick the one it is restricted to in a scheme case}
        @SuppressWarnings({"rawtypes", "unchecked"})
        Vector signatureAlgorithms(TlsContext context) {
            if (c.peerScheme() == null) {
                return TlsUtils.getDefaultSupportedSignatureAlgorithms(context);
            }
            var only = new Vector();
            only.add(SignatureScheme.getSignatureAndHashAlgorithm(c.peerScheme().code()));
            return only;
        }

        /// {@return the signer of this side's certificate, with the scheme under test or the key's default}
        TlsCredentialedSigner signer(TlsContext context) throws IOException {
            // in a peer scheme case BouncyCastle still signs with its key's default, which Parley accepts by
            // default, so only what Parley signs with depends on the case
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
                            ClientCertificateType.rsa_sign}, signatureAlgorithms(context), null);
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
                @SuppressWarnings("rawtypes")
                protected Vector getSupportedSignatureAlgorithms() {
                    return signatureAlgorithms(context);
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
