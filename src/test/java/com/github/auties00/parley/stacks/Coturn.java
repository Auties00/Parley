package com.github.auties00.parley.stacks;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// A coturn server the stacks tests start for themselves: a configuration file of their own (long-term credentials
/// for one user, a realm, loopback peers allowed, a relay port range, a TLS certificate for `localhost` only), one
/// process, its output in a log under `target/stacks/`.
///
/// The configuration is what the tests judge coturn's answers by: the relay address and port range, the
/// `max-allocate-lifetime`, the `stale-nonce` lifetime and the `user-quota`.
final class Coturn implements AutoCloseable {
    /// The user of the long-term credentials.
    static final String USER = "parley";

    /// The password of [#USER].
    static final String PASSWORD = "parley-secret";

    /// The realm.
    static final String REALM = "parley.test";

    /// The longest allocation lifetime the server grants (RFC 8656 section 7.2 lets a server cap it).
    static final int MAX_ALLOCATE_LIFETIME = 1800;

    /// The options of one server.
    ///
    /// @param name       names the log and configuration
    /// @param address    the address coturn listens and relays on; it also listens on loopback, where `localhost`
    ///                   reaches its TLS port
    /// @param staleNonce the nonce lifetime in seconds, or `0` for coturn's default of 600
    /// @param userQuota  the most allocations one user may hold at once, or `0` for no limit
    record Options(String name, InetAddress address, int staleNonce, int userQuota) {
        static Options of(String name, InetAddress address) {
            return new Options(name, address, 0, 0);
        }

        Options withStaleNonce(int seconds) {
            return new Options(name, address, seconds, userQuota);
        }

        Options withUserQuota(int quota) {
            return new Options(name, address, staleNonce, quota);
        }
    }

    private final Process process;
    private final Path log;
    private final InetAddress address;
    private final int port;
    private final int tlsPort;
    private final int minPort;
    private final int maxPort;
    private final SSLContext clientContext;

    private Coturn(Process process, Path log, InetAddress address, int port, int tlsPort, int minPort, int maxPort,
                   SSLContext clientContext) {
        this.process = process;
        this.log = log;
        this.address = address;
        this.port = port;
        this.tlsPort = tlsPort;
        this.minPort = minPort;
        this.maxPort = maxPort;
        this.clientContext = clientContext;
    }

    /// Checks coturn's version against the pin, writes its configuration and certificate, starts it and waits until
    /// it answers a Binding request on its UDP port and accepts TCP connections on its TLS port.
    ///
    /// @return the running server
    static Coturn start(Options options) throws Exception {
        var executable = Stack.COTURN.require();
        var directory = Files.createDirectories(Path.of("target", "stacks", "coturn-" + options.name()));
        var version = new ProcessBuilder(executable.toString(), "--version").redirectErrorStream(true).start();
        if (!version.waitFor(30, TimeUnit.SECONDS)) {
            version.destroyForcibly();
            throw new AssertionError("turnserver --version did not finish");
        }
        var reported = new String(version.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
        Stack.COTURN.checkVersions(java.util.Map.of("version", reported.lines().findFirst().orElse("")));
        var certificate = Certificate.forLocalhost();
        Files.writeString(directory.resolve("cert.pem"), certificate.certificatePem());
        Files.writeString(directory.resolve("pkey.pem"), certificate.keyPem());
        var addresses = options.address().isLoopbackAddress() ? List.of(options.address())
                : List.of(options.address(), InetAddress.getLoopbackAddress());
        var port = freePort(addresses);
        var tlsPort = freePort(addresses);
        var minPort = 50_000 + Math.floorMod(port * 7, 400) * 20;
        var maxPort = minPort + 19;
        var config = new ArrayList<String>();
        if (!options.address().isLoopbackAddress()) {
            // a turns: client connects to localhost, the only name of the certificate
            config.add("listening-ip=" + InetAddress.getLoopbackAddress().getHostAddress());
        }
        config.addAll(List.of(
                "listening-ip=" + options.address().getHostAddress(),
                "relay-ip=" + options.address().getHostAddress(),
                "listening-port=" + port,
                "tls-listening-port=" + tlsPort,
                "min-port=" + minPort,
                "max-port=" + maxPort,
                "lt-cred-mech",
                "user=" + USER + ":" + PASSWORD,
                "realm=" + REALM,
                "max-allocate-lifetime=" + MAX_ALLOCATE_LIFETIME,
                "allow-loopback-peers",
                "cli=false",
                "no-dtls",
                "cert=" + directory.resolve("cert.pem").toAbsolutePath(),
                "pkey=" + directory.resolve("pkey.pem").toAbsolutePath(),
                "pidfile=" + directory.resolve("turnserver.pid").toAbsolutePath(),
                "log-file=stdout",
                "simple-log",
                "verbose"));
        if (options.staleNonce() > 0) {
            config.add("stale-nonce=" + options.staleNonce());
        }
        if (options.userQuota() > 0) {
            config.add("user-quota=" + options.userQuota());
        }
        var file = directory.resolve("turnserver.conf");
        Files.write(file, config);
        var log = directory.resolve("turnserver.log");
        var process = new ProcessBuilder(executable.toString(), "-c", file.toAbsolutePath().toString())
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        var server = new Coturn(process, log, options.address(), port, tlsPort, minPort, maxPort,
                certificate.clientContext());
        try {
            server.awaitReady(Duration.ofSeconds(20));
        } catch (Throwable failure) {
            server.close();
            throw failure;
        }
        return server;
    }

    private void awaitReady(Duration timeout) throws IOException, InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        var transaction = HexFormat.of().parseHex("5061726c6579537461636b73");
        try (var socket = new DatagramSocket(new InetSocketAddress(address, 0))) {
            socket.setSoTimeout(250);
            while (true) {
                if (!process.isAlive()) {
                    throw new AssertionError("turnserver exited with " + process.exitValue() + " (log " + log + ")");
                }
                var request = StunReading.bindingRequest(transaction);
                socket.send(new DatagramPacket(request, request.length, new InetSocketAddress(address, port)));
                var buffer = new byte[1500];
                var packet = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(packet);
                    var answer = StunReading.parse(java.util.Arrays.copyOf(buffer, packet.getLength()));
                    if (answer.isPresent() && answer.get().is(StunReading.BINDING, StunReading.SUCCESS)) {
                        break;
                    }
                } catch (SocketTimeoutException ignored) {
                    // not listening yet
                }
                if (System.nanoTime() - deadline > 0) {
                    throw new AssertionError("turnserver answered no Binding request within " + timeout + " (log "
                            + log + ")");
                }
            }
        }
        while (true) {
            try (var socket = new Socket()) {
                socket.connect(new InetSocketAddress(address, tlsPort), 250);
                return;
            } catch (IOException notYet) {
                if (System.nanoTime() - deadline > 0) {
                    throw new AssertionError("turnserver accepted no TLS connection within " + timeout + " (log "
                            + log + ")");
                }
                Thread.sleep(100);
            }
        }
    }

    /// {@return a port free for both UDP and TCP on every one of `addresses`}
    private static int freePort(List<InetAddress> addresses) throws IOException {
        for (var attempt = 0; attempt < 50; attempt++) {
            int candidate;
            try (var probe = new DatagramSocket(new InetSocketAddress(addresses.getFirst(), 0))) {
                candidate = probe.getLocalPort();
            }
            if (addresses.stream().allMatch(address -> free(address, candidate))) {
                return candidate;
            }
        }
        throw new IOException("no port free for both UDP and TCP on " + addresses);
    }

    /// {@return whether `port` is free for both UDP and TCP on `address`}
    private static boolean free(InetAddress address, int port) {
        try (var udp = new DatagramSocket(new InetSocketAddress(address, port)); var tcp = new ServerSocket()) {
            tcp.bind(new InetSocketAddress(address, port));
            return true;
        } catch (IOException taken) {
            return false;
        }
    }

    /// {@return the address coturn listens and relays on}
    InetAddress address() {
        return address;
    }

    /// {@return the UDP and TCP listening port}
    int port() {
        return port;
    }

    /// {@return the TLS listening port}
    int tlsPort() {
        return tlsPort;
    }

    /// {@return whether `port` is in the relay range the configuration gives (`min-port` to `max-port`)}
    boolean relayPort(int port) {
        return port >= minPort && port <= maxPort;
    }

    /// {@return the relay range, for a failure message}
    String relayRange() {
        return minPort + "-" + maxPort;
    }

    /// {@return the TLS context of a client that trusts only this server's certificate}
    SSLContext clientContext() {
        return clientContext;
    }

    /// {@return the log of the server's output}
    Path log() {
        return log;
    }

    @Override
    public void close() {
        process.destroy();
        try {
            if (!process.waitFor(5, TimeUnit.SECONDS)) {
                process.destroyForcibly().waitFor(5, TimeUnit.SECONDS);
            }
        } catch (InterruptedException interrupted) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
        }
    }

    /// A self-signed ECDSA P-256 certificate whose only name is the DNS name `localhost` (no IP address), in PEM, and
    /// the TLS context of a client that trusts it alone.
    ///
    /// @param certificatePem the certificate, PEM
    /// @param keyPem         the private key, PKCS #8 PEM
    /// @param clientContext  a client context that trusts only the certificate
    record Certificate(String certificatePem, String keyPem, SSLContext clientContext) {
        static Certificate forLocalhost() throws Exception {
            var generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            var keyPair = generator.generateKeyPair();
            var now = System.currentTimeMillis();
            var name = new X500Name("CN=localhost");
            var algorithm = new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256);
            var tbs = new V3TBSCertificateGenerator();
            tbs.setSerialNumber(new ASN1Integer(BigInteger.valueOf(now)));
            tbs.setIssuer(name);
            tbs.setSubject(name);
            tbs.setStartDate(new Time(new Date(now - 3_600_000L)));
            tbs.setEndDate(new Time(new Date(now + 86_400_000L)));
            tbs.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded()));
            tbs.setSignature(algorithm);
            var extensions = new ExtensionsGenerator();
            extensions.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")));
            tbs.setExtensions(extensions.generate());
            var body = tbs.generateTBSCertificate();
            var signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(keyPair.getPrivate());
            signer.update(body.getEncoded(ASN1Encoding.DER));
            var vector = new ASN1EncodableVector();
            vector.add(body);
            vector.add(algorithm);
            vector.add(new DERBitString(signer.sign()));
            var encoded = new DERSequence(vector).getEncoded();
            var certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(encoded));
            var trustStore = KeyStore.getInstance("PKCS12");
            trustStore.load(null, null);
            trustStore.setCertificateEntry("coturn", certificate);
            var trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagers.init(trustStore);
            var context = SSLContext.getInstance("TLS");
            context.init(null, trustManagers.getTrustManagers(), null);
            return new Certificate(pem("CERTIFICATE", encoded), pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()),
                    context);
        }

        private static String pem(String type, byte[] der) {
            return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der)
                    + "\n-----END " + type + "-----\n";
        }
    }
}
